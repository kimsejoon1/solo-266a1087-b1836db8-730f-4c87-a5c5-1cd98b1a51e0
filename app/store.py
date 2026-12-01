"""Durable catalogue and the ring-buffer retention rules.

Pieces:

* one file per recorded segment under ``segments/<number>.seg``;
* a SQLite catalogue of recorded segments and retained ranges;
* in-flight uploads spooled under ``tmp/`` and committed only once complete.

Every mutation holds SQLite's write lock for its whole duration, so uploads,
hold creation and hold release observe a single consistent state.  A new
segment file is renamed into place before its catalogue row commits, and an
evicted file is unlinked only after the commit.  An unclean shutdown can
therefore leave an orphaned file (swept on startup) but never a row pointing
at a half-written or foreign file.

A hold protects the closed number range ``[start, end]``.  Numbers in that
range that have not been recorded yet are reserved: the distinct segment
numbers required by all active holds (recorded or not) may never exceed the
configured slot count.

Encryption at rest is optional and driven by a key file (see
``app.crypto``).  When enabled, new segments are sealed with AES-GCM under
the *currently active* key at commit time, spool files are sealed with an
ephemeral in-memory key, and each catalogue row records which key protects
it (``enc_key``, NULL for legacy plaintext).  The active key name is
persisted in the ``meta`` table so a restart keeps using it; checksums and
duplicate detection always run over the original plaintext bytes.
"""

from __future__ import annotations

import hashlib
import io
import os
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Optional, Sequence

from .crypto import (
    SEGMENT_MAGIC,
    KeyFileError,
    KeyRing,
    SegmentDecryptError,
    SpoolWriter,
    decrypt_segment_file,
    encrypt_segment_file,
    segment_file_size,
)
from .errors import ApiError, StartupError

#: Hard upload limit while encryption is enabled (a lower configured limit
#: still wins).  Encrypted segments are sealed as a single AES-GCM message,
#: so the cap also bounds the memory one commit may hold.
ENCRYPTION_SEGMENT_LIMIT = 8 * 1024 * 1024

_SCHEMA = """
CREATE TABLE IF NOT EXISTS segments (
    number       INTEGER PRIMARY KEY,
    size         INTEGER NOT NULL,
    sha256       TEXT NOT NULL,
    received_at  REAL NOT NULL,
    enc_key      TEXT
);
CREATE TABLE IF NOT EXISTS holds (
    id           TEXT PRIMARY KEY,
    start_number INTEGER NOT NULL,
    end_number   INTEGER NOT NULL,
    created_at   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS holds_by_range ON holds(start_number, end_number);
CREATE TABLE IF NOT EXISTS meta (
    key          TEXT PRIMARY KEY,
    value        TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class Segment:
    number: int
    size: int
    sha256: str
    received_at: float
    # Name of the key protecting this segment; None means plaintext at rest.
    # ``size`` and ``sha256`` always describe the original plaintext bytes.
    enc_key: Optional[str] = None


@dataclass(frozen=True)
class Hold:
    id: str
    start: int
    end: int
    created_at: float

    @property
    def size(self) -> int:
        return self.end - self.start + 1


@dataclass(frozen=True)
class IngestOutcome:
    segment: Segment
    evicted: tuple[Segment, ...]
    duplicate: bool


def _segment(row: Sequence) -> Segment:
    return Segment(
        number=row[0],
        size=row[1],
        sha256=row[2],
        received_at=row[3],
        enc_key=row[4],
    )


def _hold(row: Sequence) -> Hold:
    return Hold(id=row[0], start=row[1], end=row[2], created_at=row[3])


def union_size(ranges: Iterable[tuple[int, int]]) -> int:
    """Number of distinct integers covered by the closed intervals."""
    ordered = sorted(ranges)
    if not ordered:
        return 0
    total = 0
    merged_start, merged_end = ordered[0]
    for start, end in ordered[1:]:
        if start <= merged_end + 1:
            merged_end = max(merged_end, end)
        else:
            total += merged_end - merged_start + 1
            merged_start, merged_end = start, end
    return total + merged_end - merged_start + 1


def union_ranges(ranges: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge closed intervals into a sorted, disjoint, non-adjacent list."""
    merged: list[list[int]] = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


def _covered(ranges: Sequence[tuple[int, int]], number: int) -> bool:
    return any(start <= number <= end for start, end in ranges)


class _NumberLocks:
    """A small, bounded set of per-segment-number mutexes.

    Guards the check-then-rename sequence for one segment number so concurrent
    duplicate uploads cannot both write the same content file.  Hashed into a
    fixed number of locks to keep memory flat for long recorder sessions.
    """

    def __init__(self, size: int = 64) -> None:
        self._locks = [threading.Lock() for _ in range(size)]

    def acquire(self, number: int):
        return self._locks[number % len(self._locks)]


class Store:
    """SQLite-backed segment catalogue plus on-disk segment files."""

    def __init__(
        self,
        data_dir: Path,
        slot_count: int,
        max_segment_bytes: int = 0,
        key_ring: Optional[KeyRing] = None,
        initial_key: Optional[str] = None,
    ) -> None:
        if slot_count < 1:
            raise ValueError("slot_count must be >= 1")
        if max_segment_bytes < 0:
            raise ValueError("max_segment_bytes must be >= 0")
        if (key_ring is None) != (initial_key is None):
            raise ValueError("key_ring and initial_key must be provided together")
        self.data_dir = Path(data_dir)
        self.slot_count = slot_count
        if key_ring is not None and (
            max_segment_bytes == 0 or max_segment_bytes > ENCRYPTION_SEGMENT_LIMIT
        ):
            # Encrypted segments are sealed as one AES-GCM message; cap the
            # upload size so a commit never has to buffer unbounded plaintext.
            max_segment_bytes = ENCRYPTION_SEGMENT_LIMIT
        self.max_segment_bytes = max_segment_bytes
        self.segments_dir = self.data_dir / "segments"
        self.tmp_dir = self.data_dir / "tmp"
        self.recovery_dir = self.data_dir / "recovery"
        self.db_path = self.data_dir / "ringbuf.sqlite3"
        self._key_ring = key_ring
        self._initial_key = initial_key
        self._current_key: Optional[str] = None
        self._lock = threading.Lock()
        self._number_locks = _NumberLocks()
        self._conn: Optional[sqlite3.Connection] = None

    # ------------------------------------------------------------------ setup

    def open(self) -> None:
        self.segments_dir.mkdir(parents=True, exist_ok=True)
        self.tmp_dir.mkdir(parents=True, exist_ok=True)
        self.recovery_dir.mkdir(parents=True, exist_ok=True)
        self._sweep_tmp()

        # A database file that cannot be opened or parsed is moved aside,
        # never deleted: an operator may still recover footage from it.
        try:
            conn = sqlite3.connect(
                self.db_path,
                timeout=30.0,
                isolation_level=None,
                check_same_thread=False,
            )
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA quick_check").fetchone()
            self._ensure_schema(conn)
        except sqlite3.DatabaseError:
            if conn is not None:
                conn.close()
            self._quarantine_database()
            conn = sqlite3.connect(
                self.db_path,
                timeout=30.0,
                isolation_level=None,
                check_same_thread=False,
            )
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            self._ensure_schema(conn)
        self._conn = conn
        # Key validation happens before reconciliation so a missing key fails
        # startup with every segment file and hold record still in place.
        self._init_encryption()
        self._reconcile()

    @staticmethod
    def _ensure_schema(conn: sqlite3.Connection) -> None:
        conn.executescript(_SCHEMA)
        # Databases written before encryption existed lack the column.
        columns = {
            row[1] for row in conn.execute("PRAGMA table_info(segments)")
        }
        if "enc_key" not in columns:
            conn.execute("ALTER TABLE segments ADD COLUMN enc_key TEXT")

    def _init_encryption(self) -> None:
        """Resolve the active key and verify every needed key is present.

        Raises :class:`StartupError` — before any data is touched — when the
        current key or a key that stored segments still depend on is missing
        from the key file.
        """
        assert self._conn is not None, "Store.open() not called"
        conn = self._conn
        row = conn.execute(
            "SELECT value FROM meta WHERE key = 'current_key'"
        ).fetchone()
        stored_current = row[0] if row else None
        needed = {
            r[0]
            for r in conn.execute(
                "SELECT DISTINCT enc_key FROM segments WHERE enc_key IS NOT NULL"
            )
        }
        if self._key_ring is None:
            if stored_current is not None or needed:
                raise StartupError(
                    "stored data is protected with encryption keys (current"
                    f" key {stored_current!r}, segment keys {sorted(needed)})"
                    " but KEY_FILE is not configured; refusing to start,"
                    " segments and holds left untouched"
                )
            self._current_key = None
            return
        current = stored_current if stored_current is not None else self._initial_key
        missing: list[str] = []
        if current is None or self._key_ring.get(current) is None:
            missing.append(f"current key {current!r}")
        for name in sorted(needed):
            if self._key_ring.get(name) is None:
                missing.append(f"key {name!r} (still protects stored segments)")
        if missing:
            raise StartupError(
                f"key file {self._key_ring.path} does not provide "
                + ", ".join(missing)
                + "; refusing to start, segments and holds left untouched"
            )
        if stored_current is None:
            # First boot with encryption: the configured initial key becomes
            # the active one and is persisted so restarts keep using it.
            conn.execute(
                "INSERT INTO meta(key, value) VALUES ('current_key', ?)",
                (current,),
            )
        self._current_key = current

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def _quarantine_database(self) -> None:
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        for suffix in ("", "-wal", "-shm"):
            source = Path(str(self.db_path) + suffix)
            if source.exists():
                source.replace(self.recovery_dir / f"ringbuf.{stamp}.sqlite3{suffix}")

    def _sweep_tmp(self) -> None:
        for entry in self.tmp_dir.iterdir():
            try:
                if entry.is_file():
                    entry.unlink()
            except OSError:
                pass

    def _reconcile(self) -> None:
        """Make catalogue and segment directory agree after unclean shutdown.

        Segment files are renamed into ``segments/`` only once complete, and an
        unlink happens only after the evicting commit, so a file whose row is
        absent is either an eviction or a rolled-back ingest and is safe to
        delete.  A row whose file is missing or has the wrong length cannot be
        served and is dropped.
        """
        with self._transaction() as conn:
            rows = conn.execute(
                "SELECT number, size, enc_key FROM segments"
            ).fetchall()
            for number, size, enc_key in rows:
                if not self._file_matches(number, size, enc_key):
                    conn.execute("DELETE FROM segments WHERE number = ?", (number,))

            known = {
                f"{row[0]}.seg"
                for row in conn.execute("SELECT number FROM segments")
            }
        for entry in self.segments_dir.glob("*.seg"):
            if entry.name not in known:
                try:
                    entry.unlink()
                except OSError:
                    pass

    def _file_matches(self, number: int, size: int, enc_key: Optional[str]) -> bool:
        """Whether the on-disk file plausibly holds the catalogued segment.

        ``size`` is the plaintext length; an encrypted file additionally
        carries the magic header, nonce and GCM tag.  The full GCM tag is
        verified lazily at read time, not on every startup.
        """
        path = self.segment_path(number)
        try:
            if enc_key is None:
                return path.is_file() and path.stat().st_size == size
            if not path.is_file() or path.stat().st_size != segment_file_size(size):
                return False
            with open(path, "rb") as handle:
                return handle.read(len(SEGMENT_MAGIC)) == SEGMENT_MAGIC
        except OSError:
            return False

    # ------------------------------------------------------------ transactions

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        assert self._conn is not None, "Store.open() not called"
        with self._lock:
            conn = self._conn
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            else:
                conn.execute("COMMIT")

    def _read(self, sql: str, params: tuple = ()) -> list:
        assert self._conn is not None, "Store.open() not called"
        with self._lock:
            try:
                return self._conn.execute(sql, params).fetchall()
            except BaseException:
                # A failed read can leave the implicit transaction open; the
                # next BEGIN IMMEDIATE would then fail.  Reset defensively.
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    # ---------------------------------------------------------------- queries

    def segment_path(self, number: int) -> Path:
        return self.segments_dir / f"{number}.seg"

    def new_spool_path(self, number: int) -> Path:
        return self.tmp_dir / f"{number}.{secrets.token_hex(8)}.part"

    def segment(self, number: int) -> Optional[Segment]:
        rows = self._read(
            "SELECT number, size, sha256, received_at, enc_key FROM segments"
            " WHERE number = ?",
            (number,),
        )
        return _segment(rows[0]) if rows else None

    def segment_numbers(self) -> list[int]:
        return [
            row[0]
            for row in self._read("SELECT number FROM segments ORDER BY number")
        ]

    def oldest_segment(self) -> Optional[int]:
        row = self._read("SELECT MIN(number) FROM segments")[0][0]
        return int(row) if row is not None else None

    def buffer_state(self) -> dict:
        """One consistent read of the whole ring, for status responses."""
        with self._transaction() as conn:
            rows = conn.execute(
                "SELECT number, size FROM segments ORDER BY number"
            ).fetchall()
        return {
            "numbers": [row[0] for row in rows],
            "sizes": {row[0]: row[1] for row in rows},
        }

    def holds(self) -> list[Hold]:
        rows = self._read(
            "SELECT id, start_number, end_number, created_at FROM holds"
            " ORDER BY created_at, id"
        )
        return [_hold(row) for row in rows]

    def hold(self, hold_id: str) -> Optional[Hold]:
        rows = self._read(
            "SELECT id, start_number, end_number, created_at FROM holds WHERE id = ?",
            (hold_id,),
        )
        return _hold(rows[0]) if rows else None

    def snapshot(self) -> dict:
        with self._transaction() as conn:
            numbers = [
                row[0] for row in conn.execute("SELECT number FROM segments ORDER BY number")
            ]
            hold_rows = conn.execute(
                "SELECT id, start_number, end_number, created_at FROM holds"
                " ORDER BY created_at, id"
            ).fetchall()
            return {
                "slot_count": self.slot_count,
                "used_slots": len(numbers),
                "free_slots": self.slot_count - len(numbers),
                "segments": {
                    "count": len(numbers),
                    "first": numbers[0] if numbers else None,
                    "last": numbers[-1] if numbers else None,
                },
                "holds": [self._hold_view(conn, _hold(row)) for row in hold_rows],
            }

    def hold_view(self, hold: Hold) -> dict:
        with self._transaction() as conn:
            fresh = conn.execute(
                "SELECT id, start_number, end_number, created_at FROM holds WHERE id = ?",
                (hold.id,),
            ).fetchone()
            if fresh is None:
                raise ApiError(404, "hold_not_found", f"no hold {hold.id!r}")
            return self._hold_view(conn, _hold(fresh))

    def _hold_view(self, conn: sqlite3.Connection, hold: Hold) -> dict:
        stored = [
            row[0]
            for row in conn.execute(
                "SELECT number FROM segments WHERE number BETWEEN ? AND ? ORDER BY number",
                (hold.start, hold.end),
            )
        ]
        latest = conn.execute("SELECT MAX(number) FROM segments").fetchone()[0]
        # Numbers at or below the newest recorded segment should already exist;
        # anything after it has simply not been recorded yet.
        expected_end = min(hold.end, latest) if latest is not None else hold.start - 1
        present = set(stored)
        missing = [
            number
            for number in range(hold.start, expected_end + 1)
            if number not in present
        ]
        ranges = union_ranges(self._ranges(conn))
        return {
            "id": hold.id,
            "start": hold.start,
            "end": hold.end,
            "size": hold.size,
            "created_at": hold.created_at,
            "retained": len(stored),
            "pending": hold.size - len(stored),
            "missing": missing,
            "complete": not missing and len(stored) == hold.size,
            "retained_ranges": ranges,
            "retained_segments": union_size(ranges),
            "slot_count": self.slot_count,
        }

    # -------------------------------------------------------- key management

    @property
    def encryption_enabled(self) -> bool:
        return self._key_ring is not None

    @property
    def current_key(self) -> Optional[str]:
        return self._current_key

    def key_status(self) -> dict:
        """Current key plus how many stored segments each key still protects.

        This is what an operator checks before retiring an old key from the
        key file: only keys with a zero count (and that are not current) are
        safe to remove.
        """
        rows = self._read(
            "SELECT enc_key, COUNT(*) FROM segments GROUP BY enc_key"
        )
        by_key: dict[str, int] = {}
        plaintext = 0
        for enc_key, count in rows:
            if enc_key is None:
                plaintext = count
            else:
                by_key[enc_key] = count
        return {
            "encryption_enabled": self.encryption_enabled,
            "current_key": self._current_key,
            "available_keys": self._key_ring.names() if self._key_ring else [],
            "segments_by_key": by_key,
            "plaintext_segments": plaintext,
            "max_segment_bytes": self.max_segment_bytes,
        }

    def rotate_key(self, name: str) -> dict:
        """Make ``name`` the active key for segments committed from now on.

        The key file is re-read first so keys published since startup become
        selectable.  In-flight uploads are not waited for: each segment is
        sealed with whichever key is active when its commit runs.
        """
        if self._key_ring is None:
            raise ApiError(
                409,
                "encryption_not_configured",
                "this service runs without a key file; key rotation is"
                " unavailable",
            )
        try:
            self._key_ring.reload()
        except KeyFileError as exc:
            raise ApiError(422, "key_file_invalid", str(exc)) from exc
        if self._key_ring.get(name) is None:
            raise ApiError(
                404,
                "key_not_found",
                f"no key named {name!r} in {self._key_ring.path}",
                available_keys=self._key_ring.names(),
            )
        with self._transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO meta(key, value)"
                " VALUES ('current_key', ?)",
                (name,),
            )
            self._current_key = name
        return self.key_status()

    # ------------------------------------------------------------- hold rules

    @staticmethod
    def _ranges(conn: sqlite3.Connection) -> list[tuple[int, int]]:
        return [
            (row[0], row[1])
            for row in conn.execute("SELECT start_number, end_number FROM holds")
        ]

    @staticmethod
    def _validate_hold(
        conn: sqlite3.Connection, start: int, end: int, slot_count: int
    ) -> dict:
        if start < 0:
            raise ApiError(422, "invalid_start", "start must be >= 0")
        if end < start:
            raise ApiError(
                422, "invalid_range", "end must be greater than or equal to start"
            )

        row = conn.execute(
            "SELECT number, size FROM segments WHERE number >= ? ORDER BY number LIMIT 1",
            (start,),
        ).fetchone()
        if row is None:
            latest = conn.execute("SELECT MAX(number) FROM segments").fetchone()[0]
            raise ApiError(
                409,
                "start_not_recorded",
                f"segment {start} has not been recorded yet; a hold must start at"
                " a recorded segment number",
                start=start,
                latest_recorded=latest,
            )
        if row[0] != start:
            # Starting at a number newer than `start` would silently claim a
            # segment that was already overwritten.
            raise ApiError(
                409,
                "start_overwritten",
                f"segment {start} is no longer in the buffer (it was overwritten);"
                f" the oldest retained segment is {row[0]}",
                start=start,
                oldest_available=row[0],
            )
        latest = conn.execute("SELECT MAX(number) FROM segments").fetchone()[0]

        # Every number up to the newest recorded segment must still be present;
        # a hole there means the segment was overwritten after recording.
        upper = min(end, latest)
        present = {
            row[0]
            for row in conn.execute(
                "SELECT number FROM segments WHERE number BETWEEN ? AND ?",
                (start, upper),
            )
        }
        missing = [n for n in range(start, upper + 1) if n not in present]
        if missing:
            raise ApiError(
                409,
                "range_overwritten",
                "segments inside the requested range have already been overwritten",
                start=start,
                end=end,
                missing=missing[:64],
            )

        ranges = Store._ranges(conn)
        needed = union_size(ranges + [(start, end)])
        if needed > slot_count:
            raise ApiError(
                409,
                "capacity_exceeded",
                "active holds would need more distinct segments than there are"
                " slots (future segment numbers count as well)",
                required_segments=needed,
                slot_count=slot_count,
            )
        recorded_in_range = int(
            conn.execute(
                "SELECT COUNT(*) FROM segments WHERE number BETWEEN ? AND ?",
                (start, end),
            ).fetchone()[0]
        )
        return {
            "required_segments": needed,
            "recorded_in_range": recorded_in_range,
            "slot_count": slot_count,
        }

    def create_hold(self, start: int, end: int) -> tuple[Hold, dict]:
        with self._transaction() as conn:
            plan = self._validate_hold(conn, start, end, self.slot_count)
            hold_id = "h_" + secrets.token_urlsafe(9)
            now = time.time()
            conn.execute(
                "INSERT INTO holds(id, start_number, end_number, created_at)"
                " VALUES (?,?,?,?)",
                (hold_id, start, end, now),
            )
            return Hold(hold_id, start, end, now), plan

    def release_hold(self, hold_id: str) -> None:
        with self._transaction() as conn:
            if conn.execute(
                "SELECT 1 FROM holds WHERE id = ?", (hold_id,)
            ).fetchone() is None:
                raise ApiError(404, "hold_not_found", f"no hold {hold_id!r}")
            conn.execute("DELETE FROM holds WHERE id = ?", (hold_id,))

    # ---------------------------------------------------------------- uploads

    def new_spool(self, number: int) -> SpoolWriter:
        """Open a spool file for one in-flight upload.

        With encryption enabled the spool is sealed record-by-record under
        an ephemeral key that exists only in memory, so staging never writes
        plaintext to disk.
        """
        if number < 0:
            raise ApiError(422, "invalid_number", "segment number must be >= 0")
        return SpoolWriter(self.new_spool_path(number), self.encryption_enabled)

    def ingest(
        self,
        number: int,
        chunks: Iterable[bytes],
        expected_sha256: Optional[str] = None,
    ) -> IngestOutcome:
        spool = self.new_spool(number)
        digest = hashlib.sha256()
        size = 0
        try:
            for chunk in chunks:
                if not chunk:
                    continue
                size += len(chunk)
                if self.max_segment_bytes and size > self.max_segment_bytes:
                    raise ApiError(
                        413,
                        "segment_too_large",
                        f"segment exceeds the {self.max_segment_bytes}-byte limit",
                    )
                digest.update(chunk)
                spool.write(chunk)
            spool.close()
            if size == 0:
                raise ApiError(422, "empty_segment", "segment body is empty")
            sha256 = digest.hexdigest()
            if expected_sha256 and sha256 != expected_sha256.strip().lower():
                raise ApiError(
                    422,
                    "checksum_mismatch",
                    "uploaded body does not match the supplied sha256",
                    expected=expected_sha256,
                    actual=sha256,
                )
            return self.commit_upload(number, spool, size, sha256)
        finally:
            spool.close()
            spool.path.unlink(missing_ok=True)

    def commit_upload(
        self, number: int, spool: SpoolWriter, size: int, sha256: str
    ) -> IngestOutcome:
        """Commit a fully spooled segment.  Takes ownership of ``spool``."""
        try:
            result = self._commit_segment(number, spool, size, sha256)
        finally:
            spool.path.unlink(missing_ok=True)
        return result

    def _sync_dir(self) -> None:
        try:
            fd = os.open(self.segments_dir, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    def _commit_segment(
        self, number: int, spool: SpoolWriter, size: int, sha256: str
    ) -> IngestOutcome:
        # Serialise the per-segment-number check with the hashing of a
        # concurrent duplicate upload, otherwise two writers could both pass it
        # and then contend for the node's single content file.
        with self._number_locks.acquire(number):
            return self._commit_segment_locked(number, spool, size, sha256)

    def _commit_segment_locked(
        self, number: int, spool: SpoolWriter, size: int, sha256: str
    ) -> IngestOutcome:
        victim: Optional[Segment] = None
        created: Optional[Segment] = None
        staging: Optional[Path] = None
        try:
            with self._transaction() as conn:
                existing = conn.execute(
                    "SELECT number, size, sha256, received_at, enc_key"
                    " FROM segments WHERE number = ?",
                    (number,),
                ).fetchone()
                if existing is not None:
                    current = _segment(existing)
                    if current.size == size and current.sha256 == sha256:
                        # Idempotent retry: these exact bytes are already
                        # retained.  Comparison runs over plaintext size and
                        # hash, so it holds across key rotations too.
                        return IngestOutcome(current, (), duplicate=True)
                    raise ApiError(
                        409,
                        "segment_conflict",
                        f"segment {number} is already retained with different"
                        " content",
                        stored_size=current.size,
                        stored_sha256=current.sha256,
                    )

                oldest = conn.execute("SELECT MIN(number) FROM segments").fetchone()[0]
                if oldest is not None and number < oldest:
                    raise ApiError(
                        409,
                        "segment_already_overwritten",
                        f"segment {number} predates the buffer window and was"
                        " overwritten; the recorder must not go backwards",
                        number=number,
                        oldest_retained=oldest,
                    )

                count = int(conn.execute("SELECT COUNT(*) FROM segments").fetchone()[0])
                if count >= self.slot_count:
                    victim = self._oldest_unprotected(conn)
                    if victim is None:
                        raise ApiError(
                            507,
                            "buffer_full",
                            "every slot holds a retained segment; release a hold"
                            " before more segments can be accepted",
                            slot_count=self.slot_count,
                        )
                    conn.execute("DELETE FROM segments WHERE number = ?", (victim.number,))

                # Seal the upload with whichever key is active right now, then
                # rename the complete file into place before committing the
                # row.  A crash between rename and COMMIT leaves an orphan
                # that startup reconciliation removes; a failed INSERT rolls
                # back and the old victim row/file (unlinked only after
                # commit) remain intact.
                if self._key_ring is not None:
                    key = self._key_ring.get(self._current_key)
                    if key is None:
                        # Cannot happen after open() validated the key set.
                        raise ApiError(
                            500,
                            "key_unavailable",
                            "the active encryption key is not loaded",
                        )
                    staging = self.new_spool_path(number)
                    plaintext = b"".join(spool.iter_plaintext())
                    encrypt_segment_file(key, number, plaintext, staging)
                    os.replace(staging, self.segment_path(number))
                    enc_key: Optional[str] = self._current_key
                else:
                    os.replace(spool.path, self.segment_path(number))
                    enc_key = None
                received_at = time.time()
                conn.execute(
                    "INSERT INTO segments(number, size, sha256, received_at, enc_key)"
                    " VALUES (?,?,?,?,?)",
                    (number, size, sha256, received_at, enc_key),
                )
                created = Segment(number, size, sha256, received_at, enc_key)
        finally:
            if staging is not None:
                staging.unlink(missing_ok=True)

        self._sync_dir()
        if victim is not None:
            try:
                self.segment_path(victim.number).unlink()
            except OSError:
                pass
            self._sync_dir()
        assert created is not None
        return IngestOutcome(created, (victim,) if victim else (), duplicate=False)

    @staticmethod
    def _oldest_unprotected(conn: sqlite3.Connection) -> Optional[Segment]:
        ranges = Store._ranges(conn)
        for row in conn.execute(
            "SELECT number, size, sha256, received_at, enc_key FROM segments"
            " ORDER BY number"
        ):
            candidate = _segment(row)
            if not _covered(ranges, candidate.number):
                return candidate
        return None

    # --------------------------------------------------------------- retrieval

    def recorded_in_hold(self, hold_id: str) -> tuple[Hold, list[int]]:
        hold = self.hold(hold_id)
        if hold is None:
            raise ApiError(404, "hold_not_found", f"no hold {hold_id!r}")
        numbers = [
            row[0]
            for row in self._read(
                "SELECT number FROM segments WHERE number BETWEEN ? AND ? ORDER BY number",
                (hold.start, hold.end),
            )
        ]
        return hold, numbers

    def open_segment_in_hold(
        self, hold_id: str, number: int
    ) -> tuple[Hold, Segment, object]:
        """Validate and open the segment while holding the catalogue lock.

        Opening the file before releasing the lock guarantees that a concurrent
        hold release plus eviction cannot unlink the path between validation and
        open; the returned handle stays readable even if the file is later
        unlinked.  Encrypted segments are authenticated and decrypted under
        the same lock, so callers always read the original plaintext bytes
        regardless of which key protects the file.
        """
        assert self._conn is not None, "Store.open() not called"
        with self._lock:
            row = self._conn.execute(
                "SELECT id, start_number, end_number, created_at FROM holds WHERE id = ?",
                (hold_id,),
            ).fetchone()
            if row is None:
                raise ApiError(404, "hold_not_found", f"no hold {hold_id!r}")
            hold = _hold(row)
            if not (hold.start <= number <= hold.end):
                raise ApiError(
                    403,
                    "not_in_hold",
                    f"segment {number} is outside hold {hold_id}",
                    hold_start=hold.start,
                    hold_end=hold.end,
                )
            row = self._conn.execute(
                "SELECT number, size, sha256, received_at, enc_key FROM segments"
                " WHERE number = ?",
                (number,),
            ).fetchone()
            if row is None:
                raise ApiError(
                    404, "segment_not_found", f"segment {number} is not recorded"
                )
            segment = _segment(row)
            if segment.enc_key is None:
                try:
                    handle = open(self.segment_path(number), "rb")
                except OSError:
                    raise ApiError(
                        410, "segment_lost", f"segment {number} is no longer available"
                    ) from None
                return hold, segment, handle
            key = self._key_ring.get(segment.enc_key) if self._key_ring else None
            if key is None:
                raise ApiError(
                    410,
                    "segment_lost",
                    f"segment {number} is protected with key"
                    f" {segment.enc_key!r}, which is not loaded",
                )
            try:
                plaintext = decrypt_segment_file(
                    key, number, self.segment_path(number)
                )
            except SegmentDecryptError:
                raise ApiError(
                    410,
                    "segment_lost",
                    f"segment {number} failed its integrity check",
                ) from None
            return hold, segment, io.BytesIO(plaintext)
