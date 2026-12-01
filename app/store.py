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
"""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Optional, Sequence

from .errors import ApiError

_SCHEMA = """
CREATE TABLE IF NOT EXISTS segments (
    number       INTEGER PRIMARY KEY,
    size         INTEGER NOT NULL,
    sha256       TEXT NOT NULL,
    received_at  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS holds (
    id           TEXT PRIMARY KEY,
    start_number INTEGER NOT NULL,
    end_number   INTEGER NOT NULL,
    created_at   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS holds_by_range ON holds(start_number, end_number);
"""


@dataclass(frozen=True)
class Segment:
    number: int
    size: int
    sha256: str
    received_at: float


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
    return Segment(number=row[0], size=row[1], sha256=row[2], received_at=row[3])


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
    ) -> None:
        if slot_count < 1:
            raise ValueError("slot_count must be >= 1")
        if max_segment_bytes < 0:
            raise ValueError("max_segment_bytes must be >= 0")
        self.data_dir = Path(data_dir)
        self.slot_count = slot_count
        self.max_segment_bytes = max_segment_bytes
        self.segments_dir = self.data_dir / "segments"
        self.tmp_dir = self.data_dir / "tmp"
        self.recovery_dir = self.data_dir / "recovery"
        self.db_path = self.data_dir / "ringbuf.sqlite3"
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
            conn.executescript(_SCHEMA)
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
            conn.executescript(_SCHEMA)
        self._conn = conn
        self._reconcile()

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
            rows = conn.execute("SELECT number, size FROM segments").fetchall()
            for number, size in rows:
                path = self.segment_path(number)
                try:
                    good = path.is_file() and path.stat().st_size == size
                except OSError:
                    good = False
                if not good:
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
            "SELECT number, size, sha256, received_at FROM segments WHERE number = ?",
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

    def store_spool(self, number: int, chunks: Iterable[bytes]) -> tuple[Path, int, str]:
        """Write an upload body to a temporary file and hash it."""
        if number < 0:
            raise ApiError(422, "invalid_number", "segment number must be >= 0")
        tmp_path = self.new_spool_path(number)
        digest = hashlib.sha256()
        size = 0
        try:
            with open(tmp_path, "wb") as handle:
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
                    handle.write(chunk)
                handle.flush()
                os.fsync(handle.fileno())
            if size == 0:
                raise ApiError(422, "empty_segment", "segment body is empty")
            return tmp_path, size, digest.hexdigest()
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise

    def ingest(
        self,
        number: int,
        chunks: Iterable[bytes],
        expected_sha256: Optional[str] = None,
    ) -> IngestOutcome:
        tmp_path, size, sha256 = self.store_spool(number, chunks)
        try:
            if expected_sha256 and sha256 != expected_sha256.strip().lower():
                raise ApiError(
                    422,
                    "checksum_mismatch",
                    "uploaded body does not match the supplied sha256",
                    expected=expected_sha256,
                    actual=sha256,
                )
            return self.commit_upload(number, tmp_path, size, sha256)
        finally:
            tmp_path.unlink(missing_ok=True)

    def commit_upload(
        self, number: int, tmp_path: Path, size: int, sha256: str
    ) -> IngestOutcome:
        """Commit a fully spooled segment file.  Takes ownership of ``tmp_path``."""
        tmp_path = Path(tmp_path)
        try:
            result = self._commit_segment(number, tmp_path, size, sha256)
        finally:
            tmp_path.unlink(missing_ok=True)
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
        self, number: int, tmp_path: Path, size: int, sha256: str
    ) -> IngestOutcome:
        # Serialise the per-segment-number check with the hashing of a
        # concurrent duplicate upload, otherwise two writers could both pass it
        # and then contend for the node's single content file.
        with self._number_locks.acquire(number):
            return self._commit_segment_locked(number, tmp_path, size, sha256)

    def _commit_segment_locked(
        self, number: int, tmp_path: Path, size: int, sha256: str
    ) -> IngestOutcome:
        victim: Optional[Segment] = None
        created: Optional[Segment] = None
        with self._transaction() as conn:
            existing = conn.execute(
                "SELECT number, size, sha256, received_at FROM segments WHERE number = ?",
                (number,),
            ).fetchone()
            if existing is not None:
                current = _segment(existing)
                if current.size == size and current.sha256 == sha256:
                    # Idempotent retry: these exact bytes are already retained.
                    return IngestOutcome(current, (), duplicate=True)
                raise ApiError(
                    409,
                    "segment_conflict",
                    f"segment {number} is already retained with different content",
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

            # Rename the complete upload into place before committing the row.
            # A crash between rename and COMMIT leaves an orphan that startup
            # reconciliation removes; a failed INSERT rolls back and the old
            # victim row/file (unlinked only after commit) remain intact.
            os.replace(tmp_path, self.segment_path(number))
            received_at = time.time()
            conn.execute(
                "INSERT INTO segments(number, size, sha256, received_at)"
                " VALUES (?,?,?,?)",
                (number, size, sha256, received_at),
            )
            created = Segment(number, size, sha256, received_at)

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
            "SELECT number, size, sha256, received_at FROM segments ORDER BY number"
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
        unlinked.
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
                "SELECT number, size, sha256, received_at FROM segments"
                " WHERE number = ?",
                (number,),
            ).fetchone()
            if row is None:
                raise ApiError(
                    404, "segment_not_found", f"segment {number} is not recorded"
                )
            segment = _segment(row)
            try:
                handle = open(self.segment_path(number), "rb")
            except OSError:
                raise ApiError(
                    410, "segment_lost", f"segment {number} is no longer available"
                ) from None
            return hold, segment, handle
