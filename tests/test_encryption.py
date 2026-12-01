"""Static encryption: AES-GCM at rest, key rotation, startup validation."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from app.config import Settings
from app.crypto import (
    SEGMENT_MAGIC,
    KeyFileError,
    KeyRing,
    SegmentDecryptError,
    SpoolWriter,
    decrypt_segment_file,
    segment_file_size,
)
from app.errors import StartupError
from app.main import create_app
from app.store import ENCRYPTION_SEGMENT_LIMIT, Store
from tests.conftest import Service
from tests.test_ingest import upload


def key_b64(seed: bytes) -> str:
    """Deterministic 32-byte key material for tests."""
    return base64.b64encode(hashlib.sha256(seed).digest()).decode()


def write_keys(path: Path, *names: str) -> Path:
    doc = {"keys": {name: key_b64(name.encode()) for name in names}}
    path.write_text(json.dumps(doc))
    return path


@pytest.fixture()
def key_file(tmp_path) -> Path:
    return write_keys(tmp_path / "keys.json", "k1", "k2")


def encrypted_service(service_factory, key_file, name="enc", **kwargs):
    return service_factory(
        name=name, key_file=key_file, initial_key="k1", **kwargs
    )


def hold_covering(client, start: int, end: int | None = None) -> str:
    response = client.post(
        "/holds", json={"start": start, "end": start if end is None else end}
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def fetch(client, hold_id: str, number: int) -> bytes:
    response = client.get(f"/holds/{hold_id}/segments/{number}")
    assert response.status_code == 200, response.text
    return response.content


# --------------------------------------------------------------- encryption


def test_new_segments_are_sealed_at_rest(service_factory, key_file):
    service = encrypted_service(service_factory, key_file)
    client = service.client
    body = b"highly confidential footage" * 16
    assert upload(client, 0, body).status_code == 201

    on_disk = (service.data_dir / "segments" / "0.seg").read_bytes()
    assert on_disk.startswith(SEGMENT_MAGIC)
    assert body not in on_disk
    assert len(on_disk) == segment_file_size(len(body))

    # The staging area holds nothing once the upload committed.
    assert list((service.data_dir / "tmp").iterdir()) == []

    # Retrieval through the original interface returns the original bytes.
    hold_id = hold_covering(client, 0)
    assert fetch(client, hold_id, 0) == body

    status = client.get("/keys").json()
    assert status["encryption_enabled"] is True
    assert status["current_key"] == "k1"
    assert status["segments_by_key"] == {"k1": 1}
    assert status["plaintext_segments"] == 0


def test_spool_file_never_holds_plaintext(tmp_path):
    body = os.urandom(64) + b"a very secret chunk" * 1000
    spool = SpoolWriter(tmp_path / "up.part", encrypt=True)
    spool.write(body[:100])
    spool.write(body[100:])
    spool.close()

    raw = spool.path.read_bytes()
    assert body not in raw
    assert b"a very secret chunk" not in raw
    assert b"".join(spool.iter_plaintext()) == body


def test_spool_roundtrip_handles_multi_record_bodies(tmp_path):
    body = os.urandom((3 << 20) + 17)  # spans several 1 MiB records
    spool = SpoolWriter(tmp_path / "big.part", encrypt=True)
    spool.write(body)
    spool.close()
    assert b"".join(spool.iter_plaintext()) == body


def test_spool_detects_tampering(tmp_path):
    spool = SpoolWriter(tmp_path / "x.part", encrypt=True)
    spool.write(b"some footage bytes")
    spool.close()
    raw = bytearray(spool.path.read_bytes())
    raw[-1] ^= 0xFF
    spool.path.write_bytes(bytes(raw))
    with pytest.raises(SegmentDecryptError):
        b"".join(spool.iter_plaintext())


def test_segment_file_detects_tampering(service_factory, key_file):
    service = encrypted_service(service_factory, key_file)
    client = service.client
    assert upload(client, 0, b"footage").status_code == 201
    hold_id = hold_covering(client, 0)

    path = service.data_dir / "segments" / "0.seg"
    raw = bytearray(path.read_bytes())
    raw[-1] ^= 0xFF
    path.write_bytes(bytes(raw))

    response = client.get(f"/holds/{hold_id}/segments/0")
    assert response.status_code == 410
    assert response.json()["error"] == "segment_lost"


def test_checksum_and_duplicates_are_judged_on_plaintext(service_factory, key_file):
    service = encrypted_service(service_factory, key_file)
    client = service.client
    body = b"plaintext judged bytes"

    good = hashlib.sha256(body).hexdigest()
    bad = upload(client, 0, body, sha256="0" * 64)
    assert bad.status_code == 422
    assert bad.json()["error"] == "checksum_mismatch"

    assert upload(client, 0, body, sha256=good).status_code == 201
    again = upload(client, 0, body, sha256=good)
    assert again.status_code == 200
    assert again.json()["duplicate"] is True

    conflict = upload(client, 0, b"different bytes")
    assert conflict.status_code == 409
    assert conflict.json()["error"] == "segment_conflict"


def test_encryption_caps_upload_size_at_8_mib(service_factory, key_file):
    service = encrypted_service(service_factory, key_file)
    client = service.client
    assert client.get("/keys").json()["max_segment_bytes"] == ENCRYPTION_SEGMENT_LIMIT

    too_big = b"x" * (ENCRYPTION_SEGMENT_LIMIT + 1)
    response = upload(client, 0, too_big)
    assert response.status_code == 413
    assert response.json()["error"] == "segment_too_large"
    assert response.json()["max_segment_bytes"] == ENCRYPTION_SEGMENT_LIMIT


def test_lower_configured_limit_wins_over_encryption_cap(service_factory, key_file):
    service = encrypted_service(
        service_factory, key_file, name="small", max_segment_bytes=4
    )
    client = service.client
    assert client.get("/keys").json()["max_segment_bytes"] == 4
    assert upload(client, 0, b"1234").status_code == 201
    assert upload(client, 1, b"12345").status_code == 413


# ----------------------------------------------------------------- rotation


def test_rotation_applies_to_new_segments_only(service_factory, key_file):
    service = encrypted_service(service_factory, key_file)
    client = service.client
    assert upload(client, 0, b"before-rotation").status_code == 201

    response = client.put("/keys/current", json={"key": "k2"})
    assert response.status_code == 200, response.text
    assert response.json()["current_key"] == "k2"

    assert upload(client, 1, b"after-rotation").status_code == 201

    status = client.get("/keys").json()
    assert status["current_key"] == "k2"
    assert status["segments_by_key"] == {"k1": 1, "k2": 1}

    hold_id = hold_covering(client, 0, 1)
    assert fetch(client, hold_id, 0) == b"before-rotation"
    assert fetch(client, hold_id, 1) == b"after-rotation"


def test_rotation_rejects_unknown_key(service_factory, key_file):
    service = encrypted_service(service_factory, key_file)
    client = service.client
    response = client.put("/keys/current", json={"key": "nope"})
    assert response.status_code == 404
    assert response.json()["error"] == "key_not_found"
    assert sorted(response.json()["available_keys"]) == ["k1", "k2"]
    assert client.get("/keys").json()["current_key"] == "k1"


def test_rotation_is_unavailable_without_encryption(service):
    response = service.client.put("/keys/current", json={"key": "k1"})
    assert response.status_code == 409
    assert response.json()["error"] == "encryption_not_configured"
    status = service.client.get("/keys").json()
    assert status["encryption_enabled"] is False
    assert status["current_key"] is None


def test_key_added_to_file_becomes_selectable(service_factory, tmp_path):
    keys_path = write_keys(tmp_path / "keys.json", "k1")
    service = encrypted_service(service_factory, keys_path)
    client = service.client
    assert client.get("/keys").json()["available_keys"] == ["k1"]

    # The operator publishes a new key, then rotates without a restart.
    write_keys(keys_path, "k1", "k3")
    response = client.put("/keys/current", json={"key": "k3"})
    assert response.status_code == 200, response.text
    assert response.json()["current_key"] == "k3"
    assert upload(client, 0, b"sealed with k3").status_code == 201
    assert client.get("/keys").json()["segments_by_key"] == {"k3": 1}


def test_rotation_does_not_wait_for_inflight_upload(tmp_path, key_file):
    """A segment is sealed with the key active when its commit runs.

    Uses a real uvicorn server: the starlette TestClient cannot overlap a
    streaming request body with a second request.
    """
    import socket

    import httpx
    import uvicorn

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    app = create_app(
        Settings(
            data_dir=tmp_path / "live",
            slot_count=4,
            key_file=key_file,
            initial_key="k1",
        )
    )
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    )
    server_thread = threading.Thread(target=server.run, daemon=True)
    server_thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        with httpx.Client(base_url=base, timeout=10.0) as http:
            deadline = time.monotonic() + 10
            while True:
                try:
                    http.get("/healthz").raise_for_status()
                    break
                except Exception:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(0.05)

            first_sent = threading.Event()
            release = threading.Event()
            outcome: dict = {}

            def body():
                yield b"first-half-"
                first_sent.set()
                assert release.wait(timeout=10)
                yield b"second-half"

            def recorder():
                outcome["response"] = http.put("/segments/7", content=body())

            thread = threading.Thread(target=recorder)
            thread.start()
            assert first_sent.wait(timeout=10)
            # Rotate while the upload is still being received; the rotation
            # must complete without waiting for the upload to finish.
            rotated = http.put("/keys/current", json={"key": "k2"})
            assert rotated.status_code == 200, rotated.text
            release.set()
            thread.join(timeout=10)
            assert not thread.is_alive()

            assert outcome["response"].status_code == 201, outcome["response"].text
            status = http.get("/keys").json()
            assert status["segments_by_key"] == {"k2": 1}

            hold = http.post("/holds", json={"start": 7, "end": 7}).json()
            fetched = http.get(f"/holds/{hold['id']}/segments/7")
            assert fetched.status_code == 200
            assert fetched.content == b"first-half-second-half"
    finally:
        server.should_exit = True
        server_thread.join(timeout=10)


def test_store_level_rotation_mid_spool(tmp_path, key_file):
    """Same rule without HTTP: commit-time key wins, no waiting."""
    ring = KeyRing(key_file)
    store = Store(tmp_path / "data", slot_count=4, key_ring=ring, initial_key="k1")
    store.open()
    try:
        spool = store.new_spool(3)
        spool.write(b"received-before-rotation-")
        store.rotate_key("k2")
        spool.write(b"received-after-rotation")
        spool.close()
        sha = hashlib.sha256(
            b"received-before-rotation-received-after-rotation"
        ).hexdigest()
        store.commit_upload(
            3, spool, len(b"received-before-rotation-received-after-rotation"), sha
        )
        assert store.segment(3).enc_key == "k2"
    finally:
        store.close()


def test_same_bytes_reupload_after_rotation_is_a_duplicate(service_factory, key_file):
    service = encrypted_service(service_factory, key_file)
    client = service.client
    body = b"same bytes across keys"
    assert upload(client, 0, body).status_code == 201
    assert client.put("/keys/current", json={"key": "k2"}).status_code == 200

    again = upload(client, 0, body)
    assert again.status_code == 200
    assert again.json()["duplicate"] is True
    # Still protected by the original key; no re-encryption happened.
    assert client.get("/keys").json()["segments_by_key"] == {"k1": 1}


# ------------------------------------------------------------------ restart


def test_restart_keeps_current_key_and_serves_all_segments(
    service_factory, key_file
):
    service = encrypted_service(service_factory, key_file)
    client = service.client
    assert upload(client, 0, b"sealed-with-k1").status_code == 201
    assert client.put("/keys/current", json={"key": "k2"}).status_code == 200
    assert upload(client, 1, b"sealed-with-k2").status_code == 201
    hold_id = hold_covering(client, 0, 2)  # 2 is still pending at this point

    client = service.restart()

    status = client.get("/keys").json()
    assert status["current_key"] == "k2"
    assert status["segments_by_key"] == {"k1": 1, "k2": 1}
    assert upload(client, 2, b"after-restart").status_code == 201
    assert client.get("/keys").json()["segments_by_key"] == {"k1": 1, "k2": 2}

    assert fetch(client, hold_id, 0) == b"sealed-with-k1"
    assert fetch(client, hold_id, 1) == b"sealed-with-k2"
    assert fetch(client, hold_id, 2) == b"after-restart"


def test_plaintext_segments_stay_readable_after_enabling_encryption(
    service_factory, tmp_path
):
    service = service_factory(name="mixed")
    client = service.client
    assert upload(client, 0, b"plain-zero").status_code == 201
    assert upload(client, 1, b"plain-one").status_code == 201
    hold_id = hold_covering(client, 0, 1)
    service.stop()

    keys_path = write_keys(tmp_path / "keys.json", "k1")
    upgraded = Service(
        service.data_dir, service.slot_count, key_file=keys_path, initial_key="k1"
    )
    upgraded.start()
    try:
        client = upgraded.client
        status = client.get("/keys").json()
        assert status["plaintext_segments"] == 2
        assert status["segments_by_key"] == {}

        assert fetch(client, hold_id, 0) == b"plain-zero"
        assert fetch(client, hold_id, 1) == b"plain-one"

        assert upload(client, 2, b"now-encrypted").status_code == 201
        on_disk = (service.data_dir / "segments" / "2.seg").read_bytes()
        assert on_disk.startswith(SEGMENT_MAGIC)
        status = client.get("/keys").json()
        assert status["plaintext_segments"] == 2
        assert status["segments_by_key"] == {"k1": 1}

        # Duplicate detection spans plaintext and encrypted storage.
        again = upload(client, 0, b"plain-zero")
        assert again.status_code == 200
        assert again.json()["duplicate"] is True
    finally:
        upgraded.stop()


# ----------------------------------------------------- startup key validation


def _dir_listing(data_dir: Path) -> dict:
    return {
        "segments": sorted(p.name for p in (data_dir / "segments").iterdir()),
        "db": (data_dir / "ringbuf.sqlite3").exists(),
    }


def test_startup_fails_when_current_key_is_missing(service_factory, tmp_path):
    keys_path = write_keys(tmp_path / "keys.json", "k1", "k2")
    service = encrypted_service(service_factory, keys_path)
    client = service.client
    assert upload(client, 0, b"footage").status_code == 201
    hold_id = hold_covering(client, 0)
    assert client.put("/keys/current", json={"key": "k2"}).status_code == 200
    service.stop()
    before = _dir_listing(service.data_dir)

    # The operator removed the active key from the file: startup must fail
    # and leave every segment and hold record untouched.
    write_keys(keys_path, "k1")
    broken = Service(
        service.data_dir, service.slot_count, key_file=keys_path, initial_key="k1"
    )
    with pytest.raises(StartupError, match="current key 'k2'"):
        broken.start()
    assert _dir_listing(service.data_dir) == before
    rows = sqlite3.connect(service.data_dir / "ringbuf.sqlite3").execute(
        "SELECT id FROM holds"
    ).fetchall()
    assert rows == [(hold_id,)]

    # Restoring the key lets the service come back with all data intact.
    write_keys(keys_path, "k1", "k2")
    client = broken.start()
    try:
        assert client.get("/keys").json()["current_key"] == "k2"
        assert fetch(client, hold_id, 0) == b"footage"
    finally:
        broken.stop()


def test_startup_fails_when_a_segment_key_is_missing(service_factory, tmp_path):
    keys_path = write_keys(tmp_path / "keys.json", "k1", "k2")
    service = encrypted_service(service_factory, keys_path)
    client = service.client
    assert upload(client, 0, b"old-key-footage").status_code == 201
    assert client.put("/keys/current", json={"key": "k2"}).status_code == 200
    assert upload(client, 1, b"new-key-footage").status_code == 201
    service.stop()
    before = _dir_listing(service.data_dir)

    # k1 still protects segment 0, so dropping it from the file is fatal.
    write_keys(keys_path, "k2")
    broken = Service(
        service.data_dir, service.slot_count, key_file=keys_path, initial_key="k2"
    )
    with pytest.raises(StartupError, match="'k1'"):
        broken.start()
    assert _dir_listing(service.data_dir) == before

    # Once the old key no longer protects anything, it may be retired:
    # here we simulate that by evicting segment 0 first on a healthy boot.
    write_keys(keys_path, "k1", "k2")
    client = broken.start()
    for number in range(2, 6):  # capacity 4: evicts 0 then 1
        assert upload(client, number, f"fresh-{number}".encode()).status_code == 201
    assert client.get("/keys").json()["segments_by_key"] == {"k2": 4}
    broken.stop()

    write_keys(keys_path, "k2")
    client = broken.start()
    try:
        status = client.get("/keys").json()
        assert status["current_key"] == "k2"
        assert status["available_keys"] == ["k2"]
        assert status["segments_by_key"] == {"k2": 4}
    finally:
        broken.stop()


def test_startup_fails_when_key_file_vanishes_but_data_is_encrypted(
    service_factory, tmp_path
):
    keys_path = write_keys(tmp_path / "keys.json", "k1")
    service = encrypted_service(service_factory, keys_path)
    assert upload(service.client, 0, b"footage").status_code == 201
    service.stop()
    before = _dir_listing(service.data_dir)

    no_keys = Service(service.data_dir, service.slot_count)  # no KEY_FILE
    with pytest.raises(StartupError, match="KEY_FILE"):
        no_keys.start()
    assert _dir_listing(service.data_dir) == before


def test_startup_fails_when_initial_key_is_not_in_file(tmp_path):
    keys_path = write_keys(tmp_path / "keys.json", "k1")
    store = Store(
        tmp_path / "data",
        slot_count=4,
        key_ring=KeyRing(keys_path),
        initial_key="missing",
    )
    with pytest.raises(StartupError, match="current key 'missing'"):
        store.open()


# ------------------------------------------------------------- key file rules


def test_key_file_must_be_valid(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    with pytest.raises(KeyFileError):
        KeyRing(bad)

    short = tmp_path / "short.json"
    short.write_text(json.dumps({"keys": {"k1": base64.b64encode(b"tiny").decode()}}))
    with pytest.raises(KeyFileError, match="32 bytes"):
        KeyRing(short)

    with pytest.raises(KeyFileError):
        KeyRing(tmp_path / "does-not-exist.json")


def test_key_value_must_not_change_under_same_name(tmp_path):
    keys_path = write_keys(tmp_path / "keys.json", "k1")
    ring = KeyRing(keys_path)
    other = base64.b64encode(secrets.token_bytes(32)).decode()
    keys_path.write_text(json.dumps({"keys": {"k1": other}}))
    with pytest.raises(KeyFileError, match="changed"):
        ring.reload()


def test_settings_require_key_file_and_initial_key_together(tmp_path):
    with pytest.raises(ValueError):
        Settings(data_dir=tmp_path, key_file=tmp_path / "keys.json")
    with pytest.raises(ValueError):
        Settings(data_dir=tmp_path, initial_key="k1")


def test_settings_from_environment_with_keys(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "envdata"))
    monkeypatch.setenv("KEY_FILE", str(tmp_path / "keys.json"))
    monkeypatch.setenv("INITIAL_KEY", "main")
    settings = Settings.from_env()
    assert settings.key_file == tmp_path / "keys.json"
    assert settings.initial_key == "main"


def test_pre_encryption_database_is_migrated(tmp_path, service_factory):
    """A catalogue written by the plaintext-only version keeps working."""
    data_dir = tmp_path / "legacy"
    data_dir.mkdir()
    (data_dir / "segments").mkdir()
    (data_dir / "segments" / "0.seg").write_bytes(b"legacy-plain")
    conn = sqlite3.connect(data_dir / "ringbuf.sqlite3")
    conn.executescript(
        """
        CREATE TABLE segments (
            number INTEGER PRIMARY KEY, size INTEGER NOT NULL,
            sha256 TEXT NOT NULL, received_at REAL NOT NULL
        );
        CREATE TABLE holds (
            id TEXT PRIMARY KEY, start_number INTEGER NOT NULL,
            end_number INTEGER NOT NULL, created_at REAL NOT NULL
        );
        """
    )
    conn.execute(
        "INSERT INTO segments VALUES (?,?,?,?)",
        (0, len(b"legacy-plain"), hashlib.sha256(b"legacy-plain").hexdigest(), 1.0),
    )
    conn.execute("INSERT INTO holds VALUES ('h_old', 0, 0, 1.0)")
    conn.commit()
    conn.close()

    # Plaintext mode: migration adds enc_key/meta, old row stays plaintext.
    service = Service(data_dir, 4)
    client = service.start()
    try:
        assert fetch(client, "h_old", 0) == b"legacy-plain"
        assert client.get("/keys").json()["plaintext_segments"] == 1
        assert upload(client, 1, b"still-plain").status_code == 201
    finally:
        service.stop()

    # Enabling encryption later keeps the migrated plaintext rows readable.
    keys_path = write_keys(tmp_path / "keys.json", "k1")
    upgraded = Service(data_dir, 4, key_file=keys_path, initial_key="k1")
    client = upgraded.start()
    try:
        assert fetch(client, "h_old", 0) == b"legacy-plain"
        status = client.get("/keys").json()
        assert status["plaintext_segments"] == 2
        assert upload(client, 2, b"now-sealed").status_code == 201
        assert client.get("/keys").json()["segments_by_key"] == {"k1": 1}
    finally:
        upgraded.stop()


def test_decrypt_segment_file_rejects_wrong_number(tmp_path):
    ring_path = write_keys(tmp_path / "keys.json", "k1")
    key = KeyRing(ring_path).get("k1")
    from app.crypto import encrypt_segment_file

    encrypt_segment_file(key, 5, b"number-bound", tmp_path / "5.seg")
    with pytest.raises(SegmentDecryptError):
        # The segment number is authenticated: replaying the file under a
        # different number fails the integrity check.
        decrypt_segment_file(key, 6, tmp_path / "5.seg")
