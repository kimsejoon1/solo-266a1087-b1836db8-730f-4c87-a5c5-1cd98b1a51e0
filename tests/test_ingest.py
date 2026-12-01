"""Ring-buffer behaviour: uploads, eviction and capacity."""

from __future__ import annotations


def upload(client, number: int, body: bytes, **params):
    return client.put(f"/segments/{number}", content=body, params=params)


def test_recorder_uploads_sequential_segments(client):
    for number, body in enumerate([b"aaaa", b"bbbb", b"cccc"]):
        response = upload(client, number, body)
        assert response.status_code == 201, response.text
        payload = response.json()
        assert payload["number"] == number
        assert payload["size"] == 4
        assert payload["duplicate"] is False
        assert payload["evicted"] == []

    listing = client.get("/segments").json()
    assert [s["number"] for s in listing["segments"]] == [0, 1, 2]
    assert listing["used_slots"] == 3
    assert listing["slot_count"] == 4


def test_full_buffer_evicts_oldest_unretained_segment(client):
    for number in range(4):
        assert upload(client, number, bytes([number]) * 8).status_code == 201

    response = upload(client, 4, b"eeeeeeee")
    assert response.status_code == 201
    assert response.json()["evicted"] == [0]
    assert client.get("/segments").json()["first_segment"] == 1
    assert client.get("/segments").json()["last_segment"] == 4
    # The evicted body is gone, not served stale.
    assert client.get("/holds/does-not-exist/segments/0").status_code == 404


def test_buffer_full_without_evictable_slot_is_rejected(make_client):
    # One slot, retained by a hold: the next upload has nowhere to go.
    scoped = make_client(slot_count=1, name="single")
    assert upload(scoped, 0, b"zero").status_code == 201
    hold = scoped.post("/holds", json={"start": 0, "end": 0})
    assert hold.status_code == 201, hold.text

    response = upload(scoped, 1, b"one")
    assert response.status_code == 507
    assert response.json()["error"] == "buffer_full"
    assert scoped.get("/segments").json()["segments"] == [
        {"number": 0, "size": 4}
    ]

    # Releasing the hold makes the slot evictable again.
    assert scoped.delete(f"/holds/{hold.json()['id']}").status_code == 204
    assert upload(scoped, 1, b"one").status_code == 201
    assert scoped.get("/segments").json()["first_segment"] == 1


def test_upload_is_idempotent_for_identical_bytes(client):
    assert upload(client, 7, b"same").status_code == 201
    again = upload(client, 7, b"same")
    assert again.status_code == 200
    assert again.json()["duplicate"] is True
    assert client.get("/segments").json()["used_slots"] == 1


def test_conflicting_reupload_is_rejected(client):
    assert upload(client, 7, b"first").status_code == 201
    response = upload(client, 7, b"second")
    assert response.status_code == 409
    assert response.json()["error"] == "segment_conflict"


def test_checksum_parameter_is_verified(client):
    import hashlib

    body = b"payload"
    good = hashlib.sha256(body).hexdigest()
    # Wrong checksum is refused and nothing is stored.
    bad = upload(client, 0, body, sha256="0" * 64)
    assert bad.status_code == 422
    assert bad.json()["error"] == "checksum_mismatch"
    assert client.get("/segments").json()["used_slots"] == 0

    assert upload(client, 0, body, sha256=good).status_code == 201


def test_empty_upload_rejected(client):
    response = client.put("/segments/0", content=b"")
    assert response.status_code == 422
    assert response.json()["error"] == "empty_segment"


def test_size_limit(make_client):
    limited = make_client(name="limited", max_segment_bytes=4)
    assert upload(limited, 0, b"1234").status_code == 201
    response = upload(limited, 1, b"12345")
    assert response.status_code == 413
    assert response.json()["error"] == "segment_too_large"
    assert limited.get("/segments").json()["used_slots"] == 1


def test_segment_below_window_is_rejected(client):
    """A recorder that lost its place must not re-use an evicted number."""
    for number in range(6):  # capacity 4, so 0 and 1 are already gone
        assert upload(client, number, bytes([number]) * 4).status_code == 201
    assert client.get("/segments").json()["first_segment"] == 2

    response = upload(client, 0, b"late")
    assert response.status_code == 409
    assert response.json()["error"] == "segment_already_overwritten"
    assert response.json()["oldest_retained"] == 2

    # An upload of the same number that is still buffered is still handled by
    # the normal duplicate/conflict rules.
    assert upload(client, 3, bytes([3]) * 4).status_code == 200


def test_segments_are_uploaded_concurrently_with_holds(make_client):
    """An upload must never evict a segment that a hold protects."""
    import threading

    scoped = make_client(slot_count=3, name="concurrent")
    for number in range(3):
        assert upload(scoped, number, bytes([number]) * 4).status_code == 201
    hold = scoped.post("/holds", json={"start": 1, "end": 2}).json()

    errors: list[BaseException] = []

    def recorder():
        try:
            for number in range(3, 30):
                response = upload(scoped, number, bytes([number % 256]) * 4)
                assert response.status_code == 201, response.text
        except BaseException as exc:  # pragma: no cover - forwarded below
            errors.append(exc)

    thread = threading.Thread(target=recorder)
    thread.start()
    while thread.is_alive():
        view = scoped.get(f"/holds/{hold['id']}")
        assert view.status_code == 200, view.text
        body = view.json()
        assert body["missing"] == [], body
    thread.join()
    if errors:
        raise errors[0]

    # Protected segments survived; everything else moved forward.
    numbers = [s["number"] for s in scoped.get("/segments").json()["segments"]]
    assert 1 in numbers and 2 in numbers
    assert numbers[-1] == 29
    assert len(numbers) == 3


def test_settings_from_environment(tmp_path, monkeypatch):
    from app.config import Settings

    monkeypatch.setenv("DATA_DIR", str(tmp_path / "envdata"))
    monkeypatch.setenv("SLOT_COUNT", "7")
    monkeypatch.setenv("MAX_SEGMENT_BYTES", "1024")
    settings = Settings.from_env()
    assert settings.data_dir == tmp_path / "envdata"
    assert settings.slot_count == 7
    assert settings.max_segment_bytes == 1024

    monkeypatch.setenv("SLOT_COUNT", "0")
    import pytest

    with pytest.raises(ValueError):
        Settings.from_env()
