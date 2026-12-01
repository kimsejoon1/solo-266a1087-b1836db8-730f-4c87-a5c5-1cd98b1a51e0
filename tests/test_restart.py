"""State survives a process restart."""

from __future__ import annotations

from tests.test_ingest import upload


def test_segments_and_holds_survive_restart(service):
    client = service.client
    for number in range(4):
        assert upload(client, number, f"seg-{number}".encode()).status_code == 201
    hold = client.post("/holds", json={"start": 1, "end": 4}).json()

    client = service.restart()

    assert client.get("/segments").json()["segments"] == [
        {"number": number, "size": len(f"seg-{number}".encode())}
        for number in range(4)
    ]
    view = client.get(f"/holds/{hold['id']}").json()
    assert view["start"] == 1 and view["end"] == 4
    assert view["retained"] == 3
    assert view["pending"] == 1
    response = client.get(f"/holds/{hold['id']}/segments/2")
    assert response.status_code == 200
    assert response.content == b"seg-2"


def test_restart_preserves_protection(service):
    client = service.client
    for number in range(4):
        assert upload(client, number, f"seg-{number}".encode()).status_code == 201
    client.post("/holds", json={"start": 0, "end": 3})

    client = service.restart()
    # All four slots are protected, so an upload is refused rather than
    # overwriting retained footage.
    assert upload(client, 4, b"seg-4").status_code == 507

    # Releasing after the restart makes progress possible again.
    hold_id = client.get("/holds").json()["holds"][0]["id"]
    assert client.delete(f"/holds/{hold_id}").status_code == 204
    assert upload(client, 4, b"seg-4").status_code == 201


def test_released_hold_stays_released_after_restart(service):
    client = service.client
    upload(client, 0, b"seg-0")
    hold = client.post("/holds", json={"start": 0, "end": 0}).json()
    assert client.delete(f"/holds/{hold['id']}").status_code == 204

    client = service.restart()
    assert client.get("/holds").json()["holds"] == []
    assert client.get(f"/holds/{hold['id']}").status_code == 404


def test_partial_uploads_are_discarded_on_restart(service):
    client = service.client
    upload(client, 0, b"seg-0")
    spool = service.data_dir / "tmp" / "1.abcd.part"
    spool.parent.mkdir(parents=True, exist_ok=True)
    spool.write_bytes(b"half")

    client = service.restart()
    assert not spool.exists()
    assert client.get("/segments").json()["segments"] == [{"number": 0, "size": 5}]


def test_orphan_segment_files_are_swept(service):
    client = service.client
    upload(client, 0, b"seg-0")
    orphan = service.data_dir / "segments" / "999.seg"
    orphan.write_bytes(b"orphan")

    client = service.restart()
    assert not orphan.exists()
    assert client.get("/segments").json()["segments"] == [{"number": 0, "size": 5}]
