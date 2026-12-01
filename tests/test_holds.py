"""Hold (retention) requests, releases and retrieval."""

from __future__ import annotations

import pytest

from tests.test_ingest import upload


def fill(client, numbers):
    for number in numbers:
        assert upload(client, number, f"seg-{number}".encode()).status_code == 201


def scoped_numbers(client):
    return [s["number"] for s in client.get("/segments").json()["segments"]]


def test_hold_accepts_recorded_range_and_pending_end(client):
    fill(client, range(4))  # slots: 0..3 filled, capacity 4

    response = client.post("/holds", json={"start": 2, "end": 5})
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["start"] == 2 and body["end"] == 5
    assert body["size"] == 4
    assert body["retained"] == 2  # segments 2 and 3
    assert body["pending"] == 2  # 4 and 5 not recorded yet
    assert body["missing"] == []
    assert body["complete"] is False
    assert body["required_segments"] == 4
    assert client.get("/holds").json()["holds"][0]["id"] == body["id"]


def test_hold_is_refused_when_range_extends_past_capacity(client):
    fill(client, range(4))
    # 5 distinct numbers would be needed but there are only 4 slots.
    response = client.post("/holds", json={"start": 0, "end": 4})
    assert response.status_code == 409
    assert response.json()["error"] == "capacity_exceeded"
    assert response.json()["required_segments"] == 5
    assert client.get("/holds").json()["holds"] == []


def test_hold_is_refused_when_start_was_overwritten(client):
    fill(client, range(4))
    fill(client, [4, 5])  # evicts 0 and 1

    response = client.post("/holds", json={"start": 0, "end": 5})
    assert response.status_code == 409
    assert response.json()["error"] == "start_overwritten"
    assert response.json()["oldest_available"] == 2

    # A still-buffered start with overwritten numbers inside the range is
    # also refused: retain 2..3, rotate two more segments past them, and the
    # buffer becomes [2, 3, 4, 5] with 2..3 protected and 4..5 untouched.
    protected = client.post("/holds", json={"start": 2, "end": 3})
    assert protected.status_code == 201
    fill(client, [6, 7])  # evicts 4 and 5
    assert scoped_numbers(client) == [2, 3, 6, 7]

    response = client.post("/holds", json={"start": 2, "end": 7})
    assert response.status_code == 409
    assert response.json()["error"] == "range_overwritten"
    assert response.json()["missing"] == [4, 5]
    assert client.get("/holds").json()["holds"][0]["id"] == protected.json()["id"]


def test_hold_is_refused_for_future_start(client):
    fill(client, range(2))
    response = client.post("/holds", json={"start": 5, "end": 9})
    assert response.status_code == 409
    assert response.json()["error"] == "start_not_recorded"
    assert response.json()["latest_recorded"] == 1


def test_hold_validation_errors(client):
    fill(client, range(2))
    bad_range = client.post("/holds", json={"start": 1, "end": 0})
    assert bad_range.status_code == 422
    assert bad_range.json()["error"] == "invalid_range"
    negative = client.post("/holds", json={"start": -1, "end": 2})
    assert negative.status_code == 422


def test_new_hold_counts_against_existing_holds(client):
    fill(client, range(4))
    first = client.post("/holds", json={"start": 0, "end": 1})
    assert first.status_code == 201

    # 0..1 protected; a second hold needs 2..3 -> 4 in total, exactly capacity.
    second = client.post("/holds", json={"start": 2, "end": 3})
    assert second.status_code == 201

    # A third hold would need a 5th distinct segment number.
    third = client.post("/holds", json={"start": 3, "end": 4})
    assert third.status_code == 409
    assert third.json()["required_segments"] == 5


def test_overlapping_holds_share_segments(client):
    fill(client, range(4))
    assert client.post("/holds", json={"start": 0, "end": 2}).status_code == 201
    # Overlaps 1..2; union becomes 0..3 = 4 segments, fits exactly.
    response = client.post("/holds", json={"start": 1, "end": 3})
    assert response.status_code == 201, response.text
    assert response.json()["required_segments"] == 4


def test_accepting_a_hold_does_not_evict_anything(client):
    fill(client, range(4))
    before = client.get("/segments").json()["segments"]
    assert client.post("/holds", json={"start": 0, "end": 1}).status_code == 201
    assert client.get("/segments").json()["segments"] == before


def test_release_removes_only_that_hold(client):
    fill(client, range(4))
    first = client.post("/holds", json={"start": 0, "end": 2}).json()
    second = client.post("/holds", json={"start": 1, "end": 1})
    assert second.status_code == 201
    assert client.delete(f"/holds/{second.json()['id']}").status_code == 204
    assert client.get(f"/holds/{first['id']}").status_code == 200
    assert client.get(f"/holds/{second.json()['id']}").status_code == 404
    # A second release of the same id finds nothing to release.
    assert client.delete(f"/holds/{second.json()['id']}").status_code == 404


def test_release_of_unknown_hold_is_404(client):
    assert client.delete("/holds/nope").status_code == 404


def test_shared_segments_stay_protected_after_one_release(client):
    fill(client, range(4))  # capacity 4
    first = client.post("/holds", json={"start": 0, "end": 2}).json()
    second = client.post("/holds", json={"start": 0, "end": 1}).json()

    assert client.delete(f"/holds/{first['id']}").status_code == 204

    # 0 and 1 are still protected by the second hold: the next two uploads
    # evict 2 and 3, never 0 or 1.
    assert upload(client, 4, b"s4").json()["evicted"] == [2]
    assert upload(client, 5, b"s5").json()["evicted"] == [3]
    response = client.post("/holds", json={"start": 0, "end": 1})
    # Still inside capacity (0..1 plus nothing else) and fully recorded.
    assert response.status_code == 201
    assert response.json()["complete"] is True

    # 0 and 1 are protected by two holds; 4 and 5 can still be rotated, so a
    # sixth upload evicts 4 rather than touching retained footage.
    assert upload(client, 6, b"s6").json()["evicted"] == [4]
    assert scoped_numbers(client)[:2] == [0, 1]

    # Release every hold that covers 0 and 1, then both become evictable.
    for hold in client.get("/holds").json()["holds"]:
        if hold["start"] <= 0 <= hold["end"]:
            assert client.delete(f"/holds/{hold['id']}").status_code == 204
    assert upload(client, 7, b"s7").json()["evicted"] == [0]


def test_retrieve_segments_only_while_held(client):
    fill(client, range(3))
    hold = client.post("/holds", json={"start": 1, "end": 2}).json()

    response = client.get(f"/holds/{hold['id']}/segments/1")
    assert response.status_code == 200
    assert response.content == b"seg-1"
    assert response.headers["x-segment-sha256"] == __import__("hashlib").sha256(
        b"seg-1"
    ).hexdigest()

    outside = client.get(f"/holds/{hold['id']}/segments/0")
    assert outside.status_code == 403
    assert outside.json()["error"] == "not_in_hold"

    unknown = client.get("/holds/nope/segments/1")
    assert unknown.status_code == 404


def test_segment_arriving_later_can_be_retrieved_by_hold(client, service_factory):
    fill(client, range(3))
    hold = client.post("/holds", json={"start": 2, "end": 4}).json()

    not_yet = client.get(f"/holds/{hold['id']}/segments/4")
    assert not_yet.status_code == 404

    for number in (3, 4):
        assert upload(client, number, f"seg-{number}".encode()).status_code == 201
    while True:
        view = client.get(f"/holds/{hold['id']}").json()
        if view["complete"]:
            break
    response = client.get(f"/holds/{hold['id']}/segments/4")
    assert response.status_code == 200
    assert response.content == b"seg-4"


def test_hold_end_is_inclusive(client):
    fill(client, range(3))
    hold = client.post("/holds", json={"start": 1, "end": 2}).json()
    assert hold["size"] == 2
    assert client.get(f"/holds/{hold['id']}/segments/2").status_code == 200


def test_status_reports_ring_and_holds(client):
    fill(client, range(2))
    hold = client.post("/holds", json={"start": 0, "end": 3}).json()
    status = client.get("/status").json()
    assert status["slot_count"] == 4
    assert status["used_slots"] == 2
    assert status["segments"] == {"count": 2, "first": 0, "last": 1}
    assert status["holds"][0]["id"] == hold["id"]


def test_list_recorded_segments_in_hold(client):
    fill(client, range(3))
    hold = client.post("/holds", json={"start": 1, "end": 4}).json()
    listing = client.get(f"/holds/{hold['id']}/segments").json()
    assert listing["recorded"] == [1, 2]
    assert listing["count"] == 2
    assert listing["complete"] is False

    fill(client, [3, 4])
    listing = client.get(f"/holds/{hold['id']}/segments").json()
    assert listing["recorded"] == [1, 2, 3, 4]
    assert listing["complete"] is True

    assert client.get("/holds/nope/segments").status_code == 404


def test_negative_start_rejected(client):
    response = client.post("/holds", json={"start": -3, "end": 2})
    assert response.status_code == 422


def test_single_segment_hold(client):
    fill(client, range(2))
    hold = client.post("/holds", json={"start": 1, "end": 1}).json()
    assert hold["size"] == 1 and hold["complete"] is True
    assert client.get(f"/holds/{hold['id']}/segments/1").content == b"seg-1"
