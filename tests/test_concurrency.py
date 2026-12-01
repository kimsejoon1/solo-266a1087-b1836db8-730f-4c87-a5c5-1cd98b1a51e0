"""Concurrency: holds and releases racing the recorder.

These drive the service through several threads at once.  The starlette
``TestClient`` runs each request on a shared portal and can serialise or
interleave requests in ways a real server would not, so the race is asserted
against the domain rules rather than replaying a specific interleaving.
"""

from __future__ import annotations

import threading
import time

from tests.test_ingest import upload


def test_concurrent_uploads_and_hold_requests(service_factory):
    """Hammers the service from several threads and checks the invariants.

    Invariants checked after the race:
      * used slots never exceed the configured count
      * every surviving hold lists no overwritten segment
      * everything a surviving hold promises is still buffered
    """
    scoped = service_factory(slot_count=6, name="race").client
    errors: list[BaseException] = []
    accepted: list[dict] = []
    slots = 6
    deadline = time.monotonic() + 2.0

    for number in range(slots):
        assert upload(scoped, number, f"s{number}".encode()).status_code == 201

    def recorder():
        try:
            number = slots
            while time.monotonic() < deadline:
                response = upload(scoped, number, f"s{number}".encode())
                assert response.status_code in (201, 200, 507), response.text
                if response.status_code != 507:
                    number += 1
        except BaseException as exc:  # pragma: no cover - forwarded below
            errors.append(exc)

    def operator():
        try:
            start = 3
            while time.monotonic() < deadline:
                response = scoped.post(
                    "/holds", json={"start": start, "end": start + 2}
                )
                if response.status_code == 201:
                    hold = response.json()
                    accepted.append(hold)
                    # Release every other hold immediately to make room.
                    if len(accepted) % 2 == 0:
                        released = scoped.delete(f"/holds/{hold['id']}")
                        assert released.status_code == 204
                else:
                    assert response.status_code == 409, response.text
                    assert response.json()["error"] in (
                        "start_not_recorded",
                        "capacity_exceeded",
                        "start_overwritten",
                        "range_overwritten",
                    ), response.text
                start += 1
        except BaseException as exc:  # pragma: no cover - forwarded below
            errors.append(exc)

    threads = [threading.Thread(target=recorder)]
    threads += [threading.Thread(target=operator) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=90)
        assert not thread.is_alive(), "worker did not finish; possible deadlock"

    if errors:
        raise errors[0]
    assert accepted, "no hold was ever accepted; the race was not exercised"

    listing = scoped.get("/segments").json()
    numbers = [s["number"] for s in listing["segments"]]
    assert len(numbers) <= slots
    assert listing["used_slots"] == len(numbers)

    for hold in scoped.get("/holds").json()["holds"]:
        assert hold["missing"] == [], hold
        for number in range(hold["start"], min(hold["end"], numbers[-1]) + 1):
            assert number in numbers


def test_store_race_without_http_layer(tmp_path):
    """The same race at the storage layer, without any test-client portal."""
    from app.errors import ApiError
    from app.store import Store

    store = Store(tmp_path / "race", slot_count=6)
    store.open()
    try:
        for number in range(6):
            store.ingest(number, [f"s{number}".encode()], None)

        errors: list[BaseException] = []
        deadline = time.monotonic() + 1.0

        def recorder():
            try:
                number = 6
                while time.monotonic() < deadline:
                    try:
                        store.ingest(number, [b"x"], None)
                    except ApiError as exc:
                        assert exc.code == "buffer_full", exc.code
                    else:
                        number += 1
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        def operator():
            try:
                start = 3
                while time.monotonic() < deadline:
                    try:
                        hold, _ = store.create_hold(start, start + 2)
                    except ApiError:
                        pass
                    else:
                        if start % 2 == 0:
                            store.release_hold(hold.id)
                    start += 1
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=recorder)]
        threads += [threading.Thread(target=operator) for _ in range(3)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
            assert not thread.is_alive(), "store worker deadlocked"
        if errors:
            raise errors[0]

        numbers = store.segment_numbers()
        assert len(numbers) <= 6
        for hold in store.holds():
            view = store.hold_view(hold)
            assert view["missing"] == [], view
            for number in range(hold.start, min(hold.end, numbers[-1]) + 1):
                assert number in numbers
    finally:
        store.close()
