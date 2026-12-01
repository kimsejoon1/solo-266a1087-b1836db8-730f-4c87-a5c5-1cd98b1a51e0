"""FastAPI application exposing the segment recorder API."""

from __future__ import annotations

import hashlib
from contextlib import asynccontextmanager
from typing import Optional

import anyio
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from .config import Settings
from .crypto import KeyRing
from .errors import ApiError
from .store import Store


class HoldRequest(BaseModel):
    start: int = Field(
        ..., description="First segment number to retain; must be recorded"
    )
    end: int = Field(
        ..., description="Last segment number to retain; may be unrecorded"
    )


class KeySwitchRequest(BaseModel):
    key: str = Field(
        ...,
        min_length=1,
        description="Name of a key present in the mounted key file",
    )


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    settings = settings or Settings.from_env()
    key_ring = KeyRing(settings.key_file) if settings.key_file is not None else None
    store = Store(
        settings.data_dir,
        slot_count=settings.slot_count,
        max_segment_bytes=settings.max_segment_bytes,
        key_ring=key_ring,
        initial_key=settings.initial_key,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        store.open()
        try:
            yield
        finally:
            store.close()

    app = FastAPI(
        title="Recorder ring buffer",
        version="1.0.0",
        lifespan=lifespan,
        description=(
            "Single-channel ring-buffer recorder. The recorder uploads "
            "equal-sized, consecutively numbered segments; operators retain "
            "ranges for later retrieval."
        ),
    )
    app.state.settings = settings
    app.state.store = store

    @app.exception_handler(ApiError)
    async def _api_error(_: Request, exc: ApiError) -> JSONResponse:
        body = {"error": exc.code, "message": exc.message}
        body.update(exc.extra)
        return JSONResponse(status_code=exc.status_code, content=body)

    # ------------------------------------------------------------- health/status

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/status")
    def status() -> dict:
        return store.snapshot()

    # --------------------------------------------------------------- segments

    @app.put("/segments/{number}")
    async def put_segment(
        number: int,
        request: Request,
        response: Response,
        sha256: Optional[str] = None,
    ) -> dict:
        if number < 0:
            raise ApiError(422, "invalid_number", "segment number must be >= 0")
        # Reject a segment below the window before spooling its body, so a
        # recorder that lost its place cannot resurrect a re-used slot.
        oldest = await anyio.to_thread.run_sync(store.oldest_segment)
        if oldest is not None and number < oldest:
            existing = await anyio.to_thread.run_sync(store.segment, number)
            if existing is None:
                raise ApiError(
                    409,
                    "segment_already_overwritten",
                    f"segment {number} predates the buffer window and was"
                    " overwritten; the recorder must not go backwards",
                    number=number,
                    oldest_retained=oldest,
                )

        tmp_spool = store.new_spool(number)
        digest = hashlib.sha256()
        size = 0
        try:
            try:
                async for chunk in request.stream():
                    if not chunk:
                        continue
                    size += len(chunk)
                    if (
                        store.max_segment_bytes
                        and size > store.max_segment_bytes
                    ):
                        raise ApiError(
                            413,
                            "segment_too_large",
                            f"segment exceeds the {store.max_segment_bytes}-byte limit",
                            max_segment_bytes=store.max_segment_bytes,
                        )
                    digest.update(chunk)
                    await anyio.to_thread.run_sync(tmp_spool.write, chunk)
                await anyio.to_thread.run_sync(tmp_spool.close)
            finally:
                await anyio.to_thread.run_sync(tmp_spool.close)
            if size == 0:
                raise ApiError(422, "empty_segment", "segment body is empty")
            actual = digest.hexdigest()
            if sha256 is not None and actual != sha256.strip().lower():
                raise ApiError(
                    422,
                    "checksum_mismatch",
                    "uploaded body does not match the supplied sha256",
                    expected=sha256,
                    actual=actual,
                )
            outcome = await anyio.to_thread.run_sync(
                store.commit_upload, number, tmp_spool, size, actual
            )
        finally:
            try:
                if tmp_spool.path.exists():
                    tmp_spool.path.unlink()
            except OSError:
                pass

        response.status_code = 200 if outcome.duplicate else 201
        state = store.buffer_state()
        numbers = state["numbers"]
        return {
            "number": outcome.segment.number,
            "size": outcome.segment.size,
            "sha256": outcome.segment.sha256,
            "duplicate": outcome.duplicate,
            "evicted": [s.number for s in outcome.evicted],
            "first_segment": numbers[0] if numbers else None,
            "last_segment": numbers[-1] if numbers else None,
            "used_slots": len(numbers),
            "slot_count": store.slot_count,
        }

    @app.get("/segments")
    def list_segments() -> dict:
        state = store.buffer_state()
        numbers = state["numbers"]
        sizes = state["sizes"]
        return {
            "segments": [
                {"number": n, "size": sizes[n]} for n in numbers
            ],
            "first_segment": numbers[0] if numbers else None,
            "last_segment": numbers[-1] if numbers else None,
            "used_slots": len(numbers),
            "slot_count": store.slot_count,
            "slot_exhausted": len(numbers) >= store.slot_count,
        }

    # ------------------------------------------------------------------ keys

    @app.get("/keys")
    def list_keys() -> dict:
        """Current key name and how many stored segments each key protects."""
        return store.key_status()

    @app.put("/keys/current")
    def switch_current_key(payload: KeySwitchRequest) -> dict:
        """Rotate the active key to another key from the mounted file.

        Uploads already being received are not waited for; every segment is
        sealed with whichever key is active when its commit runs.
        """
        return store.rotate_key(payload.key)

    # ------------------------------------------------------------------ holds

    @app.post("/holds", status_code=201)
    def create_hold(payload: HoldRequest, response: Response) -> dict:
        hold, plan = store.create_hold(payload.start, payload.end)
        response.headers["Location"] = f"/holds/{hold.id}"
        body = store.hold_view(hold)
        body["required_segments"] = plan["required_segments"]
        return body

    @app.get("/holds")
    def list_holds() -> dict:
        return {"holds": [store.hold_view(h) for h in store.holds()]}

    @app.get("/holds/{hold_id}")
    def get_hold(hold_id: str) -> dict:
        hold = store.hold(hold_id)
        if hold is None:
            raise ApiError(404, "hold_not_found", f"no hold {hold_id!r}")
        return store.hold_view(hold)

    @app.delete("/holds/{hold_id}", status_code=204)
    def delete_hold(hold_id: str) -> Response:
        store.release_hold(hold_id)
        return Response(status_code=204)

    @app.get("/holds/{hold_id}/segments")
    def list_hold_segments(hold_id: str) -> dict:
        hold, numbers = store.recorded_in_hold(hold_id)
        return {
            "id": hold.id,
            "start": hold.start,
            "end": hold.end,
            "recorded": numbers,
            "count": len(numbers),
            "complete": len(numbers) == hold.size,
        }

    @app.get("/holds/{hold_id}/segments/{number}")
    def download_segment(hold_id: str, number: int) -> Response:
        hold, segment, handle = store.open_segment_in_hold(hold_id, number)
        headers = {
            "Content-Length": str(segment.size),
            "X-Segment-Number": str(segment.number),
            "X-Segment-Sha256": segment.sha256,
            "X-Hold-Id": hold.id,
            "Content-Disposition": f'attachment; filename="segment-{segment.number}.bin"',
        }

        def body():
            try:
                while True:
                    chunk = handle.read(1 << 20)
                    if not chunk:
                        break
                    yield chunk
            finally:
                handle.close()

        return StreamingResponse(
            body(), media_type="application/octet-stream", headers=headers
        )

    return app


app = create_app()
