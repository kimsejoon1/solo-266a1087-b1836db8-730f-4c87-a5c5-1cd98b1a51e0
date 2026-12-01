"""Service configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _env_int(name: str, default: int, minimum: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


@dataclass(frozen=True)
class Settings:
    """Runtime settings.

    ``slot_count`` is the number of segment slots in the local ring buffer.
    ``max_segment_bytes`` is a safety limit for uploads; 0 means unlimited.
    """

    data_dir: Path = Path("data")
    slot_count: int = 10
    max_segment_bytes: int = 0
    host: str = "0.0.0.0"
    port: int = 8000

    def __post_init__(self) -> None:
        if self.slot_count < 1:
            raise ValueError("slot_count must be >= 1")
        if self.max_segment_bytes < 0:
            raise ValueError("max_segment_bytes must be >= 0")

    @classmethod
    def from_env(cls) -> "Settings":
        data_dir = Path(os.getenv("DATA_DIR", "data")).expanduser()
        slot_count = _env_int("SLOT_COUNT", 10, minimum=1)
        max_segment_bytes = _env_int("MAX_SEGMENT_BYTES", 0, minimum=0)
        return cls(
            data_dir=data_dir,
            slot_count=slot_count,
            max_segment_bytes=max_segment_bytes,
            host=os.getenv("HOST", "0.0.0.0"),
            port=_env_int("PORT", 8000, minimum=1),
        )
