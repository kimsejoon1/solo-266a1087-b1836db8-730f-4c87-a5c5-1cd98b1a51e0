"""Service configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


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
    ``key_file`` points at a local JSON file of named AES-256 keys and
    ``initial_key`` names the key new segments are protected with until the
    operator rotates via the API; the two must be configured together.  When
    encryption is enabled the upload limit is capped at 8 MiB (a lower
    configured limit still wins).
    """

    data_dir: Path = Path("data")
    slot_count: int = 10
    max_segment_bytes: int = 0
    host: str = "0.0.0.0"
    port: int = 8000
    key_file: Optional[Path] = None
    initial_key: Optional[str] = None

    def __post_init__(self) -> None:
        if self.slot_count < 1:
            raise ValueError("slot_count must be >= 1")
        if self.max_segment_bytes < 0:
            raise ValueError("max_segment_bytes must be >= 0")
        if (self.key_file is None) != (self.initial_key is None):
            raise ValueError(
                "key_file and initial_key must be configured together"
                " (KEY_FILE / INITIAL_KEY)"
            )

    @classmethod
    def from_env(cls) -> "Settings":
        data_dir = Path(os.getenv("DATA_DIR", "data")).expanduser()
        slot_count = _env_int("SLOT_COUNT", 10, minimum=1)
        max_segment_bytes = _env_int("MAX_SEGMENT_BYTES", 0, minimum=0)
        key_file_raw = os.getenv("KEY_FILE", "").strip()
        initial_key = os.getenv("INITIAL_KEY", "").strip() or None
        return cls(
            data_dir=data_dir,
            slot_count=slot_count,
            max_segment_bytes=max_segment_bytes,
            host=os.getenv("HOST", "0.0.0.0"),
            port=_env_int("PORT", 8000, minimum=1),
            key_file=Path(key_file_raw).expanduser() if key_file_raw else None,
            initial_key=initial_key,
        )
