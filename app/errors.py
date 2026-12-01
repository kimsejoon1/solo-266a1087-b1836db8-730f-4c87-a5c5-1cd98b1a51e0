"""Domain errors mapped to HTTP responses."""

from __future__ import annotations

from typing import Any


class ApiError(Exception):
    """An error with an HTTP status and a stable machine-readable code."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        **extra: Any,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.extra = extra


class StartupError(Exception):
    """Fatal problem found while opening the store (e.g. a missing key).

    Raised before any data mutation, so stored segments and hold records are
    left exactly as they were; the process is expected to fail startup.
    """
