"""Entry point for ``python -m app`` and the container image."""

from __future__ import annotations

import uvicorn

from .config import Settings


def main() -> None:
    settings = Settings.from_env()
    uvicorn.run(
        "app.main:app",
        host=settings.host,
        port=settings.port,
        proxy_headers=False,
        access_log=True,
    )


if __name__ == "__main__":
    main()
