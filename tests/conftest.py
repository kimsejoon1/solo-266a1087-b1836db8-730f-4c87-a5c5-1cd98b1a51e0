"""Shared test fixtures."""

from __future__ import annotations

import warnings
from pathlib import Path

import pytest

warnings.filterwarnings("ignore", category=DeprecationWarning)

from fastapi.testclient import TestClient  # noqa: E402

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402


class Service:
    """A running app plus its data directory, restartable in place."""

    def __init__(self, data_dir: Path, slot_count: int, **kwargs):
        self.data_dir = data_dir
        self.slot_count = slot_count
        self.kwargs = kwargs
        self.client: TestClient | None = None

    def start(self) -> TestClient:
        assert self.client is None
        app = create_app(
            Settings(
                data_dir=self.data_dir, slot_count=self.slot_count, **self.kwargs
            )
        )
        client = TestClient(app)
        client.__enter__()
        self.client = client
        return client

    def stop(self) -> None:
        if self.client is not None:
            self.client.__exit__(None, None, None)
            self.client = None

    def restart(self) -> TestClient:
        self.stop()
        return self.start()


@pytest.fixture()
def service_factory(tmp_path):
    services: list[Service] = []

    def factory(slot_count: int = 4, name: str = "data", **kwargs) -> Service:
        service = Service(tmp_path / name, slot_count, **kwargs)
        service.start()
        services.append(service)
        return service

    yield factory
    for service in reversed(services):
        service.stop()


@pytest.fixture()
def service(service_factory) -> Service:
    return service_factory()


@pytest.fixture()
def client(service) -> TestClient:
    return service.client


@pytest.fixture()
def make_client(service_factory):
    """Return a factory building extra TestClients.

    Each call gets its own data directory unless a name is given.
    """
    counter = {"n": 0}

    def factory(slot_count: int = 4, name: str | None = None, **kwargs) -> TestClient:
        if name is None:
            counter["n"] += 1
            name = f"extra{counter['n']}"
        return service_factory(slot_count=slot_count, name=name, **kwargs).client

    return factory
