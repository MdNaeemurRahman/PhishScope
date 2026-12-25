import socket

import pytest


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Tests run offline: any attempt to open a connection or resolve a name fails."""

    def refuse(*args, **kwargs):
        raise AssertionError("a test tried to use the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "sendto", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


@pytest.fixture
def anyio_backend():
    return "asyncio"
