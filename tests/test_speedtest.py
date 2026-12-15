"""Speedtest della sonda: con un IPv6 che non porta a Internet la connessione passa subito
all'IPv4, invece di aspettare oltre la durata del test."""
import sys

from conftest import ADDON

sys.path.insert(0, str(ADDON / "probe"))

import probe  # noqa: E402
import socket  # noqa: E402


class _FakeSocket:
    """Socket finto: 'connect' verso un IPv6 va in timeout (come un IPv6 che non porta a Internet)."""
    log = []

    def __init__(self, family, kind, proto):
        self.family = family
        self.timeouts = []

    def settimeout(self, value):
        self.timeouts.append(value)

    def bind(self, addr):
        pass

    def connect(self, addr):
        _FakeSocket.log.append((self.family, addr[0], self.timeouts[-1]))
        if self.family == socket.AF_INET6:
            raise socket.timeout("timed out")

    def close(self):
        pass


def _infos(*addrs):
    return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 443))
            for a in addrs]


def test_speedtest_prefers_ipv4_when_ipv6_is_listed_first(monkeypatch):
    _FakeSocket.log = []
    monkeypatch.setattr(probe.socket, "getaddrinfo", lambda *a, **k: _infos("2606:4700::6810:1", "104.16.1.1"))
    monkeypatch.setattr(probe.socket, "socket", _FakeSocket)
    sock = probe._speed_connect(("speed.cloudflare.com", 443), 15)
    assert sock.family == socket.AF_INET
    assert _FakeSocket.log == [(socket.AF_INET, "104.16.1.1", probe.SPEED_CONNECT_TIMEOUT)]
    assert sock.timeouts[-1] == 15                 # dopo la connessione torna il tempo normale


def test_speedtest_ipv6_only_waits_briefly_then_fails(monkeypatch):
    _FakeSocket.log = []
    monkeypatch.setattr(probe.socket, "getaddrinfo", lambda *a, **k: _infos("2606:4700::6810:1", "2606:4700::6810:2"))
    monkeypatch.setattr(probe.socket, "socket", _FakeSocket)
    try:
        probe._speed_connect(("speed.cloudflare.com", 443), 15)
    except OSError:
        pass
    else:
        raise AssertionError("doveva fallire")
    assert [t for _f, _a, t in _FakeSocket.log] == [probe.SPEED_CONNECT_TIMEOUT] * 2


def test_speedtest_connection_uses_ipv4_first_connect():
    assert probe._speed_conn()._create_connection is probe._speed_connect
