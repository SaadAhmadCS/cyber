"""Ethical guardrails: what may and may not be scanned."""

import asyncio

import pytest

from securipulse import scope as scope_mod
from securipulse.config import Settings
from securipulse.scope import ScopeError, check_scope, normalize_target, verification_token


def run(coro):
    return asyncio.run(coro)


def test_normalize_adds_scheme():
    assert normalize_target("localhost:3000").startswith("http://localhost:3000")


@pytest.mark.parametrize("bad", ["ftp://localhost/", "file:///etc/passwd", "http://user:pw@localhost/", ""])
def test_normalize_rejects(bad):
    with pytest.raises(ScopeError):
        normalize_target(bad)


def test_localhost_allowed():
    d = run(check_scope("http://127.0.0.1:5000"))
    assert d.allowed and d.is_lab


def test_cloud_metadata_always_blocked():
    d = run(check_scope("http://169.254.169.254/latest/meta-data/"))
    assert not d.allowed


def test_metadata_hostname_blocked():
    d = run(check_scope("http://metadata.google.internal/"))
    assert not d.allowed


def test_private_networks_can_be_disabled():
    s = Settings()
    s.allow_private_networks = False
    s.allowed_hosts = set()
    d = run(check_scope("http://10.1.2.3/", s))
    assert not d.allowed and "disabled" in d.reason


def test_public_host_needs_verification(monkeypatch):
    async def fake_resolve(host):
        return ["93.184.216.34"]

    async def no(*a, **k):
        return False

    monkeypatch.setattr(scope_mod, "resolve", fake_resolve)
    monkeypatch.setattr(scope_mod, "_check_file_token", no)
    monkeypatch.setattr(scope_mod, "_check_dns_token", no)
    d = run(check_scope("https://public-site.test/"))
    assert not d.allowed and "ownership" in d.reason.lower()


def test_public_host_with_file_token(monkeypatch):
    async def fake_resolve(host):
        return ["93.184.216.34"]

    async def yes(*a, **k):
        return True

    monkeypatch.setattr(scope_mod, "resolve", fake_resolve)
    monkeypatch.setattr(scope_mod, "_check_file_token", yes)
    d = run(check_scope("https://public-site.test/"))
    assert d.allowed and d.method == "file-token" and not d.is_lab


def test_token_is_deterministic_and_host_bound():
    s = Settings()
    assert verification_token("a.test", s) == verification_token("a.test", s)
    assert verification_token("a.test", s) != verification_token("b.test", s)
    assert verification_token("a.test", s).startswith("sp-")
