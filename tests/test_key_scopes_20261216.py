"""API key scopes + expiry (2026-12-16, production-readiness piece 2).

A portal key can be limited to one surface ('chat' for chat
completions, 'mcp' for the MCP tool guard) and given an expiry.
Existing keys keep full scopes and no expiry. Env/operator keys are
exempt; anonymous demo traffic is unchanged. Presenting a key means
acting as that account, so its limits apply even on the open demo.
"""
import hashlib
import time

import pytest
from fastapi.testclient import TestClient

from verity import config, gateway, store
from verity.gateway import app

client = TestClient(app, raise_server_exceptions=False)

CHAT = {"model": "mock",
        "messages": [{"role": "user", "content": "What are your hours?"}]}
MCP = {"tool_name": "get_weather", "arguments": {"city": "Pune"}}


@pytest.fixture(autouse=True)
def _fresh_db(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setattr(config, "DATABASE_URL", "")
    monkeypatch.setattr(config, "CLIENT_KEYS", [])
    monkeypatch.setattr(config, "MOCK_MODE", True)
    gateway._hits.clear()
    store.init_db()
    yield
    gateway._hits.clear()


def _signup(email="priya@acme.example"):
    r = client.post("/v1/auth/signup", json={
        "email": email, "password": "correct horse 9", "company": "Acme"})
    assert r.status_code == 201
    return r.json()["api_key"]


def _chat(key):
    return client.post("/v1/chat/completions", json=CHAT,
                       headers={"Authorization": f"Bearer {key}"})


def _mcp(key):
    return client.post("/v1/mcp/guard", json=MCP,
                       headers={"Authorization": f"Bearer {key}"})


def test_default_key_full_scopes_no_expiry():
    key = _signup()
    me = client.get("/v1/me").json()
    assert me["api_key_scopes"] == ["chat", "mcp"]
    assert me["api_key_expires_ts"] is None
    assert _chat(key).status_code == 200
    assert _mcp(key).status_code == 200


def test_mcp_only_key_rejected_on_chat():
    _signup()
    r = client.post("/v1/keys/regenerate", json={"scopes": ["mcp"]})
    assert r.status_code == 200
    key = r.json()["api_key"]
    assert r.json()["scopes"] == ["mcp"]
    assert client.get("/v1/me").json()["api_key_scopes"] == ["mcp"]
    denied = _chat(key)
    assert denied.status_code == 403
    assert denied.json()["detail"]["error"] == "insufficient_scope"
    assert _mcp(key).status_code == 200


def test_chat_only_key_rejected_on_mcp():
    _signup()
    key = client.post("/v1/keys/regenerate",
                      json={"scopes": ["chat"]}).json()["api_key"]
    assert _chat(key).status_code == 200
    denied = _mcp(key)
    assert denied.status_code == 403
    assert denied.json()["detail"]["error"] == "insufficient_scope"


def test_regenerate_with_expiry():
    _signup()
    before = time.time()
    r = client.post("/v1/keys/regenerate",
                    json={"scopes": ["chat", "mcp"], "expires_in_days": 90})
    assert r.status_code == 200
    expires = r.json()["expires_ts"]
    assert before + 90 * 86400 <= expires <= time.time() + 90 * 86400
    me = client.get("/v1/me").json()
    assert me["api_key_expires_ts"] == expires
    assert _chat(r.json()["api_key"]).status_code == 200


def test_expired_key_is_dead(monkeypatch):
    _signup()
    user = store.get_user_by_email("priya@acme.example")
    store.revoke_api_keys(user["id"])
    plaintext = "vk-expired-test-key"
    store.issue_api_key(
        user["id"], hashlib.sha256(plaintext.encode()).hexdigest(),
        plaintext[-4:], scopes="chat,mcp", expires_ts=time.time() - 60)
    digest = hashlib.sha256(plaintext.encode()).hexdigest()
    assert store.find_api_key(digest) is None
    # Closed deployment: the expired key no longer authorizes.
    monkeypatch.setattr(config, "CLIENT_KEYS", ["vk-env-key"])
    assert _chat(plaintext).status_code == 401
    assert _mcp(plaintext).status_code == 401


def test_regenerate_validation():
    _signup()
    for body in ({"scopes": ["admin"]}, {"scopes": []},
                 {"scopes": "chat"}, {"expires_in_days": 0},
                 {"expires_in_days": "90"}, {"expires_in_days": True},
                 {"expires_in_days": 99999}):
        r = client.post("/v1/keys/regenerate", json=body)
        assert r.status_code == 400, body
    # The key from signup still works: failed regenerations revoke nothing.
    me = client.get("/v1/me").json()
    assert me["api_key_scopes"] == ["chat", "mcp"]


def test_no_body_regenerate_keeps_defaults():
    _signup()
    r = client.post("/v1/keys/regenerate")
    assert r.status_code == 200
    assert r.json()["scopes"] == ["chat", "mcp"]
    assert r.json()["expires_ts"] is None


def test_env_key_exempt_from_scopes(monkeypatch):
    monkeypatch.setattr(config, "CLIENT_KEYS", ["vk-env-key"])
    assert _chat("vk-env-key").status_code == 200
    assert _mcp("vk-env-key").status_code == 200
