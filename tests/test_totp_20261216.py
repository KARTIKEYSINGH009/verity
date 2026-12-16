"""TOTP two-factor (2026-12-16, production-readiness piece 2).

Enrollment is setup -> enable with a live code -> recovery codes shown
once. Password login then requires a fresh code: missing and wrong
codes get distinct errors, replays inside the validity window fail,
recovery codes burn on use. Google sign-in is not challenged here.
"""
import pytest
from fastapi.testclient import TestClient

from verity import config, gateway, store, totp
from verity.gateway import app

client = TestClient(app, raise_server_exceptions=False)
EMAIL = "priya@acme.example"
PASSWORD = "correct horse 9"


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


def _signup():
    r = client.post("/v1/auth/signup", json={
        "email": EMAIL, "password": PASSWORD, "company": "Acme"})
    assert r.status_code == 201
    return r


def _login(code=None, password=PASSWORD):
    body = {"email": EMAIL, "password": password}
    if code is not None:
        body["totp_code"] = code
    return client.post("/v1/auth/login", json=body)


def _enroll():
    """Sign up and turn 2FA on. Returns (secret, recovery_codes)."""
    _signup()
    setup = client.post("/v1/me/2fa/setup")
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    assert setup.json()["otpauth_uri"].startswith("otpauth://totp/")
    enable = client.post("/v1/me/2fa/enable",
                         json={"code": totp.code_at(secret)})
    assert enable.status_code == 200
    return secret, enable.json()["recovery_codes"]


def test_totp_rfc6238_vector():
    # RFC 6238 SHA-1 vector: secret "12345678901234567890", t=59.
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert totp.code_at(secret, 59) == "287082"
    assert totp.verify(secret, "287082", timestamp=59) == 1
    assert totp.verify(secret, "287082", timestamp=59, last_step=1) is None
    assert totp.verify(secret, "000000", timestamp=59) is None


def test_enroll_then_login_requires_code():
    secret, recovery = _enroll()
    assert len(recovery) == 8
    assert client.get("/v1/me").json()["totp_enabled"] is True
    client.post("/v1/auth/logout")

    missing = _login()
    assert missing.status_code == 401
    assert missing.json()["detail"]["error"] == "totp_required"

    wrong = _login(code="000000")
    assert wrong.status_code == 401
    assert wrong.json()["detail"]["error"] == "totp_invalid"

    # The enrollment code was recorded as used; wait-free path: the
    # next step's code is accepted (window is +-1 step).
    import time
    next_code = totp.code_at(secret, time.time() + 30)
    ok = _login(code=next_code)
    assert ok.status_code == 200
    assert client.get("/v1/me").status_code == 200


def test_replayed_code_rejected():
    secret, _ = _enroll()
    client.post("/v1/auth/logout")
    import time
    code = totp.code_at(secret, time.time() + 30)
    assert _login(code=code).status_code == 200
    client.post("/v1/auth/logout")
    replay = _login(code=code)
    assert replay.status_code == 401
    assert replay.json()["detail"]["error"] == "totp_invalid"


def test_recovery_code_works_once():
    _, recovery = _enroll()
    client.post("/v1/auth/logout")
    assert _login(code=recovery[0]).status_code == 200
    client.post("/v1/auth/logout")
    again = _login(code=recovery[0])
    assert again.status_code == 401
    assert again.json()["detail"]["error"] == "totp_invalid"
    # A different recovery code still works.
    assert _login(code=recovery[1]).status_code == 200


def test_wrong_password_never_reveals_2fa():
    _enroll()
    client.post("/v1/auth/logout")
    r = _login(password="wrong password")
    assert r.status_code == 401
    assert r.json()["detail"]["error"] == "invalid_credentials"


def test_disable_requires_password_and_code():
    secret, recovery = _enroll()
    bad_pw = client.post("/v1/me/2fa/disable", json={
        "password": "wrong password", "code": recovery[0]})
    assert bad_pw.status_code == 401
    # The recovery code was not burned by the failed attempt.
    ok = client.post("/v1/me/2fa/disable", json={
        "password": PASSWORD, "code": recovery[0]})
    assert ok.status_code == 200
    assert client.get("/v1/me").json()["totp_enabled"] is False
    client.post("/v1/auth/logout")
    assert _login().status_code == 200


def test_setup_twice_and_enable_guards():
    _signup()
    # Enable without setup: no pending secret, code cannot match.
    r = client.post("/v1/me/2fa/enable", json={"code": "123456"})
    assert r.status_code == 400
    secret, _ = _enroll_after_signup()
    again = client.post("/v1/me/2fa/setup")
    assert again.status_code == 409
    assert again.json()["detail"]["error"] == "totp_already_enabled"


def _enroll_after_signup():
    setup = client.post("/v1/me/2fa/setup")
    secret = setup.json()["secret"]
    enable = client.post("/v1/me/2fa/enable",
                         json={"code": totp.code_at(secret)})
    assert enable.status_code == 200
    return secret, enable.json()["recovery_codes"]
