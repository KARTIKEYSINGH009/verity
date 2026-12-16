"""Usage alerts at 80% and 100% (2026-12-16, piece 3).

The adopted pricing requires these alerts before overage can be sold.
The check runs in the trace-write background task. One email per
threshold per month, recorded only after a provider accepts it, so
alerts start flowing the day a sender is configured instead of being
silently marked sent while email is unwired.
"""
import pytest
from fastapi.testclient import TestClient

from verity import config, gateway, mailer, store
from verity.gateway import app

client = TestClient(app, raise_server_exceptions=False)
CHAT = {"model": "mock",
        "messages": [{"role": "user", "content": "What are your hours?"}]}


@pytest.fixture(autouse=True)
def _fresh_db(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setattr(config, "DATABASE_URL", "")
    monkeypatch.setattr(config, "CLIENT_KEYS", [])
    monkeypatch.setattr(config, "MOCK_MODE", True)
    monkeypatch.setattr(config, "FREE_MONTHLY_QUOTA", 10)
    gateway._hits.clear()
    gateway._alert_attempts.clear()
    store.init_db()
    yield
    gateway._hits.clear()
    gateway._alert_attempts.clear()


@pytest.fixture()
def sent(monkeypatch):
    emails = []

    def fake_send(to, subject, text):
        emails.append({"to": to, "subject": subject, "text": text})
        return True

    monkeypatch.setattr(mailer, "send_email", fake_send)
    return emails


def _signup(email="priya@acme.example"):
    r = client.post("/v1/auth/signup", json={
        "email": email, "password": "correct horse 9", "company": "Acme"})
    assert r.status_code == 201
    return r.json()["api_key"]


def _chat(key=None):
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    return client.post("/v1/chat/completions", json=CHAT, headers=headers)


def test_free_plan_alerts_at_80_and_100(sent):
    key = _signup()
    for _ in range(7):
        assert _chat(key).status_code == 200
    assert sent == []
    assert _chat(key).status_code == 200  # 8th = 80%
    assert len(sent) == 1
    assert "80%" in sent[0]["subject"]
    assert _chat(key).status_code == 200  # 9th: no duplicate
    assert len(sent) == 1
    assert _chat(key).status_code == 200  # 10th = 100%
    assert len(sent) == 2
    assert "100%" in sent[1]["subject"]
    assert "429" in sent[1]["text"]
    # 11th hits the free hard stop; no further alert.
    assert _chat(key).status_code == 429
    assert len(sent) == 2


def test_no_sender_no_record_then_alerts_flow(monkeypatch):
    monkeypatch.setattr(mailer, "send_email", lambda *a: False)
    key = _signup()
    for _ in range(8):
        _chat(key)
    kinds = [r["kind"] for r in store.email_log_for("priya@acme.example")]
    assert not any(k.startswith("usage_alert") for k in kinds)
    # Sender wired later: the pending alert goes out on a later request
    # (attempt throttle cleared to simulate the hour passing).
    emails = []
    monkeypatch.setattr(mailer, "send_email",
                        lambda to, s, t: emails.append(s) or True)
    gateway._alert_attempts.clear()
    _chat(key)
    assert len(emails) == 1
    assert "80%" in emails[0]


def test_paid_plan_alerts_without_hard_stop(sent, monkeypatch):
    monkeypatch.setitem(config.PLAN_MONTHLY_LIMITS, "growth", 10)
    key = _signup()
    user = store.get_user_by_email("priya@acme.example")
    store._rows("UPDATE users SET plan = 'growth' WHERE id = ?",
                "UPDATE users SET plan = 'growth' WHERE id = %s",
                (user["id"],), fetch="none")
    for _ in range(12):
        assert _chat(key).status_code == 200  # past limit, still works
    subjects = [e["subject"] for e in sent]
    assert len(subjects) == 2
    assert "80%" in subjects[0] and "100%" in subjects[1]
    assert "keep working" in sent[1]["text"]
    me = client.get("/v1/me").json()
    assert me["quota"] == {"limit_per_month": 10}


def test_anonymous_traffic_never_alerts(sent):
    for _ in range(12):
        assert _chat().status_code == 200
    assert sent == []
