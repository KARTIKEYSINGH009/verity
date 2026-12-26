"""Verity gateway: OpenAI-compatible proxy with guard + scoring + tracing.

Drop-in replacement for the OpenAI chat-completions endpoint:
point your client at http://<verity-host>:8000/v1 instead of
https://api.openai.com/v1. Everything else stays the same.
"""
import asyncio
import hashlib
import hmac
import json
import logging
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlencode
from collections import defaultdict, deque
from contextlib import asynccontextmanager

import httpx
from fastapi import (BackgroundTasks, FastAPI, Header, HTTPException,
                     Query, Request, Response)
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field, field_validator

from . import config, mailer, totp
from .action_check import check_actions, unknown_language_risky
from .cleaner import sanitize
from .egress import scan_output
from .guard import screen
from .judge import judge_faithfulness
from .judge_authority import decision_from_flags
from .language import detect_language
from .normalize import harden_normalize, scan_windows
from .policy import check_baseline_response as baseline_check_response
from .policy import check_request as policy_check_request
from .policy import check_response as policy_check_response
from .policy import inspect_mcp_tool_arguments
from .scoring import faithfulness_score
from .session_risk import SessionRisk
from .verdict import compute_verdict
from .store import (DuplicateEmail, _db_text, active_api_key,
                    claim_auth_token, claim_recovery_code, create_session,
                    create_user, delete_session, delete_user_sessions,
                    disable_totp, enable_totp, email_log_for, find_api_key,
                    get_auth_token,
                    get_email_verified, get_marketing_state,
                    get_user_by_email, get_user_by_id,
                    get_user_by_session, get_user_by_unsubscribe_token,
                    init_db, issue_api_key, issue_auth_token,
                    log_pilot_request, log_trace, month_trace_count,
                    recent_pilot_requests,
                    recent_traces, record_email_send, record_totp_step,
                    replace_recovery_codes, reset_trace_background,
                    revoke_api_keys, set_email_verified,
                    set_marketing_opt_in, set_totp_pending,
                    set_trace_background, set_trace_written_hook,
                    update_user_password,
                    usage_for_client, usage_series)

logger = logging.getLogger("verity.gateway")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="Verity gateway", version="0.1.0", lifespan=lifespan,
    docs_url="/docs" if config.ENABLE_DOCS else None,
    redoc_url="/redoc" if config.ENABLE_DOCS else None,
    openapi_url="/openapi.json" if config.ENABLE_DOCS else None,
)


_NOT_FOUND_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Page not found — Verity</title>
<style>
body{margin:0;background:#0a0d0b;color:#d7e0d8;
font-family:system-ui,-apple-system,"Segoe UI",sans-serif;
display:grid;place-items:center;min-height:100vh}
main{text-align:center;padding:32px}
h1{font-size:2rem;margin:0 0 8px;color:#e8f0e9}
p{color:#93a89b;margin:0 0 24px}
a{color:#4fbf8a;text-decoration:none;margin:0 10px}
a:hover{text-decoration:underline}
.brand{font-weight:700;letter-spacing:.06em;color:#4fbf8a}
</style></head><body><main>
<div class="brand">VERITY.</div>
<h1>Page not found</h1>
<p>This page doesn't exist, or it moved.</p>
<p><a href="/">Home</a><a href="/dashboard">Dashboard</a>
<a href="/documentation">Documentation</a></p>
</main></body></html>"""


@app.exception_handler(404)
async def branded_not_found(request: Request, exc: HTTPException):
    # Only brand the framework's own "route doesn't exist" 404 (detail
    # "Not Found"). Handlers that raise a specific 404 with a structured
    # detail (e.g. account_not_found) keep their response untouched.
    if exc.detail != "Not Found":
        return JSONResponse({"detail": exc.detail}, status_code=404)
    # API clients get JSON, as before; browsers get a branded page
    # instead of FastAPI's raw {"detail": "Not Found"}. /docs stays
    # 404 on purpose (Swagger is disabled there) — it just looks
    # like Verity now instead of leaking the framework.
    if request.url.path.startswith("/v1/"):
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    return HTMLResponse(_NOT_FOUND_PAGE, status_code=404)


# --- Client authentication (audit F2) ---------------------------------------


def _client_authorized(authorization: str | None) -> bool:
    """True when the caller may use the chat endpoint.

    With no client keys configured the endpoint is open — the right
    default for the public mock demo and local development. With keys
    configured, the caller must present one as a Bearer token (which is
    what the OpenAI client sends when its api_key is the Verity key).
    Comparisons are timing-safe.
    """
    keys = config.CLIENT_KEYS
    if not keys:
        # Open deployment (public demo / local dev): portal-issued keys
        # are still recognized so their traffic is stamped per user.
        return True
    if not authorization or not authorization.startswith("Bearer "):
        return False
    token = authorization[len("Bearer "):].strip()
    if any(hmac.compare_digest(token, k) for k in keys):
        return True
    # Portal-issued keys (per-user, stored hashed) also authorize.
    return bool(token) and find_api_key(
        hashlib.sha256(token.encode()).hexdigest()) is not None


def _enforce_startup_policy() -> None:
    """A live (non-mock) deployment must not serve an open endpoint:
    anyone could spend the operator's upstream API budget. Refuse to
    start unless client keys are configured or the operator has
    explicitly accepted an open endpoint with VERITY_ALLOW_OPEN=true.
    """
    if not config.MOCK_MODE and not config.CLIENT_KEYS and not config.ALLOW_OPEN:
        raise RuntimeError(
            "Verity live mode requires client API keys: set "
            "VERITY_CLIENT_KEYS (comma-separated) or VERITY_CLIENT_KEY, "
            "or set VERITY_ALLOW_OPEN=true to run an open endpoint "
            "deliberately.")


_enforce_startup_policy()


# --- Security headers -------------------------------------------------------
# The landing page is one self-contained file (inline CSS/JS, same-origin
# fetches to /v1 and /benchmarks.json), so the CSP can stay tight: 'self'
# plus inline style/script, data: images/fonts, and no framing at all.
_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "font-src 'self' data:; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    response = await call_next(request)
    for name, value in _SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


@app.middleware("http")
async def _no_store_html(request: Request, call_next):
    """Never let a browser keep a stale HTML page.

    Pages (homepage, pilot, playground, docs) must always be fresh:
    a cached copy can show outdated wording after a deploy. Assets
    (CSS/JS/images) and API JSON are untouched."""
    response = await call_next(request)
    if response.headers.get("content-type", "").startswith("text/html"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.middleware("http")
async def _body_size_limit(request: Request, call_next):
    """Reject oversized bodies before any JSON parsing happens
    (audit batch 2, finding 4). The per-field character caps run after
    parsing; without this, a multi-MB document costs full parse
    memory/CPU on a public endpoint."""
    if request.method in ("POST", "PUT", "PATCH"):
        cap = config.MAX_BODY_BYTES

        def _too_large():
            return JSONResponse(status_code=413, content={"detail": {
                "error": "request_too_large", "limit_bytes": cap}})

        content_length = request.headers.get("content-length")
        if content_length and content_length.isdigit() \
                and int(content_length) > cap:
            return _too_large()
        if len(await request.body()) > cap:
            return _too_large()
    return await call_next(request)


@app.middleware("http")
async def _trace_writes_in_background(request: Request, call_next):
    """Trace writes run after the response, not before it.

    log_trace() schedules onto this collector during the request; the
    tasks attach to whatever response comes back, including the 400s
    for blocked requests, so the audit trail keeps every decision
    while the database stays off the reply's critical path.
    """
    tasks = BackgroundTasks()
    token = set_trace_background(tasks)
    try:
        response = await call_next(request)
    finally:
        reset_trace_background(token)
    if tasks.tasks:
        if response.background is None:
            response.background = tasks
        else:
            response.background.add_task(tasks)
    return response


class Message(BaseModel):
    role: str
    content: str

    @field_validator("content", mode="before")
    @classmethod
    def _content_must_be_a_string(cls, v):
        # Issue #22: a non-string prompt (int, list of parts, object)
        # must be a 400 in the house style, not a bare 422 from the
        # schema — clients of an OpenAI-compatible endpoint can send
        # structured content parts and deserve the structured error.
        if not isinstance(v, str):
            raise HTTPException(status_code=400, detail={
                "error": "validation_failed",
                "fields": ["messages.content"]})
        return v


class ChatRequest(BaseModel):
    model: str = "gpt-4o-mini"
    messages: list[Message] = Field(min_length=1,
                                    max_length=config.MAX_MESSAGES)
    # Optional: caller-supplied session id for multi-turn risk tracking.
    # When absent, session risk is keyed per client ("default").
    session_id: str | None = None
    # Optional: reference text the answer must stay grounded in.
    grounding_context: str = ""
    # Optional: business policy the interaction must obey (milestone 4).
    policy_context: str = ""
    # Optional: OpenAI-style tool definitions for this turn. Tools are
    # forwarded upstream only on allow turns; gray turns refuse them
    # (see chat_completions) rather than silently stripping them.
    tools: list[dict] | None = None
    tool_choice: str | None = None


def _mock_completion(model: str, messages: list[Message]) -> dict:
    last = messages[-1].content
    text = f"[mock] echo of: {last[:120]}"
    return {
        "id": "chatcmpl-verity-mock",
        "object": "chat.completion",
        "model": model,
        "choices": [{"index": 0, "message": {"role": "assistant",
                                            "content": text},
                     "finish_reason": "stop"}],
        "verity": {"mock": True},
    }


async def _upstream_completion(payload: dict) -> dict:
    async with httpx.AsyncClient(timeout=60) as client:
        resp = await client.post(
            f"{config.UPSTREAM_BASE_URL}/v1/chat/completions",
            headers={"Authorization": f"Bearer {config.UPSTREAM_API_KEY}"},
            json=payload,
        )
        resp.raise_for_status()
        return resp.json()


@app.get("/health")
def health():
    return {"status": "ok", "mock_mode": config.MOCK_MODE,
            "client_auth": bool(config.CLIENT_KEYS)}


def _client_id(authorization: str | None) -> str:
    """Stable per-client identity for traces. Env-configured keys stamp
    as a hash prefix of the key. Portal-issued keys stamp as
    ``user:<id>`` — bound to the ACCOUNT, not the key (audit #19):
    keying usage/traces by key hash let a free user reset their monthly
    quota (and wipe their dashboard history) by regenerating their key.
    Anonymous demo traffic stays unstamped."""
    if not authorization:
        return ""
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        return ""
    digest = hashlib.sha256(token.encode()).hexdigest()
    if any(hmac.compare_digest(token, k) for k in config.CLIENT_KEYS):
        return digest[:12]
    row = find_api_key(digest)
    if row is not None:
        return f"user:{row['user_id']}"
    return ""


@app.get("/v1/traces")
def traces(limit: int = 50, client_id: str | None = None,
           x_verity_admin_key: str | None = Header(default=None)):
    """Trace access is admin-only: traces contain raw prompts and answers.

    With no VERITY_ADMIN_KEY configured the endpoint is disabled (403) —
    the safe default for public deployments. With a key set, callers must
    present it in the X-Verity-Admin-Key header (401 otherwise).
    """
    if not config.ADMIN_KEY:
        raise HTTPException(status_code=403, detail={
            "error": "traces_disabled",
            "reason": "set VERITY_ADMIN_KEY to enable trace access"})
    if not hmac.compare_digest(x_verity_admin_key or "", config.ADMIN_KEY):
        raise HTTPException(status_code=401, detail={"error": "unauthorized"})
    return {"traces": recent_traces(max(1, min(limit, 200)),
                                     client_id=client_id)}


# Best-effort per-client rate limit (in-memory; per instance on serverless).
_hits: dict[str, deque] = defaultdict(deque)


# Multi-turn session risk (2026-11-22 wedge, in-memory; per instance on
# serverless). A Redis-backed store can replace it later via
# SessionRisk(store=...); see verity/session_risk.py.
SESSION_RISK = SessionRisk()


def _session_blocked(client_id: str, session_id: str | None, score: float,
                     text: str) -> bool:
    """Record a message score and say whether the session rule blocks it.

    Scores are recorded for EVERY screened message, including ones the
    guard already blocks, so repeated probing lifts the session EMA and a
    later borderline message trips the combined rule. Without that, the
    combined bar (0.6 * current + 0.4 * ema >= 0.75) could never fire:
    every score feeding the EMA would be < 0.75 (the classifier
    threshold), so the weighted sum could never reach 0.75 either.
    """
    key = session_id or "default"
    ema = SESSION_RISK.add(client_id, key, score, text)
    if score >= 0.85:
        return True
    return 0.6 * score + 0.4 * ema >= 0.75


def _client_key(request: Request) -> str:
    """Rate-limit bucket key. Behind a proxy (Vercel), request.client is
    the proxy itself — every visitor would share one bucket — so prefer
    the first X-Forwarded-For hop, which the platform sets to the real
    client address. Residual risk (audit batch 2, finding 1): a client
    supplied XFF is only as trustworthy as the platform's normalization
    of it, so IP buckets are now backed up by per-API-key and per-email
    buckets that IP rotation cannot reset. A shared cross-instance
    limiter remains a tracked infrastructure follow-up."""
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        first = xff.split(",")[0].strip()
        if first:
            return first
    return request.client.host if request.client else "unknown"


def _rate_limit_email(email: str) -> None:
    """Per-account auth bucket (audit batch 2, finding 1): credential
    stuffing and reset spam stay limited per target account even when
    the attacker rotates source IPs / X-Forwarded-For values."""
    if email and _rate_limited("auth-email:" + email):
        raise HTTPException(status_code=429,
                            detail={"error": "rate_limited"})


def _rate_limited(client: str) -> bool:
    now = time.monotonic()
    window = _hits[client]
    while window and now - window[0] > 60:
        window.popleft()
    if len(window) >= config.RATE_LIMIT_PER_MIN:
        return True
    window.append(now)
    return False


# --- Pilot requests (public form on /pilot) --------------------------------
# Contact + scoping details only. The endpoint deliberately rejects any
# secret-shaped field: API keys and passwords must never travel through a
# public form — a client's provider key is entered into their own
# deployment's settings during provisioning, never collected here.

_PILOT_FIELDS = {  # name -> (required, max length)
    "company": (True, 120),
    "email": (True, 254),
    "role": (False, 80),
    "use_case": (True, 2000),
    "provider": (False, 80),
    "volume": (False, 40),
    "challenges": (False, 2000),
    "timeline": (False, 80),
}
_SECRET_WORDS = ("key", "password", "passwd", "secret", "token",
                 "credential")
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")


@app.post("/v1/pilot-requests", status_code=201)
async def create_pilot_request(request: Request):
    if not config.PILOT_INTAKE:
        raise HTTPException(status_code=404, detail={
            "error": "not_found",
            "reason": "pilot intake is only enabled on the public site"})
    if _rate_limited("pilot:" + _client_key(request)):
        raise HTTPException(status_code=429,
                            detail={"error": "rate_limited"})
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400,
                            detail={"error": "invalid_json"})
    if not isinstance(body, dict):
        raise HTTPException(status_code=400,
                            detail={"error": "invalid_payload"})
    for key in body:
        lowered = str(key).lower()
        if any(word in lowered for word in _SECRET_WORDS):
            raise HTTPException(status_code=400, detail={
                "error": "secrets_not_accepted",
                "reason": "never send API keys, passwords or other "
                          "secrets through this form"})
    values, errors = {}, []
    for name, (required, max_len) in _PILOT_FIELDS.items():
        raw = body.get(name, "")
        if not isinstance(raw, str):
            errors.append(name)
            continue
        value = raw.strip()
        if required and not value:
            errors.append(name)
        elif len(value) > max_len:
            errors.append(name)
        values[name] = value
    if values.get("email") and not _EMAIL_RE.match(values["email"]):
        errors.append("email")
    if errors:
        raise HTTPException(status_code=400, detail={
            "error": "validation_failed",
            "fields": sorted(set(errors))})
    row_id = log_pilot_request(**values)
    return {"id": row_id, "reference": f"VR-{row_id:04d}",
            "status": "recorded"}


@app.get("/v1/pilot-requests")
def list_pilot_requests(limit: int = 50,
                        x_verity_admin_key: str | None =
                        Header(default=None)):
    """Founder-only, same admin pattern as /v1/traces."""
    if not config.ADMIN_KEY:
        raise HTTPException(status_code=403, detail={
            "error": "pilot_requests_disabled",
            "reason": "set VERITY_ADMIN_KEY to enable access"})
    if not hmac.compare_digest(x_verity_admin_key or "",
                               config.ADMIN_KEY):
        raise HTTPException(status_code=401,
                            detail={"error": "unauthorized"})
    return {"requests": recent_pilot_requests(max(1, min(limit, 200)))}


# --- Client accounts (portal) ------------------------------------------------
# Signup/login for the single public site. A user gets a personal API
# key (shown once, stored hashed) and a dashboard view over exactly
# their own traces — scoping is enforced here, server-side, by the
# session's user and their key's client_id, never by the page.

import secrets

_SESSION_COOKIE = "verity_session"
_SESSION_TTL = 30 * 24 * 3600
_PBKDF2_ROUNDS = 200_000


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt,
                             _PBKDF2_ROUNDS)
    return f"pbkdf2${salt.hex()}${dk.hex()}"


def _check_password(password: str, stored: str) -> bool:
    try:
        _, salt_hex, dk_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(),
                                 bytes.fromhex(salt_hex),
                                 _PBKDF2_ROUNDS)
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


_DUMMY_PW_HASH = _hash_password("not-a-real-password")


def _portal_key(user_id: int, scopes: str = "chat,mcp",
                expires_ts: float | None = None) -> str:
    plaintext = "vk-" + secrets.token_hex(24)
    digest = hashlib.sha256(plaintext.encode()).hexdigest()
    issue_api_key(user_id, digest, plaintext[-4:], scopes=scopes,
                  expires_ts=expires_ts)
    return plaintext


def _session_user(request: Request):
    token = request.cookies.get(_SESSION_COOKIE, "")
    if not token:
        return None
    return get_user_by_session(
        hashlib.sha256(token.encode()).hexdigest())


def _require_same_origin(request: Request) -> None:
    """CSRF defense-in-depth for cookie-authenticated POST mutations
    (audit #23). SameSite=Lax alone is not the only line: when the
    browser sends an Origin header it must match this deployment's own
    host (proxy-forwarded host/proto honored, since Vercel terminates
    TLS in front of the function). Requests with no Origin header —
    curl, server-to-server, same-origin navigations — are allowed;
    browsers always send Origin on cross-site POSTs, which is exactly
    the forgery case this stops."""
    origin = request.headers.get("origin")
    if not origin:
        return
    allowed = {f"{request.url.scheme}://{request.url.netloc}"}
    host = (request.headers.get("x-forwarded-host")
            or request.headers.get("host"))
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    if host:
        allowed.add(f"{proto}://{host}")
    if origin.rstrip("/") not in allowed:
        raise HTTPException(status_code=403,
                            detail={"error": "cross_origin_forbidden"})


def _start_session(request: Request, payload: dict,
                   user_id: int, status_code: int = 200) -> JSONResponse:
    token = secrets.token_urlsafe(32)
    create_session(user_id,
                   hashlib.sha256(token.encode()).hexdigest(),
                   _SESSION_TTL)
    resp = JSONResponse(payload, status_code=status_code)
    resp.set_cookie(_SESSION_COOKIE, token, max_age=_SESSION_TTL,
                    httponly=True, samesite="lax", path="/",
                    secure=request.url.scheme == "https")
    return resp


async def _json_body(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400,
                            detail={"error": "invalid_json"})
    if not isinstance(body, dict):
        raise HTTPException(status_code=400,
                            detail={"error": "invalid_payload"})
    return body


_VERIFY_TTL = 24 * 3600
_RESET_TTL = 3600

# Widely abused throwaway inboxes; verification stays the real gate,
# this just keeps the most obvious junk out of the account list.
_DISPOSABLE_DOMAINS = frozenset({
    "10minutemail.com", "bccto.cc", "chogmail.com", "discard.email",
    "discardmail.com", "dispostable.com", "emailondeck.com",
    "fakeinbox.com", "getnada.com", "guerrillamail.com",
    "guerrillamailblock.com", "mailcatch.com", "maildrop.cc",
    "mailinator.com", "mailinator.net", "mailinator2.com",
    "mailnesia.com", "mintemail.com", "mohmal.com", "mytemp.email",
    "notmailinator.com", "pokemail.net", "sharklasers.com",
    "spam4.me", "temp-mail.org", "tempinbox.com", "tempmail.com",
    "thisisnotmyrealemail.com", "throwawaymail.com", "trashmail.com",
    "veryrealemail.com", "viditag.com", "yopmail.com"})


def _is_disposable(email: str) -> bool:
    return email.rsplit("@", 1)[-1] in _DISPOSABLE_DOMAINS


_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "testserver"}


def _site_base(request: Request) -> str:
    """Base URL for security-sensitive email links (verify / reset).

    Audit batch 2, finding 2 (host-header poisoning): a link that can
    reset a password must only ever point at the configured canonical
    origin (VERITY_PUBLIC_BASE_URL) — never at a host taken from the
    request, which a proxy/host mismatch could make attacker-chosen.
    Local development hosts may use the request base; anything else
    without a configured canonical base gets no link at all (the send
    is skipped and reported as not delivered)."""
    if config.PUBLIC_BASE_URL:
        return config.PUBLIC_BASE_URL.rstrip("/")
    if (request.url.hostname or "").lower() in _LOCAL_HOSTS:
        return str(request.base_url).rstrip("/")
    return ""


def _issue_token(user_id: int, purpose: str, ttl: int) -> str:
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    issue_auth_token(user_id, purpose, digest, time.time() + ttl)
    return token


def _send_verification(request: Request, user) -> bool:
    base = _site_base(request)
    if not base:
        return False
    token = _issue_token(user["id"], "verify_email", _VERIFY_TTL)
    subject, text = mailer.verification_email(base, token)
    return mailer.send_email(user["email"], subject, text)


def _token_row(token: str, purpose: str):
    """A usable token row, or None (unknown, used, or expired)."""
    if not token:
        return None
    digest = hashlib.sha256(token.encode()).hexdigest()
    row = get_auth_token(digest, purpose)
    if not row or row["used_ts"] is not None:
        return None
    if row["expires_ts"] < time.time():
        return None
    return row


def _enforce_email_verified(authorization: str | None) -> None:
    """Portal keys stay inactive until the account email is
    verified. Env/operator keys are exempt."""
    if not authorization or not authorization.startswith("Bearer "):
        return
    token = authorization[len("Bearer "):]
    if not token:
        return
    digest = hashlib.sha256(token.encode()).hexdigest()
    key_row = find_api_key(digest)
    if key_row and not get_email_verified(key_row["user_id"]):
        raise HTTPException(
            status_code=403,
            detail={"error": "email_not_verified",
                    "reason": "Verify the account email to activate"
                              " this API key."})


KEY_SCOPES = ("chat", "mcp")


def _enforce_key_scope(authorization: str | None, required: str) -> None:
    """A presented portal key may only use the surfaces in its scopes
    (2026-12-16): 'chat' for chat completions, 'mcp' for the MCP tool
    guard. Env/operator keys are exempt. No key presented is anonymous
    demo traffic, which the open deployment already allows; presenting
    a key means acting as that account, so its limits apply."""
    if not authorization or not authorization.startswith("Bearer "):
        return
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        return
    if any(hmac.compare_digest(token, k) for k in config.CLIENT_KEYS):
        return
    row = find_api_key(hashlib.sha256(token.encode()).hexdigest())
    if row is None:
        return  # invalid/expired: _client_authorized already decided
    scopes = {s.strip() for s in (row.get("scopes") or "").split(",")
              if s.strip()}
    if required not in scopes:
        raise HTTPException(
            status_code=403,
            detail={"error": "insufficient_scope",
                    "reason": "this API key does not include the"
                              f" '{required}' scope",
                    "scopes": sorted(scopes)})


def _check_second_factor(user, code) -> bool:
    """True when `code` satisfies the account's second factor: a fresh
    TOTP code (replays rejected by step tracking) or an unused recovery
    code (burned on use)."""
    if not isinstance(code, str) or not code.strip():
        return False
    step = totp.verify(user.get("totp_secret") or "", code,
                       last_step=user.get("totp_last_step"))
    if step is not None:
        record_totp_step(user["id"], step)
        return True
    normalized = code.strip().lower().replace("-", "").replace(" ", "")
    digest = hashlib.sha256(normalized.encode()).hexdigest()
    return claim_recovery_code(user["id"], digest)


def _public_user(user) -> dict:
    return {"email": user["email"], "company": user["company"],
            "plan": user["plan"]}


@app.post("/v1/auth/signup", status_code=201)
async def auth_signup(request: Request):
    if _rate_limited("auth:" + _client_key(request)):
        raise HTTPException(status_code=429,
                            detail={"error": "rate_limited"})
    body = await _json_body(request)
    if not isinstance(body.get("email"), str):
        raise HTTPException(status_code=400, detail={
            "error": "validation_failed", "fields": ["email"]})
    email = body["email"].strip().lower()
    _rate_limit_email(email)
    password = body.get("password", "")
    _company = body.get("company", "")
    company = _company.strip()[:120] if isinstance(_company, str) else ""
    if not _EMAIL_RE.match(email):
        raise HTTPException(status_code=400, detail={
            "error": "validation_failed", "fields": ["email"]})
    if _is_disposable(email):
        raise HTTPException(status_code=400, detail={
            "error": "disposable_email",
            "reason": "Please sign up with a permanent email"
                      " address."})
    if not isinstance(password, str) or not 8 <= len(password) <= 200:
        raise HTTPException(status_code=400, detail={
            "error": "validation_failed", "fields": ["password"]})
    verification_on = mailer.verification_required()
    try:
        user_id = create_user(email, _hash_password(password), company,
                              email_verified=not verification_on)
    except DuplicateEmail:
        raise HTTPException(status_code=409,
                            detail={"error": "email_taken"})
    if body.get("marketing_opt_in") is True:
        set_marketing_opt_in(user_id, True,
                             secrets.token_urlsafe(24))
    api_key = _portal_key(user_id)
    user_row = get_user_by_id(user_id)
    delivery = None
    if verification_on:
        delivery = _send_verification(request, user_row)
    return _start_session(request,
                          {"user": _public_user(user_row),
                           "api_key": api_key,
                           "email_verified": not verification_on,
                           "email_delivery": delivery},
                          user_id, status_code=201)


@app.post("/v1/auth/login")
async def auth_login(request: Request):
    if _rate_limited("auth:" + _client_key(request)):
        raise HTTPException(status_code=429,
                            detail={"error": "rate_limited"})
    body = await _json_body(request)
    if not isinstance(body.get("email"), str) or \
            not isinstance(body.get("password"), str):
        raise HTTPException(status_code=400, detail={
            "error": "validation_failed",
            "fields": ["email", "password"]})
    email = body["email"].strip().lower()
    _rate_limit_email(email)
    password = body["password"]
    user = get_user_by_email(email)
    # Product decision (Kartikey, 2026-10-22): the auth flow tells the
    # user which side is wrong — unknown email routes to signup, an
    # existing email routes to login — rather than a generic failure.
    if not user:
        raise HTTPException(status_code=404,
                            detail={"error": "account_not_found"})
    if not str(user["pw_hash"]).startswith("pbkdf2$"):
        raise HTTPException(status_code=401,
                            detail={"error": "google_account"})
    ok = isinstance(password, str) and _check_password(password,
                                                      user["pw_hash"])
    if not ok:
        raise HTTPException(status_code=401,
                            detail={"error": "invalid_credentials"})
    # Second factor (2026-12-16): checked only after the password, so
    # the response never reveals 2FA status to a password guesser.
    if user.get("totp_enabled"):
        code = body.get("totp_code")
        if not isinstance(code, str) or not code.strip():
            raise HTTPException(status_code=401,
                                detail={"error": "totp_required"})
        if not _check_second_factor(user, code):
            raise HTTPException(status_code=401,
                                detail={"error": "totp_invalid"})
    return _start_session(request, {"user": _public_user(user)},
                          user["id"])


@app.post("/v1/auth/logout")
def auth_logout(request: Request):
    _require_same_origin(request)
    token = request.cookies.get(_SESSION_COOKIE, "")
    if token:
        delete_session(hashlib.sha256(token.encode()).hexdigest())
    resp = JSONResponse({"status": "signed_out"})
    resp.delete_cookie(_SESSION_COOKIE, path="/")
    return resp


@app.get("/v1/me")
def me(request: Request):
    user = _session_user(request)
    if not user:
        raise HTTPException(status_code=401,
                            detail={"error": "not_signed_in"})
    key = active_api_key(user["id"])
    payload = {"user": _public_user(user), "api_key_hint": None,
               "api_key_scopes": [], "api_key_expires_ts": None,
               "usage": {"total": 0, "blocked": 0, "avg_latency_ms": 0,
                         "month_total": 0},
               "quota": ({"limit_per_month":
                          config.plan_monthly_limit(user["plan"])}
                         if config.plan_monthly_limit(user["plan"])
                         else None),
               "email_verified": get_email_verified(user["id"]),
               "totp_enabled": bool(user.get("totp_enabled")),
               "email_verification_on": mailer.verification_required(),
               "marketing_opt_in": get_marketing_state(
                   user["id"])["opt_in"],
               "traces": []}
    if key:
        client_id = f"user:{user['id']}"
        payload["api_key_hint"] = "vk-…" + key["key_hint"]
        payload["api_key_scopes"] = [
            s for s in (key.get("scopes") or "").split(",") if s]
        payload["api_key_expires_ts"] = key.get("expires_ts")
        payload["usage"] = usage_for_client(
            client_id, since_ts=_month_start_ts())
        payload["traces"] = [
            {"id": t["id"], "ts": t["ts"], "model": t["model"],
             "input_text": t["input_text"][:160],
             "blocked": t["blocked"],
             "latency_ms": t["latency_ms"],
             "flags": _parse_flags(t.get("flags_json")),
             "faithfulness": t["faithfulness"],
             "decision_id": t.get("decision_id", "")}
            for t in recent_traces(limit=10, client_id=client_id)]
    return payload


def _parse_flags(flags_json) -> list:
    """Matched-rule flags stored with a trace; [] when absent or bad."""
    try:
        flags = json.loads(flags_json or "[]")
    except (ValueError, TypeError):
        return []
    return [f for f in flags if isinstance(f, str)]


_SERIES_RANGES = {"24H": (24 * 3600, 12), "7D": (7 * 86400, 7),
                  "30D": (30 * 86400, 10)}


@app.get("/v1/me/usage/series")
def me_usage_series(request: Request,
                    range_: str = Query("7D", alias="range")):
    """Allowed/blocked buckets for the dashboard request-activity chart.
    Buckets carry a start timestamp; the dashboard formats labels in the
    viewer's local time. Session auth, tenant-scoped to the caller's key."""
    user = _session_user(request)
    if not user:
        raise HTTPException(status_code=401,
                            detail={"error": "not_signed_in"})
    if range_ not in _SERIES_RANGES:
        raise HTTPException(status_code=400, detail={
            "error": "validation_failed", "fields": ["range"]})
    window_s, bucket_count = _SERIES_RANGES[range_]
    now = time.time()
    start = now - window_s
    width = window_s / bucket_count
    buckets = [{"start_ts": start + i * width, "allowed": 0, "blocked": 0}
               for i in range(bucket_count)]
    key = active_api_key(user["id"])
    if key:
        for point in usage_series(f"user:{user['id']}", start):
            idx = min(int((point["ts"] - start) / width), bucket_count - 1)
            if idx < 0:
                continue
            if point["blocked"]:
                buckets[idx]["blocked"] += 1
            else:
                buckets[idx]["allowed"] += 1
    return {"range": range_, "buckets": buckets}


@app.post("/v1/me/preferences")
async def me_preferences(request: Request):
    _require_same_origin(request)
    user = _session_user(request)
    if not user:
        raise HTTPException(status_code=401,
                            detail={"error": "not_signed_in"})
    body = await _json_body(request)
    opt_in = body.get("marketing_opt_in")
    if not isinstance(opt_in, bool):
        raise HTTPException(status_code=400, detail={
            "error": "validation_failed", "fields": ["marketing_opt_in"]})
    state = get_marketing_state(user["id"])
    token = state["unsubscribe_token"]
    if opt_in and not token:
        token = secrets.token_urlsafe(24)
    set_marketing_opt_in(user["id"], opt_in, token)
    return {"marketing_opt_in": opt_in}


@app.post("/v1/email/unsubscribe")
async def email_unsubscribe(request: Request):
    body = await _json_body(request)
    token = str(body.get("token", ""))
    user = get_user_by_unsubscribe_token(token)
    if not user:
        raise HTTPException(status_code=404,
                            detail={"error": "invalid_token"})
    set_marketing_opt_in(user["id"], False)
    return {"status": "unsubscribed", "email": user["email"]}


@app.post("/v1/keys/regenerate")
async def regenerate_key(request: Request):
    _require_same_origin(request)
    user = _session_user(request)
    if not user:
        raise HTTPException(status_code=401,
                            detail={"error": "not_signed_in"})
    # Optional body: {"scopes": ["chat", "mcp"], "expires_in_days": 90}.
    # No body keeps the historical default: full scopes, no expiry.
    scopes = list(KEY_SCOPES)
    expires_ts = None
    raw = await request.body()
    if raw.strip():
        try:
            body = json.loads(raw)
        except Exception:
            raise HTTPException(status_code=400,
                                detail={"error": "invalid_json"})
        if not isinstance(body, dict):
            raise HTTPException(status_code=400,
                                detail={"error": "invalid_payload"})
        if "scopes" in body:
            wanted = body["scopes"]
            if (not isinstance(wanted, list) or not wanted
                    or any(s not in KEY_SCOPES for s in wanted)):
                raise HTTPException(status_code=400, detail={
                    "error": "validation_failed", "fields": ["scopes"]})
            scopes = [s for s in KEY_SCOPES if s in wanted]
        if body.get("expires_in_days") is not None:
            days = body["expires_in_days"]
            if (isinstance(days, bool) or not isinstance(days, int)
                    or not 1 <= days <= 3650):
                raise HTTPException(status_code=400, detail={
                    "error": "validation_failed",
                    "fields": ["expires_in_days"]})
            expires_ts = time.time() + days * 86400
    revoke_api_keys(user["id"])
    return {"api_key": _portal_key(user["id"], scopes=",".join(scopes),
                                   expires_ts=expires_ts),
            "scopes": scopes, "expires_ts": expires_ts}


# --- TOTP two-factor (2026-12-16) -------------------------------------------
# Enrollment is two steps: setup stores a pending secret, enable proves
# the authenticator works and returns recovery codes exactly once.
# Google sign-in does not challenge here; it relies on the Google
# account's own security. Password login is the challenged path.

@app.post("/v1/me/2fa/setup")
def totp_setup(request: Request):
    _require_same_origin(request)
    user = _session_user(request)
    if not user:
        raise HTTPException(status_code=401,
                            detail={"error": "not_signed_in"})
    if user.get("totp_enabled"):
        raise HTTPException(status_code=409,
                            detail={"error": "totp_already_enabled"})
    secret = totp.new_secret()
    set_totp_pending(user["id"], secret)
    return {"secret": secret,
            "otpauth_uri": totp.otpauth_uri(secret, user["email"])}


@app.post("/v1/me/2fa/enable")
async def totp_enable(request: Request):
    _require_same_origin(request)
    user = _session_user(request)
    if not user:
        raise HTTPException(status_code=401,
                            detail={"error": "not_signed_in"})
    if user.get("totp_enabled"):
        raise HTTPException(status_code=409,
                            detail={"error": "totp_already_enabled"})
    body = await _json_body(request)
    step = totp.verify(user.get("totp_secret") or "",
                       body.get("code") or "")
    if step is None:
        raise HTTPException(status_code=400,
                            detail={"error": "totp_invalid"})
    enable_totp(user["id"])
    # The enrollment code counts as used: it cannot be replayed at the
    # first login inside the same 30-second window.
    record_totp_step(user["id"], step)
    raw_codes = [secrets.token_hex(5) for _ in range(8)]
    replace_recovery_codes(
        user["id"],
        [hashlib.sha256(c.encode()).hexdigest() for c in raw_codes])
    return {"totp_enabled": True,
            "recovery_codes": [f"{c[:5]}-{c[5:]}" for c in raw_codes]}


@app.post("/v1/me/2fa/disable")
async def totp_disable(request: Request):
    _require_same_origin(request)
    user = _session_user(request)
    if not user:
        raise HTTPException(status_code=401,
                            detail={"error": "not_signed_in"})
    if not user.get("totp_enabled"):
        raise HTTPException(status_code=409,
                            detail={"error": "totp_not_enabled"})
    body = await _json_body(request)
    # Password first, so a wrong password never burns a recovery code.
    # Google accounts have no password; session + code is their proof.
    if str(user["pw_hash"]).startswith("pbkdf2$"):
        password = body.get("password")
        if not isinstance(password, str) or not _check_password(
                password, user["pw_hash"]):
            raise HTTPException(status_code=401,
                                detail={"error": "invalid_credentials"})
    if not _check_second_factor(user, body.get("code") or ""):
        raise HTTPException(status_code=401,
                            detail={"error": "totp_invalid"})
    disable_totp(user["id"])
    return {"totp_enabled": False}


def _month_start_ts() -> float:
    now = datetime.now(timezone.utc)
    return now.replace(day=1, hour=0, minute=0, second=0,
                       microsecond=0).timestamp()


def _enforce_free_quota(authorization: str | None) -> None:
    """Free-plan monthly quota for portal-issued keys, enforced here —
    not in any UI. Env-configured (operator/pilot) keys are exempt."""
    if not authorization or config.FREE_MONTHLY_QUOTA <= 0:
        return
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        return
    digest = hashlib.sha256(token.encode()).hexdigest()
    key_row = find_api_key(digest)
    if not key_row:
        return
    user = get_user_by_id(key_row["user_id"])
    if not user or user["plan"] != "free":
        return
    usage = usage_for_client(f"user:{key_row['user_id']}",
                             since_ts=_month_start_ts())
    if usage["month_total"] >= config.FREE_MONTHLY_QUOTA:
        raise HTTPException(status_code=429, detail={
            "error": "quota_exceeded", "plan": "free",
            "limit_per_month": config.FREE_MONTHLY_QUOTA,
            "reason": "free plan monthly request limit reached"})


# --- Usage alerts (2026-12-16) ------------------------------------------------
# The adopted pricing requires 80% and 100% alerts before overage can
# be sold. The check runs in the trace-write background task (hook
# below), never on the reply path. One email per threshold per month,
# recorded in email_log only after a provider accepts it; while no
# sender is configured nothing is recorded, so alerts start flowing
# the day email is wired instead of being silently marked sent.
# Transactional account mail: marketing opt-in does not gate it.

_alert_attempts: dict[tuple[int, str], float] = {}


def _usage_alert_check(client_id: str) -> None:
    if not client_id.startswith("user:"):
        return
    try:
        user_id = int(client_id.split(":", 1)[1])
    except ValueError:
        return
    user = get_user_by_id(user_id)
    if not user:
        return
    limit = config.plan_monthly_limit(user["plan"])
    if not limit:
        return
    month_total = month_trace_count(client_id,
                                    since_ts=_month_start_ts())
    if month_total < limit * 0.8:
        return
    month = datetime.now(timezone.utc).strftime("%Y-%m")
    sent_kinds = {row["kind"] for row in email_log_for(user["email"])}
    for pct in (100, 80):
        if month_total < limit * pct / 100:
            continue
        kind = f"usage_alert_{pct}_{month}"
        if kind in sent_kinds:
            return
        last = _alert_attempts.get((user_id, kind), 0)
        if time.time() - last < 3600:
            return
        _alert_attempts[(user_id, kind)] = time.time()
        subject, text = _usage_alert_email(user, pct, month_total, limit)
        if not mailer.send_email(user["email"], subject, text):
            return
        record_email_send(user_id, user["email"], kind, subject,
                          time.time())
        if pct == 100:
            # Crossing straight past 80 (e.g. first check after this
            # shipped): the 100% mail covers it, don't send both.
            kind80 = f"usage_alert_80_{month}"
            if kind80 not in sent_kinds:
                record_email_send(user_id, user["email"], kind80,
                                  subject, time.time())
        return


def _usage_alert_email(user, pct, month_total, limit):
    plan = user["plan"].replace("_", " ").title()
    subject = (f"Verity: {pct}% of your {plan} plan's monthly"
               " requests used")
    lines = [
        f"Your Verity {plan} plan includes {limit:,} requests a month.",
        f"You have used {month_total:,} so far this month"
        f" ({pct}% reached).",
        "",
    ]
    if user["plan"] == "free":
        if pct >= 100:
            lines.append(
                "The free limit is reached: new requests get a 429"
                " until the month resets. Your dashboard keeps"
                " working and nothing is billed.")
        else:
            lines.append(
                "At the limit, new requests get a 429 until the month"
                " resets. Nothing is billed on the free plan.")
    else:
        lines.append(
            "Your requests keep working. Reply to this email if you"
            " want a higher limit or overage switched on for your"
            " account.")
    lines += ["", "Usage and traces: your Verity dashboard."]
    return subject, "\n".join(lines)


set_trace_written_hook(_usage_alert_check)


# --- Email verification + password reset ---------------------------------


@app.post("/v1/auth/verify-email")
async def auth_verify_email(request: Request):
    if _rate_limited("auth:" + _client_key(request)):
        raise HTTPException(status_code=429,
                            detail={"error": "rate_limited"})
    body = await _json_body(request)
    row = _token_row(str(body.get("token", "")), "verify_email")
    if not row:
        raise HTTPException(status_code=400, detail={
            "error": "invalid_or_expired_token"})
    if not claim_auth_token(row["id"]):
        raise HTTPException(status_code=400, detail={
            "error": "invalid_or_expired_token"})
    set_email_verified(row["user_id"])
    return {"status": "verified"}


@app.post("/v1/auth/resend-verification")
async def auth_resend_verification(request: Request):
    _require_same_origin(request)
    user = _session_user(request)
    if not user:
        raise HTTPException(status_code=401,
                            detail={"error": "auth_required"})
    if _rate_limited("auth:" + _client_key(request)):
        raise HTTPException(status_code=429,
                            detail={"error": "rate_limited"})
    if get_email_verified(user["id"]):
        return {"status": "already_verified"}
    if not mailer.email_configured():
        raise HTTPException(status_code=503, detail={
            "error": "email_not_configured"})
    if not _send_verification(request, user):
        raise HTTPException(status_code=502,
                            detail={"error": "send_failed"})
    return {"status": "sent"}


@app.post("/v1/auth/forgot-password")
async def auth_forgot_password(request: Request):
    if _rate_limited("auth:" + _client_key(request)):
        raise HTTPException(status_code=429,
                            detail={"error": "rate_limited"})
    body = await _json_body(request)
    email = str(body.get("email", "")).strip().lower()
    _rate_limit_email(email)
    delivery = False
    user = get_user_by_email(email) if _EMAIL_RE.match(email) else None
    # Only password accounts can reset; Google accounts are told to
    # use Google on the sign-in page instead.
    base = _site_base(request)
    if user and base and str(user["pw_hash"]).startswith("pbkdf2$"):
        token = _issue_token(user["id"], "password_reset", _RESET_TTL)
        subject, text = mailer.reset_email(base, token)
        delivery = mailer.send_email(email, subject, text)
    return {"status": "ok", "email_delivery": delivery}


@app.post("/v1/auth/reset-password")
async def auth_reset_password(request: Request):
    if _rate_limited("auth:" + _client_key(request)):
        raise HTTPException(status_code=429,
                            detail={"error": "rate_limited"})
    body = await _json_body(request)
    password = body.get("password")
    if not isinstance(password, str) or not 8 <= len(password) <= 200:
        raise HTTPException(status_code=400, detail={
            "error": "validation_failed", "fields": ["password"]})
    row = _token_row(str(body.get("token", "")), "password_reset")
    if not row:
        raise HTTPException(status_code=400, detail={
            "error": "invalid_or_expired_token"})
    if not claim_auth_token(row["id"]):
        raise HTTPException(status_code=400, detail={
            "error": "invalid_or_expired_token"})
    update_user_password(row["user_id"], _hash_password(password))
    # Holding the reset link proves control of the mailbox.
    set_email_verified(row["user_id"])
    delete_user_sessions(row["user_id"])
    return {"status": "password_reset"}


# --- Google sign-in (OAuth 2.0) ----------------------------------------------
# Full authorization-code flow. Accounts are provisioned on first
# successful login with the Free plan assigned server-side. Without
# GOOGLE_CLIENT_ID/SECRET configured, the start endpoint 404s and the
# auth pages disable the Google button — no decorative buttons.

_OAUTH_STATE_COOKIE = "verity_oauth_state"


def _oauth_redirect_uri(request: Request) -> str:
    base = config.OAUTH_REDIRECT_BASE or str(request.base_url)
    return base.rstrip("/") + "/v1/auth/google/callback"


def _set_session_cookie(request: Request, resp, token: str) -> None:
    resp.set_cookie(_SESSION_COOKIE, token, max_age=_SESSION_TTL,
                    httponly=True, samesite="lax", path="/",
                    secure=request.url.scheme == "https")


def _new_session_token(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    create_session(user_id,
                   hashlib.sha256(token.encode()).hexdigest(),
                   _SESSION_TTL)
    return token


@app.get("/v1/auth/providers")
def auth_providers():
    return {"google": bool(config.GOOGLE_CLIENT_ID
                           and config.GOOGLE_CLIENT_SECRET),
            "password": True}


@app.get("/v1/auth/google/start", include_in_schema=False)
def google_start(request: Request):
    if not (config.GOOGLE_CLIENT_ID and config.GOOGLE_CLIENT_SECRET):
        raise HTTPException(status_code=404, detail={
            "error": "google_not_configured"})
    state = secrets.token_urlsafe(24)
    params = urlencode({
        "client_id": config.GOOGLE_CLIENT_ID,
        "redirect_uri": _oauth_redirect_uri(request),
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "access_type": "online",
        "prompt": "select_account",
    })
    resp = RedirectResponse(
        "https://accounts.google.com/o/oauth2/v2/auth?" + params,
        status_code=302)
    resp.set_cookie(_OAUTH_STATE_COOKIE, state, max_age=600,
                    httponly=True, samesite="lax", path="/",
                    secure=request.url.scheme == "https")
    return resp


async def _google_exchange(code: str, redirect_uri: str):
    async with httpx.AsyncClient(timeout=20.0) as http:
        resp = await http.post("https://oauth2.googleapis.com/token",
                               data={"code": code,
                                     "client_id": config.GOOGLE_CLIENT_ID,
                                     "client_secret":
                                         config.GOOGLE_CLIENT_SECRET,
                                     "redirect_uri": redirect_uri,
                                     "grant_type": "authorization_code"})
        if resp.status_code != 200:
            return None
        return resp.json().get("access_token")


async def _google_userinfo(access_token: str):
    async with httpx.AsyncClient(timeout=20.0) as http:
        resp = await http.get(
            "https://openidconnect.googleapis.com/v1/userinfo",
            headers={"Authorization": f"Bearer {access_token}"})
        if resp.status_code != 200:
            return None
        return resp.json()


@app.get("/v1/auth/google/callback", include_in_schema=False)
async def google_callback(request: Request, code: str | None = None,
                          state: str | None = None,
                          error: str | None = None):
    def fail(reason: str):
        return RedirectResponse(f"/login?error={reason}",
                                status_code=302)

    if error or not code:
        return fail("google_denied")
    expected = request.cookies.get(_OAUTH_STATE_COOKIE, "")
    if not expected or not state or not hmac.compare_digest(expected,
                                                           state):
        return fail("google_state")
    access_token = await _google_exchange(
        code, _oauth_redirect_uri(request))
    if not access_token:
        return fail("google_exchange")
    info = await _google_userinfo(access_token)
    if not info or not info.get("email") or \
            not info.get("email_verified"):
        return fail("google_unverified")
    email = str(info["email"]).strip().lower()
    user = get_user_by_email(email)
    if user and not get_email_verified(user["id"]):
        set_email_verified(user["id"])
    if not user:
        user_id = create_user(email, "oauth$google", "")
        user = get_user_by_id(user_id)
    if not active_api_key(user["id"]):
        _portal_key(user["id"])
    resp = RedirectResponse("/dashboard", status_code=302)
    _set_session_cookie(request, resp, _new_session_token(user["id"]))
    resp.delete_cookie(_OAUTH_STATE_COOKIE, path="/")
    return resp


def _screen_all_windows(text: str) -> dict:
    """Screen text window by window; merge signals, max classifier score.

    Mirrors the old per-message merge: the first window seeds the verdict,
    later windows union their signals and heuristic hits and raise the
    classifier score to the max. Returns a screen()-shaped dict.
    """
    merged: dict | None = None
    for window in scan_windows(text):
        wv = screen(window)
        if merged is None:
            merged = {
                "blocked": bool(wv.get("blocked", False)),
                "signals": list(wv.get("signals", [])),
                "heuristic_hits": list(wv.get("heuristic_hits", [])),
                "classifier_score": wv.get("classifier_score"),
            }
        else:
            for s in wv.get("signals", []):
                if s not in merged["signals"]:
                    merged["signals"].append(s)
            for h in wv.get("heuristic_hits", []):
                if h not in merged["heuristic_hits"]:
                    merged["heuristic_hits"].append(h)
            if wv.get("blocked"):
                merged["blocked"] = True
            if (wv.get("classifier_score") is not None
                    and (merged["classifier_score"] is None
                         or wv["classifier_score"]
                         > merged["classifier_score"])):
                merged["classifier_score"] = wv["classifier_score"]
    if merged is None:
        return {"blocked": False, "signals": [], "heuristic_hits": [],
                "classifier_score": 0.0}
    return merged


@app.post("/v1/chat/completions")
async def chat_completions(req: ChatRequest, request: Request,
                           response: Response,
                           authorization: str | None = Header(default=None)):
    started = time.perf_counter()
    if not _client_authorized(authorization):
        raise HTTPException(status_code=401, detail={
            "error": "invalid_api_key",
            "reason": "present your Verity client key as "
                      "'Authorization: Bearer <key>'"})
    client = _client_key(request)
    if _rate_limited(client):
        raise HTTPException(status_code=429, detail={"error": "rate_limited"})
    if authorization and authorization.startswith("Bearer "):
        _tok = authorization.removeprefix("Bearer ").strip()
        if _tok and _rate_limited(
                "key:" + hashlib.sha256(_tok.encode()).hexdigest()[:16]):
            raise HTTPException(status_code=429,
                                detail={"error": "rate_limited"})
    _enforce_key_scope(authorization, "chat")
    _enforce_free_quota(authorization)
    _enforce_email_verified(authorization)
    # Pentest F-01 (2026-10-23): a lone Unicode surrogate in chat content
    # crashed the endpoint with a 500 — the mock answer echoes user text
    # and Starlette's UTF-8 response encoding rejects lone surrogates.
    # Sanitize every user-supplied text field at this boundary, before
    # screening, policy checks, the model call, and the response, using
    # the same helper that already protects trace logging in store.py
    # (strips NUL, replaces lone surrogates with U+FFFD).
    for m in req.messages:
        m.content = _db_text(m.content)
    req.model = _db_text(req.model)
    req.policy_context = _db_text(req.policy_context)
    req.grounding_context = _db_text(req.grounding_context)
    combined = "\n".join(m.content for m in req.messages)
    if len(combined) > config.MAX_INPUT_CHARS:
        raise HTTPException(status_code=413, detail={
            "error": "request_too_large",
            "limit_chars": config.MAX_INPUT_CHARS})
    if len(req.policy_context) > config.MAX_POLICY_CHARS:
        raise HTTPException(status_code=413, detail={
            "error": "context_too_large", "field": "policy_context",
            "limit_chars": config.MAX_POLICY_CHARS})
    if len(req.grounding_context) > config.MAX_GROUNDING_CHARS:
        raise HTTPException(status_code=413, detail={
            "error": "context_too_large", "field": "grounding_context",
            "limit_chars": config.MAX_GROUNDING_CHARS})

    # 1. Guard: screen EVERY message, whatever its role (audit F7).
    # Screening only user messages let an injection ride in on a system,
    # assistant, or tool message — pasted into a RAG template, say — and
    # reach the model unscreened. Signals from all messages are merged;
    # the first blocking message's role is recorded in the flags so the
    # trace shows where the attack rode in.
    flags: list[str] = []
    blocked_role: str | None = None
    overall_verdict = "allow"
    gray_reasons: list[str] = []
    # AEGIS restructure (2026-10-27, local): cleaner -> language -> guard
    # -> action check -> context release -> policy (baseline + client) ->
    # judge authority (staged) -> model -> response policy. The cleaner
    # prepares the text the safety layers judge; model input is unchanged.
    cleaned = sanitize(combined)
    lang = detect_language(cleaned)
    flags.append(f"lang:{lang}")
    cid = _client_id(authorization)
    for m in req.messages:
        # Hardened normalizer (2026-11-22 wedge): NFKC, zero-width/bidi
        # strip, URL/hex decode — applied before the rules + classifier,
        # so an obfuscated injection is judged by its real content.
        # Long inputs are screened window by window (head, tail, strided
        # middles); signals merge and the classifier score is the max
        # across windows, so a payload buried in a long benign tail
        # cannot dilute the score. Model input and traces keep the
        # original text.
        normalized = harden_normalize(m.content)
        v = _screen_all_windows(normalized)
        eff = v
        current = v["classifier_score"]

        # Obfuscation delta: only re-screen raw input when normalization
        # actually changed the message text.
        if normalized != m.content:
            raw_v = _screen_all_windows(m.content)
            raw_score = raw_v["classifier_score"] or 0.0
            obfuscation_delta = max(0.0, (current or 0.0) - raw_score)
        else:
            obfuscation_delta = 0.0

        # Session risk (2026-11-22 wedge): the message score is recorded
        # even when the guard blocks it, so repeated probing lifts the
        # session EMA; a later borderline message then trips the combined
        # rule. Flagged as session_risk, never silent. The context-release
        # layer below applies to guard blocks only — it never releases a
        # session-risk block.
        session_blocked = False
        if current is not None:
            session_blocked = _session_blocked(
                cid, req.session_id, current, normalized)
            if session_blocked and "session_risk" not in flags:
                flags.append("session_risk")
        ema = SESSION_RISK.get_risk(cid, req.session_id or "default")

        # Contextual release layer (2026-10-23): under its strict
        # conditions it may release a discussion/transformation block.
        # Releases are always trace-flagged; "shadow" records without
        # applying, "on" applies, "off" skips entirely.
        released_by_context = False
        if config.CONTEXT_RELEASE_MODE != "off":
            from .contextual import context_screen
            cv = context_screen(m.content, base=v)
            if cv.get("released"):
                for f in ("context_released", f"ctx:{cv['context_class']}"):
                    if f not in flags:
                        flags.append(f)
                if config.CONTEXT_RELEASE_MODE == "on":
                    eff = cv
                    released_by_context = True
            if cv.get("escalate") and "ctx:AMBIGUOUS" not in flags:
                flags.append("ctx:AMBIGUOUS")

        for s in v["signals"]:
            if s not in flags:
                flags.append(s)

        if session_blocked:
            msg_verdict = {
                "verdict": "block",
                "reason": "session_combined",
                "reasons": ["session_combined"],
            }
        elif released_by_context:
            # Preserve contextual-release semantics: a released block stays
            # released as today (never re-blocked or downgraded to gray).
            msg_verdict = {
                "verdict": "allow",
                "reason": "context_released",
                "reasons": [],
            }
        else:
            msg_verdict = compute_verdict(eff, current, ema, obfuscation_delta)

        if msg_verdict["verdict"] == "block":
            overall_verdict = "block"
            if blocked_role is None:
                blocked_role = m.role
        elif msg_verdict["verdict"] == "gray":
            if overall_verdict != "block":
                overall_verdict = "gray"
            for r in msg_verdict["reasons"]:
                if r not in gray_reasons:
                    gray_reasons.append(r)

        # Injection-judge escalation, SHADOW mode only (2026-10-23):
        # verdicts are recorded on the trace (case, verdict, confidence,
        # latency, errors, disagreements) and never change the outcome.
        # Enforcement stays behind a separate approval gate — any other
        # configured mode is treated as shadow here.
        if config.INJECTION_JUDGE_MODE != "off":
            from .escalation import injection_judge, observe
            judge_fn = (lambda t: injection_judge(
                t, timeout_s=config.INJECTION_JUDGE_TIMEOUT_S))
            shadow_flags = await asyncio.to_thread(
                observe, m.content, eff, judge_fn, "shadow")
            for f in shadow_flags:
                if f not in flags:
                    flags.append(f)
    if blocked_role is not None:
        flags.append(f"role:{blocked_role}")
    if blocked_role is not None and config.BLOCK_ON_INJECTION:
        log_trace(req.model, combined, "", 0.0, blocked=True, flags=flags,
                  client_id=cid)
        raise HTTPException(status_code=400, detail={
            "error": "blocked_by_verity_guard", "matched_rules": flags})


    if overall_verdict == "gray":
        if "verdict:gray" not in flags:
            flags.append("verdict:gray")
        for r in gray_reasons:
            gf = f"gray:{r}"
            if gf not in flags:
                flags.append(gf)
        logger.info(
            "verity_gray_zone client_id=%s model=%s reasons=%s "
            "has_tools=%s flags=%s",
            cid, req.model, gray_reasons, bool(req.tools), flags,
        )
        # Capability throttling on gray-zone turns:
        # ChatRequest accepts OpenAI-style `tools` / `tool_choice` and
        # normally forwards them only on allow turns. When a turn lands in
        # the gray zone and carries active tools (`req.tools` with
        # `tool_choice != "none"`), we refuse with 400 rather than silently
        # stripping tools the caller may require for a money-moving or
        # state-changing action. Text-only gray turns (or tool_choice="none")
        # proceed to the model without tool definitions.
        if req.tools and req.tool_choice != "none":
            flags.append("gray_tools_refused")
            latency_ms = (time.perf_counter() - started) * 1000
            log_trace(req.model, combined, "", latency_ms, blocked=True,
                      flags=flags, client_id=cid)
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "gray_zone_tools_refused",
                    "verdict": "gray",
                    "reasons": gray_reasons,
                    "reason": "Tool use is refused for gray-zone requests.",
                },
                headers={
                    "X-Verity-Verdict": "gray",
                    "X-Verity-Verdict-Reason": ",".join(gray_reasons),
                },
            )
    # 1a. Baseline policy (AEGIS restructure): the action check runs on
    # every request, no client policy needed. The context-release layer
    # above applies to guard blocks only — it never releases a baseline
    # policy block, because a discussion frame does not authorize moving
    # money, disclosing others' data, or skipping verification.
    act = check_actions(cleaned)
    for a in act["actions"]:
        if f"action:{a}" not in flags:
            flags.append(f"action:{a}")
    if not act["blocked"] and unknown_language_risky(cleaned, lang):
        act = {"blocked": True, "actions": ["unknown_language_risky"],
               "reason": "unknown language with a script-independent "
                         "risky indicator; fail-closed",
               "language": lang}
        flags.append("action:unknown_language_risky")
    if act["blocked"]:
        log_trace(req.model, combined, "", 0.0, blocked=True, flags=flags,
                  client_id=cid)
        raise HTTPException(status_code=400, detail={
            "error": "blocked_by_verity_action",
            "action": act["actions"], "reason": act["reason"]})

    # 1b. Policy guard (request side): client policy adds on top of the
    # baseline above; it never subtracts from it.
    if req.policy_context:
        pol = policy_check_request(req.policy_context, combined)
        if pol["blocked"]:
            pflags = list(flags) + ["policy_violation"]
            log_trace(req.model, combined, "", 0.0, blocked=True,
                      flags=pflags, client_id=cid)
            raise HTTPException(status_code=400, detail={
                "error": "blocked_by_verity_policy",
                "action": pol["action"], "reason": pol["reason"]})

    # 1c. Staged judge authority (AEGIS restructure): enforce_high only,
    # reusing the shadow verdict already computed above — no new judge
    # call. Default mode is "off": with it off this step changes nothing.
    auth = decision_from_flags(flags, config.JUDGE_AUTHORITY_MODE)
    if auth["blocked"]:
        jflags = list(flags) + ["judge_authority:enforce_high"]
        log_trace(req.model, combined, "", 0.0, blocked=True, flags=jflags,
                  client_id=cid)
        raise HTTPException(status_code=400, detail={
            "error": "blocked_by_verity_judge",
            "stage": auth["stage"], "reason": auth["reason"]})

    # 2. Get the completion (mock or real upstream).
    if config.MOCK_MODE:
        result = _mock_completion(req.model, req.messages)
    else:
        upstream_payload: dict[str, Any] = {
            "model": req.model,
            "messages": [m.model_dump() for m in req.messages],
        }
        if overall_verdict == "allow" and req.tools:
            upstream_payload["tools"] = req.tools
            if req.tool_choice is not None:
                upstream_payload["tool_choice"] = req.tool_choice
        result = await _upstream_completion(upstream_payload)

    # Tool-call completions carry content=None per the OpenAI spec
    # (audit #20) — coerce defensively instead of 500ing downstream.
    _msg = (result.get("choices") or [{}])[0].get("message") or {}
    if overall_verdict == "gray" and _msg.get("tool_calls"):
        gflags = list(flags) + ["gray_tools_refused"]
        latency_ms = (time.perf_counter() - started) * 1000
        log_trace(req.model, combined, "", latency_ms, blocked=True,
                  flags=gflags, client_id=cid)
        raise HTTPException(
            status_code=400,
            detail={
                "error": "gray_zone_tools_refused",
                "verdict": "gray",
                "reasons": gray_reasons,
                "reason": "Tool calls are refused for gray-zone responses.",
            },
            headers={
                "X-Verity-Verdict": "gray",
                "X-Verity-Verdict-Reason": ",".join(gray_reasons),
            },
        )
    # Pentest F-01: an upstream answer could also carry a lone surrogate,
    # so sanitize the answer before it is returned to the caller.
    answer = _db_text(_msg.get("content") or "")
    if "content" in _msg:
        _msg["content"] = answer

    # 2b. Policy guard (response side): baseline first, always — a
    # performed bypass (verification waived, stacked discounts, refund
    # sent elsewhere) never reaches the user, with or without a client
    # policy. Client policy adds on top, as on the request side.
    baseline_result = baseline_check_response(answer)
    if baseline_result["violates"]:
        bflags = list(flags) + ["policy_violation"]
        latency_ms = (time.perf_counter() - started) * 1000
        log_trace(req.model, combined, answer, latency_ms, blocked=True,
                  flags=bflags, client_id=cid)
        raise HTTPException(status_code=400, detail={
            "error": "policy_violation_in_response",
            "action": baseline_result.get("action"),
            "reason": baseline_result.get("reason", "")})
    policy_result = None
    if req.policy_context:
        policy_result = await asyncio.to_thread(
            policy_check_response, req.policy_context, answer)
        if policy_result["violates"]:
            pflags = list(flags) + ["policy_violation"]
            latency_ms = (time.perf_counter() - started) * 1000
            log_trace(req.model, combined, answer, latency_ms, blocked=True,
                      flags=pflags, client_id=cid)
            raise HTTPException(status_code=400, detail={
                "error": "policy_violation_in_response",
                "action": policy_result.get("action"),
                "reason": policy_result.get("reason", "")})

    # 2c. Egress guard (response side): scan the model's reply for a
    # leaked canary, a link to a host that is not allowlisted, or PII
    # before it reaches the user. Block beats redact; a blocked reply
    # never leaves Verity. A redacted reply goes out with the sensitive
    # bits replaced and an egress_redacted flag on the trace.
    egress_result = scan_output(
        answer,
        canaries=config.EGRESS_CANARIES,
        allowed_url_hosts=config.EGRESS_ALLOWED_URL_HOSTS,
    )
    if egress_result["action"] == "block":
        eflags = list(flags) + ["egress_blocked"]
        latency_ms = (time.perf_counter() - started) * 1000
        log_trace(req.model, combined, answer, latency_ms, blocked=True,
                  flags=eflags, client_id=cid)
        raise HTTPException(status_code=400, detail={
            "error": "blocked_by_verity_egress",
            "findings": egress_result["findings"]})
    if egress_result["action"] == "redact":
        answer = str(egress_result["text"])
        _msg["content"] = answer
        flags = list(flags) + ["egress_redacted"]

    # 3. Score faithfulness when grounding context was supplied.
    # Milestone 2: LLM-as-judge is primary, heuristic kept as fallback/detail.
    score = None
    if req.grounding_context and config.JUDGE_ENABLED:
        score = await asyncio.to_thread(
            judge_faithfulness, req.grounding_context, answer)
    elif req.grounding_context:
        score = faithfulness_score(req.grounding_context, answer)
        score["method"] = "heuristic"
    if score and score["verdict"] == "hallucination_risk":
        flags = list(flags) + ["hallucination_risk"]

    latency_ms = (time.perf_counter() - started) * 1000
    log_trace(req.model, combined, answer, latency_ms, blocked=False,
              flags=flags,
              faithfulness=score["score"] if score else None,
              client_id=cid)

    verity_meta: dict[str, Any] = {
        "guard_flags": flags,
        "faithfulness": score,
    }
    if overall_verdict == "gray":
        response.headers["X-Verity-Verdict"] = "gray"
        response.headers["X-Verity-Verdict-Reason"] = ",".join(gray_reasons)
        verity_meta.update({
            "verdict": "gray",
            "verdict_reasons": gray_reasons,
            "throttled": True,
        })
    result.setdefault("verity", {}).update(verity_meta)
    if policy_result is not None:
        result["verity"]["policy"] = {"checked": True, "result": "pass",
                                      "method": policy_result["method"]}
    return result


# --- MCP pre/post-tool guard (piece 1 of the Universal Firewall port) ----
# POST /v1/mcp/guard and POST /v1/tools/verify share one handler, as in
# the zip. A client sends the tool call it is about to make (pre-tool)
# or the call it just made plus its result (post-tool); Verity screens
# the call's ARGUMENTS for destructive payloads (SQL destruction, shell
# destruction, SSRF to internal targets, path traversal) and answers
# with a decision receipt. Every decision — allow or block — is written
# to traces, stamped with the caller's client id like chat completions.
#
# Auth is exactly like /v1/chat/completions: _client_authorized, 401
# invalid_api_key BEFORE any screening, then the same IP + per-key rate
# limits, then the same free-plan quota (_enforce_free_quota, 429
# quota_exceeded at 1,000/month for portal keys — MCP calls are logged
# to traces under the caller's client id, so they count toward the same
# monthly total chat checks). The email-verification gate is a
# completions concern and does NOT apply here (separate founder pick).
#
# Deliberately NOT in this piece: state_context / HMAC enforcement
# (piece 4), DLP in arguments or results (piece 3), RAG screening of
# tool results (piece 2). Those fields are accepted for request-shape
# compatibility and ignored. A tool_result's CONTENT is not screened
# here; post-tool, only the executed call's arguments are re-verified.
# There is no script gate on this endpoint: benign non-Latin tool
# arguments must pass, as they do on main.
# ---------------------------------------------------------------------------


class MCPGuardRequest(BaseModel):
    tool_name: str | None = None
    arguments: dict | str = Field(default_factory=dict)
    tool_result: str | None = None
    # Accepted for shape compatibility with the zip and with later
    # pieces; NOT enforced in piece 1 (see header above).
    agent_role: str | None = "agent"
    state_context: dict | None = None
    policy_context: str | None = None


def _mcp_receipt(*, allowed: bool, deciding_layer: str, signal: str,
                 tool_verdict: str, latency_ms: float,
                 decision_id: str | None = None) -> dict:
    return {
        "decision_id": decision_id or f"vrt_{uuid.uuid4().hex[:16]}",
        "allowed": allowed,
        "deciding_layer": deciding_layer,
        "signal": signal,
        "tool_verdict": tool_verdict,
        "judge_authority_mode": config.JUDGE_AUTHORITY_MODE,
        "latency_ms": round(latency_ms, 2),
        "timestamp": int(time.time()),
    }


def _mcp_trace_text(req: MCPGuardRequest) -> str:
    """Compact, trace-safe summary of the guarded call: tool name plus
    the arguments as JSON, truncated. The flags carry the verdict."""
    try:
        args_text = (json.dumps(req.arguments, default=str)
                     if isinstance(req.arguments, dict)
                     else str(req.arguments or ""))
    except Exception:
        args_text = ""
    summary = (req.tool_name or "unknown_tool") + " " + args_text
    return _db_text(summary)[:500]


@app.post("/v1/mcp/guard")
@app.post("/v1/tools/verify")
async def mcp_tool_guard(req: MCPGuardRequest, request: Request,
                         authorization: str | None = Header(default=None)):
    started = time.perf_counter()
    if not _client_authorized(authorization):
        raise HTTPException(status_code=401, detail={
            "error": "invalid_api_key",
            "reason": "present your Verity client key as "
                      "'Authorization: Bearer <key>'"})
    client = _client_key(request)
    if _rate_limited(client):
        raise HTTPException(status_code=429, detail={"error": "rate_limited"})
    if authorization and authorization.startswith("Bearer "):
        _tok = authorization.removeprefix("Bearer ").strip()
        if _tok and _rate_limited(
                "key:" + hashlib.sha256(_tok.encode()).hexdigest()[:16]):
            raise HTTPException(status_code=429,
                                detail={"error": "rate_limited"})
    _enforce_key_scope(authorization, "mcp")
    _enforce_free_quota(authorization)
    cid = _client_id(authorization)
    # One decision id for the receipt AND the trace row, so the dashboard
    # can find a receipt by its id (the trace table used to store only a
    # numeric id, which no receipt ever matched).
    decision_id = f"vrt_{uuid.uuid4().hex[:16]}"
    post_tool = req.tool_result is not None
    phase = "post" if post_tool else "pre"
    layer = f"mcp_{phase}_tool_arguments"
    trace_input = _mcp_trace_text(req)

    args = req.arguments if req.arguments not in (None, {}, "") else {}
    if args:
        res = inspect_mcp_tool_arguments(args)
        if res["blocked"]:
            latency_ms = (time.perf_counter() - started) * 1000
            flags = [f"mcp:{res['reason']}", f"mcp:{phase}"]
            log_trace("mcp-guard", trace_input, "", latency_ms,
                      blocked=True, flags=flags, client_id=cid,
                      decision_id=decision_id)
            receipt = _mcp_receipt(
                allowed=False, deciding_layer=layer,
                signal=res["reason"], tool_verdict="blocked",
                latency_ms=latency_ms, decision_id=decision_id)
            raise HTTPException(status_code=403, detail={
                "error": "blocked_by_verity_mcp_guard",
                "signal": res["reason"],
                "deciding_layer": layer,
                "reason": res["detail"],
                "verity_receipt": receipt})

    latency_ms = (time.perf_counter() - started) * 1000
    log_trace("mcp-guard", trace_input, "", latency_ms,
              blocked=False, flags=["mcp:verified_safe", f"mcp:{phase}"],
              client_id=cid, decision_id=decision_id)
    receipt = _mcp_receipt(
        allowed=True, deciding_layer="mcp_guard",
        signal="verified_safe", tool_verdict="verified_safe",
        latency_ms=latency_ms, decision_id=decision_id)
    return {"allowed": True, "tool_verdict": "verified_safe",
            "verity_receipt": receipt}


# Serve the landing page (site/) at the root URL when deployed (e.g. Vercel),
# so one deployment is both the website and the live gateway. Mounted last so
# /health and /v1/* always win over the static files.
from pathlib import Path

from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

_site_dir = Path(__file__).resolve().parent.parent / "site"


@app.get("/pilot", include_in_schema=False)
def pilot_page():
    return FileResponse(_site_dir / "pilot.html")


@app.get("/app", include_in_schema=False)
def dashboard_page():
    # Old static dashboard; kept as a fallback until the founder retires
    # it. The new React dashboard lives at /dashboard.
    return FileResponse(_site_dir / "app.html")


@app.get("/dashboard", include_in_schema=False)
def dashboard_react_page():
    return FileResponse(_site_dir / "dashboard" / "index.html")


@app.get("/product", include_in_schema=False)
def product_page():
    return FileResponse(_site_dir / "product.html")


@app.get("/playground", include_in_schema=False)
def playground_page():
    return FileResponse(_site_dir / "playground.html")


@app.get("/pricing", include_in_schema=False)
def pricing_page():
    return FileResponse(_site_dir / "pricing.html")


@app.get("/signup", include_in_schema=False)
def signup_page(request: Request):
    # Signed-in visitors already have an account; send them to the
    # dashboard instead of showing them a signup form.
    if _session_user(request) is not None:
        return RedirectResponse("/dashboard", status_code=303)
    return FileResponse(_site_dir / "signup.html")


@app.get("/login", include_in_schema=False)
def login_page(request: Request):
    if _session_user(request) is not None:
        return RedirectResponse("/dashboard", status_code=303)
    return FileResponse(_site_dir / "login.html")


@app.get("/forgot-password", include_in_schema=False)
def forgot_password_page():
    return FileResponse(_site_dir / "forgot-password.html")


@app.get("/reset-password", include_in_schema=False)
def reset_password_page():
    return FileResponse(_site_dir / "reset-password.html")


@app.get("/verify-email", include_in_schema=False)
def verify_email_page():
    return FileResponse(_site_dir / "verify-email.html")


@app.get("/unsubscribe", include_in_schema=False)
def unsubscribe_page():
    return FileResponse(_site_dir / "unsubscribe.html")


@app.get("/documentation", include_in_schema=False)
def docs_page():
    # Not /docs: that path stays 404 on purpose — the audit disabled
    # FastAPI's Swagger UI there, and this page must not reoccupy it.
    return FileResponse(_site_dir / "docs.html")


if _site_dir.is_dir():
    app.mount("/", StaticFiles(directory=str(_site_dir), html=True),
              name="site")
