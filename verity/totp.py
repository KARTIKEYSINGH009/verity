"""TOTP two-factor codes (RFC 6238), stdlib only.

Secrets are 20 random bytes, base32-encoded for authenticator apps.
Verification accepts the current 30-second step plus one step either
side for clock drift, and rejects any step at or before the last one
that succeeded, so a captured code cannot be replayed inside its
validity window.
"""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP_SECONDS = 30
DIGITS = 6


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def otpauth_uri(secret: str, account: str, issuer: str = "Verity") -> str:
    label = quote(f"{issuer}:{account}", safe="")
    return (f"otpauth://totp/{label}?secret={secret}"
            f"&issuer={quote(issuer, safe='')}"
            f"&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}")


def _code_for_step(secret: str, step: int) -> str:
    key = base64.b32decode(secret)
    digest = hmac.new(key, struct.pack(">Q", step),
                      hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** DIGITS)).zfill(DIGITS)


def code_at(secret: str, timestamp: float | None = None) -> str:
    """The code for a moment in time (tests and enrollment checks)."""
    ts = time.time() if timestamp is None else timestamp
    return _code_for_step(secret, int(ts) // STEP_SECONDS)


def verify(secret: str, code: str, timestamp: float | None = None,
           last_step: int | None = None) -> int | None:
    """Return the matched step, or None. `last_step` is the newest step
    that already succeeded for this account; matches at or before it
    are replays and fail."""
    if not secret or not isinstance(code, str):
        return None
    code = code.strip().replace(" ", "")
    if len(code) != DIGITS or not code.isdigit():
        return None
    ts = time.time() if timestamp is None else timestamp
    current = int(ts) // STEP_SECONDS
    for step in (current, current - 1, current + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(_code_for_step(secret, step), code):
            return step
    return None
