"""
server/auth.py
JWT-style token management for SecureMessenger.
Uses HMAC-SHA256 signed tokens (no external JWT library needed).
"""

import hmac
import hashlib
import base64
import json
import time
import os

# Secret key — in production, load from env or secrets vault
TOKEN_SECRET = os.environ.get("SM_SECRET", "change_me_in_production_32chars!!")
TOKEN_TTL = 3600  # 1 hour


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    pad = 4 - len(s) % 4
    return base64.urlsafe_b64decode(s + "=" * pad)


def create_token(username: str) -> str:
    """Create a signed token: base64(payload).base64(signature)"""
    payload = json.dumps({"sub": username, "iat": time.time(), "exp": time.time() + TOKEN_TTL})
    payload_b64 = _b64(payload.encode())
    sig = hmac.new(TOKEN_SECRET.encode(), payload_b64.encode(), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64(sig)}"


def verify_token(token: str) -> str | None:
    """Returns username if valid, else None."""
    try:
        parts = token.split(".")
        if len(parts) != 2:
            return None
        payload_b64, sig_b64 = parts
        expected_sig = hmac.new(TOKEN_SECRET.encode(), payload_b64.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(_b64(expected_sig), sig_b64):
            return None
        payload = json.loads(_unb64(payload_b64))
        if time.time() > payload["exp"]:
            return None
        return payload["sub"]
    except Exception:
        return None
