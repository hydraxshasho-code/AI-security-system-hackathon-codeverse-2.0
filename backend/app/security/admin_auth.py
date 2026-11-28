import base64
import hashlib
import hmac
import json
import threading
import time
import uuid
from collections import deque
from typing import Deque, Dict, Optional

from fastapi import Header, HTTPException, Request, status

from app.config import get_settings, is_secret_configured_safely
from app.security.hashing import constant_time_equals

_REVOKED_TOKENS: Dict[str, int] = {}
_REVOKED_LOCK = threading.Lock()

_RATE_WINDOWS: Dict[str, Deque[float]] = {}
_RATE_LOCK = threading.Lock()
_MAX_TOKEN_LENGTH = 4096


def _prune_revoked_tokens(now: int) -> None:
    expired = [k for k, exp in _REVOKED_TOKENS.items() if exp <= now]
    for k in expired:
        _REVOKED_TOKENS.pop(k, None)


def enforce_rate_limit(
    request: Request,
    scope: str,
    max_requests: int,
    window_seconds: int = 60,
) -> None:
    client_ip = request.client.host if request.client and request.client.host else "unknown"
    key = f"{scope}:{client_ip}"
    now = time.monotonic()
    cutoff = now - window_seconds
    with _RATE_LOCK:
        bucket = _RATE_WINDOWS.setdefault(key, deque())
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= max_requests:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests. Please slow down and retry later.",
                headers={"Retry-After": str(window_seconds)},
            )
        bucket.append(now)


def clear_rate_limits_for_tests() -> None:
    with _RATE_LOCK:
        _RATE_WINDOWS.clear()


def issue_admin_session_token(operator_id: str = "admin", ttl_seconds: int = 3600) -> str:
    settings = get_settings()
    if not is_secret_configured_safely(settings.trustfabric_session_secret):
        raise RuntimeError("TRUSTFABRIC_SESSION_SECRET is missing or insecure.")
    now = int(time.time())
    payload = {
        "jti": str(uuid.uuid4()),
        "sub": operator_id,
        "role": "Administrator",
        "iat": now,
        "exp": now + ttl_seconds,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(
        settings.trustfabric_session_secret.encode("utf-8"),
        b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{b64}.{sig}"


def _decode_verified_payload(token: str) -> Optional[dict]:
    try:
        if not token or len(token) > _MAX_TOKEN_LENGTH or "." not in token:
            return None
        b64, sig = token.split(".", 1)
        settings = get_settings()
        if not is_secret_configured_safely(settings.trustfabric_session_secret):
            return None
        expected = hmac.new(
            settings.trustfabric_session_secret.encode("utf-8"),
            b64.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if not constant_time_equals(sig, expected):
            return None
        padded = b64 + "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if not isinstance(payload, dict) or payload.get("role") != "Administrator":
            return None
        return payload
    except Exception:
        return None


def verify_admin_session_token(token: str) -> Optional[str]:
    payload = _decode_verified_payload(token)
    if not payload:
        return None
    now = int(time.time())
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp < now:
        return None
    jti = payload.get("jti")
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with _REVOKED_LOCK:
        _prune_revoked_tokens(now)
        if token_hash in _REVOKED_TOKENS or (isinstance(jti, str) and f"jti:{jti}" in _REVOKED_TOKENS):
            return None
    return str(payload.get("sub", "admin"))


def revoke_admin_session_token(token: str) -> bool:
    payload = _decode_verified_payload(token)
    if not payload:
        return False
    now = int(time.time())
    exp = max(int(payload.get("exp", now)), now + 60)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    jti = payload.get("jti")
    with _REVOKED_LOCK:
        _prune_revoked_tokens(now)
        _REVOKED_TOKENS[token_hash] = exp
        if isinstance(jti, str) and jti:
            _REVOKED_TOKENS[f"jti:{jti}"] = exp
    return True


def is_admin_caller(
    x_admin_key: Optional[str] = None,
    authorization: Optional[str] = None,
) -> Optional[str]:
    settings = get_settings()
    if (
        x_admin_key
        and is_secret_configured_safely(settings.trustfabric_admin_key)
        and constant_time_equals(x_admin_key, settings.trustfabric_admin_key)
    ):
        return "administrator:api-key"

    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        sub = verify_admin_session_token(token)
        if sub:
            return f"administrator:{sub}"
    return None


def require_admin_access(
    x_admin_key: Optional[str] = Header(default=None, alias="X-Admin-Key"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> str:
    principal = is_admin_caller(x_admin_key=x_admin_key, authorization=authorization)
    if principal:
        return principal

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Administrator authentication required.",
    )
