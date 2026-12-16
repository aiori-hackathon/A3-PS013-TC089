"""Small-team workspace authentication.

This is intentionally a lightweight, single-workspace sign-in layer, not a full
RBAC/IdP implementation. It protects the API with an HttpOnly, signed session
cookie and gives each investigator a named session. For production deployments,
put the workspace behind your identity provider.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import hmac
import json
import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from app.config import settings
from app.services.security.signing import signing_key

logger = logging.getLogger(__name__)

SESSION_COOKIE = "vigilance_session"
TOKEN_ISSUER = "vigilance-workspace"
PUBLIC_API_PATHS = {
    "/api/auth/status",
    "/api/auth/login",
    "/api/auth/logout",
    "/api/health",
}


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


PBKDF2_PREFIX = "pbkdf2_sha256"
PBKDF2_ITERATIONS = 210_000
_DUMMY_SALT = b"vigilance-timing-salt"
_DUMMY_DIGEST_B64 = _b64encode(bytes(32))
_DUMMY_HASH = (
    f"{PBKDF2_PREFIX}${PBKDF2_ITERATIONS}$"
    f"{_b64encode(_DUMMY_SALT)}${_DUMMY_DIGEST_B64}"
)


def _hash_password(password: str) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 and a per-password random salt."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return (
        f"{PBKDF2_PREFIX}${PBKDF2_ITERATIONS}$"
        f"{_b64encode(salt)}${_b64encode(digest)}"
    )


def _verify_password(password: str, stored: str) -> bool:
    """Verify a password against PBKDF2 or legacy SHA-256 hex digests."""
    if not stored:
        return False
    if stored.startswith(f"{PBKDF2_PREFIX}$"):
        try:
            _, iterations, salt_b64, digest_b64 = stored.split("$", 3)
            salt = _b64decode(salt_b64)
            expected = _b64decode(digest_b64)
            rounds = int(iterations)
        except (ValueError, TypeError):
            return False
        candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
        return hmac.compare_digest(candidate, expected)
    if len(stored) == 64:
        candidate = hashlib.sha256(password.encode("utf-8")).hexdigest()
        return hmac.compare_digest(stored.lower(), candidate)
    return False


@functools.lru_cache(maxsize=1)
def _configured_users() -> List[Dict[str, str]]:
    users: List[Dict[str, str]] = []

    if settings.AUTH_USERS:
        try:
            parsed = json.loads(settings.AUTH_USERS)
            if isinstance(parsed, list):
                for item in parsed:
                    if not isinstance(item, dict):
                        continue
                    email = str(item.get("email", "")).strip().lower()
                    password = str(item.get("password", ""))
                    password_hash = str(item.get("password_sha256", "")).strip().lower()
                    if not email or not (password or password_hash):
                        continue
                    users.append(
                        {
                            "email": email,
                            "name": str(item.get("name") or email.split("@")[0]),
                            "role": str(item.get("role") or "Investigator"),
                            "password_hash": password_hash or _hash_password(password),
                        }
                    )
        except json.JSONDecodeError:
            logger.warning("AUTH_USERS is not valid JSON; falling back to single-user settings.")

    if not users and settings.AUTH_PASSWORD:
        email = (settings.AUTH_USER_EMAIL or "investigator@localhost").strip().lower()
        users.append(
            {
                "email": email,
                "name": settings.AUTH_USER_NAME or "Investigator",
                "role": settings.AUTH_USER_ROLE or "Investigator",
                "password_hash": _hash_password(settings.AUTH_PASSWORD),
            }
        )

    return users


def reset_auth_cache() -> None:
    """Clear the cached user directory after configuration changes (used by tests)."""
    _configured_users.cache_clear()


def auth_enabled() -> bool:
    return bool(settings.AUTH_ENABLED and _configured_users())


def _sign(payload_b64: str) -> str:
    return hmac.new(signing_key(), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()


def issue_session(user: Dict[str, str]) -> tuple[str, datetime]:
    expires_at = datetime.now(timezone.utc) + timedelta(hours=max(1, settings.AUTH_SESSION_HOURS))
    payload = {
        "iss": TOKEN_ISSUER,
        "sub": user["email"],
        "name": user["name"],
        "role": user["role"],
        "iat": int(datetime.now(timezone.utc).timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    payload_b64 = _b64encode(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    return f"{payload_b64}.{_sign(payload_b64)}", expires_at


def verify_session(token: Optional[str]) -> Optional[Dict[str, Any]]:
    if not token or "." not in token:
        return None
    payload_b64, signature = token.rsplit(".", 1)
    if not hmac.compare_digest(_sign(payload_b64), signature):
        return None
    try:
        payload = json.loads(_b64decode(payload_b64))
    except (ValueError, json.JSONDecodeError):
        return None
    if payload.get("iss") != TOKEN_ISSUER:
        return None
    if int(payload.get("exp", 0)) <= int(datetime.now(timezone.utc).timestamp()):
        return None
    return payload


def authenticate(email: str, password: str) -> Optional[Dict[str, str]]:
    normalized_email = (email or "").strip().lower()
    supplied = password or ""
    for user in _configured_users():
        if user["email"] != normalized_email:
            continue
        if _verify_password(supplied, user["password_hash"]):
            return user
        return None
    # Keep unknown-user timing comparable to a real password check.
    _verify_password(supplied, _DUMMY_HASH)
    return None


def public_user(payload: Dict[str, Any]) -> Dict[str, str]:
    return {
        "email": str(payload.get("sub", "")),
        "name": str(payload.get("name") or "Investigator"),
        "role": str(payload.get("role") or "Investigator"),
    }
