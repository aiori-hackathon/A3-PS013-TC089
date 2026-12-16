"""Workspace authentication endpoints."""

import threading
import time
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

from app.config import settings
from app.services.security.session_auth import (
    SESSION_COOKIE,
    auth_enabled,
    authenticate,
    issue_session,
    public_user,
    verify_session,
)

router = APIRouter(prefix="/auth", tags=["Workspace access"])

LOGIN_MAX_ATTEMPTS = 5
LOGIN_WINDOW_SECONDS = 300
_login_attempts: dict[str, list[float]] = {}
_login_lock = threading.Lock()


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _recent_attempts(ip: str, now: float) -> list[float]:
    attempts = _login_attempts.get(ip, [])
    recent = [stamp for stamp in attempts if now - stamp < LOGIN_WINDOW_SECONDS]
    if recent:
        _login_attempts[ip] = recent
    else:
        _login_attempts.pop(ip, None)
    return recent


def _check_login_rate_limit(ip: str) -> None:
    now = time.monotonic()
    with _login_lock:
        recent = _recent_attempts(ip, now)
        if len(recent) >= LOGIN_MAX_ATTEMPTS:
            retry_after = max(1, int(LOGIN_WINDOW_SECONDS - (now - recent[0])) + 1)
            raise HTTPException(
                status_code=429,
                detail="Too many sign-in attempts. Wait before trying again.",
                headers={"Retry-After": str(retry_after)},
            )


def _record_login_failure(ip: str) -> None:
    now = time.monotonic()
    with _login_lock:
        recent = _recent_attempts(ip, now)
        recent.append(now)
        _login_attempts[ip] = recent
        if len(_login_attempts) > 1024:
            for key in list(_login_attempts):
                _recent_attempts(key, now)


def _clear_login_failures(ip: str) -> None:
    with _login_lock:
        _login_attempts.pop(ip, None)


class LoginRequest(BaseModel):
    email: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=1, max_length=512)


def _status_for(request: Request) -> dict:
    enabled = auth_enabled()
    payload = verify_session(request.cookies.get(SESSION_COOKIE)) if enabled else None
    return {
        "enabled": enabled,
        "authenticated": (not enabled) or bool(payload),
        "user": public_user(payload) if payload else None,
        "session_expires_at": (
            datetime.fromtimestamp(int(payload["exp"]), tz=timezone.utc).isoformat()
            if payload
            else None
        ),
    }


@router.get("/status")
def auth_status(request: Request):
    """Return whether a workspace sign-in is required and who is signed in."""
    return _status_for(request)


@router.post("/login")
def login(request: Request, response: Response, body: LoginRequest):
    """Start a named workspace session using an investigator email and password."""
    if not auth_enabled():
        return {**_status_for(request), "message": "Workspace sign-in is not enabled."}

    client_ip = _client_ip(request)
    _check_login_rate_limit(client_ip)
    user = authenticate(body.email, body.password)
    if not user:
        _record_login_failure(client_ip)
        raise HTTPException(status_code=401, detail="Email or password is incorrect.")

    _clear_login_failures(client_ip)
    token, expires_at = issue_session(user)
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        httponly=True,
        samesite="lax",
        secure=request.url.scheme == "https",
        max_age=max(1, settings.AUTH_SESSION_HOURS) * 3600,
        path="/",
    )
    return {
        "enabled": True,
        "authenticated": True,
        "user": {
            "email": user["email"],
            "name": user["name"],
            "role": user["role"],
        },
        "session_expires_at": expires_at.isoformat(),
    }


@router.post("/logout")
def logout(response: Response):
    """End the current workspace session."""
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"authenticated": False}
