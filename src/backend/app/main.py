"""FastAPI application entrypoint for VIGILANCE digital forensics platform."""

import os
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse

from app.config import settings
from app.database import init_db
from app.api import (
    investigations,
    evidence,
    events,
    analysis,
    reports,
    triage,
    demo,
    live,
    ai,
    integrity,
    integrations,
    auth,
)
from app.services.ai.threat_ai import ThreatAIService
from app.services.live.live_service import live_worker
from app.services.security.runtime_monitor import start_runtime_monitor, stop_runtime_monitor
from app.services.security.session_auth import (
    PUBLIC_API_PATHS,
    SESSION_COOKIE,
    auth_enabled,
    verify_session,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifecycle manager: ensure storage directories and database initialization."""
    # 1. Create storage directories
    evidence_dir = Path(settings.EVIDENCE_STORAGE_PATH)
    evidence_dir.mkdir(parents=True, exist_ok=True)

    reports_dir = Path(settings.REPORTS_PATH)
    reports_dir.mkdir(parents=True, exist_ok=True)

    # 2. Initialize database tables
    init_db()

    ai_status = ThreatAIService.instance().status()
    live_worker.start()
    start_runtime_monitor()

    print(f"[VIGILANCE] Forensic platform initialized.")
    print(f"[VIGILANCE] Evidence Storage : {evidence_dir.resolve()}")
    print(f"[VIGILANCE] Reports Directory: {reports_dir.resolve()}")
    print(f"[VIGILANCE] Database URL     : {settings.DATABASE_URL}")
    print(f"[VIGILANCE] Local AI         : {ai_status['model']} ({ai_status['training_samples']} samples)")

    yield

    live_worker.stop()
    stop_runtime_monitor()
    print("[VIGILANCE] Shutting down forensic platform.")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Full-fidelity digital forensics triage and timeline correlation platform.",
    lifespan=lifespan,
)

# CORS Middleware - explicit local origins only; never combine "*" with credentials.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_origin_regex=settings.CORS_ORIGIN_REGEX,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept", "X-Requested-With"],
)

@app.middleware("http")
async def workspace_session_gate(request: Request, call_next):
    """Protect API routes when optional small-team workspace auth is enabled."""
    if not auth_enabled():
        return await call_next(request)

    path = request.url.path.rstrip("/") or "/"
    if (
        request.method == "OPTIONS"
        or not path.startswith("/api/")
        or path in PUBLIC_API_PATHS
    ):
        return await call_next(request)

    if verify_session(request.cookies.get(SESSION_COOKIE)):
        return await call_next(request)

    return JSONResponse(
        status_code=401,
        content={"detail": "Workspace sign-in required."},
    )


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; base-uri 'self'; frame-ancestors 'none'; "
        "object-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; font-src 'self' data:; "
        "connect-src 'self' http://localhost:* http://127.0.0.1:* "
        "ws://localhost:* ws://127.0.0.1:*; "
        "form-action 'self'; manifest-src 'self'"
    ),
}


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    """Add browser hardening headers and keep authenticated API responses uncached."""
    response = await call_next(request)
    if settings.SECURITY_HEADERS_ENABLED:
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        if request.url.scheme == "https":
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
    path = request.url.path
    if path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    elif path == "/" or path.endswith(".html"):
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    elif "/assets/" in path:
        response.headers.setdefault("Cache-Control", "public, max-age=31536000, immutable")
    return response


# Include API Routers under /api prefix
app.include_router(auth.router, prefix="/api")
app.include_router(investigations.router, prefix="/api")
app.include_router(evidence.router, prefix="/api")
app.include_router(events.router, prefix="/api")
app.include_router(analysis.router, prefix="/api")
app.include_router(reports.router, prefix="/api")
app.include_router(triage.router, prefix="/api")
app.include_router(demo.router, prefix="/api")
app.include_router(live.router, prefix="/api")
app.include_router(ai.router, prefix="/api")
app.include_router(integrity.router, prefix="/api")
app.include_router(integrations.router, prefix="/api")


@app.get("/health", tags=["Health"])
@app.get("/api/health", tags=["Health"])
def health_check():
    """Health check endpoint verifying backend service operation."""
    return {
        "status": "HEALTHY",
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "storage_ready": Path(settings.EVIDENCE_STORAGE_PATH).exists(),
        "database_ready": True,
    }


FRONTEND_DIST = Path(__file__).resolve().parents[3] / "frontend" / "dist"

if FRONTEND_DIST.is_dir():
    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_frontend(full_path: str):
        """Serve the built SPA and fall back to index.html for client-side routes."""
        if full_path == "api" or full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not Found")

        dist_root = FRONTEND_DIST.resolve()
        requested = (dist_root / full_path).resolve()
        if requested == dist_root or dist_root in requested.parents:
            if requested.is_file():
                return FileResponse(requested)

        return FileResponse(dist_root / "index.html")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
