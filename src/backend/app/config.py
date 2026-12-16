"""Configuration module for VIGILANCE digital forensics platform."""

import os
from pathlib import Path
from pydantic_settings import BaseSettings

# Base directories
BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent


class Settings(BaseSettings):
    APP_NAME: str = "VIGILANCE Digital Forensics Platform"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False
    DEMO_MODE: bool = False

    # Storage paths
    EVIDENCE_STORAGE_PATH: str = os.getenv(
        "EVIDENCE_STORAGE_PATH",
        str((PROJECT_ROOT / "evidence_storage").resolve())
    )
    REPORTS_PATH: str = os.getenv(
        "REPORTS_PATH",
        str((PROJECT_ROOT / "generated_reports").resolve())
    )
    SAMPLE_DATA_PATH: str = os.getenv(
        "SAMPLE_DATA_PATH",
        str((PROJECT_ROOT / "sample_data").resolve())
    )

    # Small-team workspace access. Disabled by default so local/demo mode still works.
    AUTH_ENABLED: bool = os.getenv("AUTH_ENABLED", "false").lower() == "true"
    AUTH_USERS: str = os.getenv("AUTH_USERS", "")
    AUTH_USER_EMAIL: str = os.getenv("AUTH_USER_EMAIL", "")
    AUTH_USER_NAME: str = os.getenv("AUTH_USER_NAME", "Investigator")
    AUTH_USER_ROLE: str = os.getenv("AUTH_USER_ROLE", "Investigator")
    AUTH_PASSWORD: str = os.getenv("AUTH_PASSWORD", "")
    AUTH_SESSION_HOURS: int = int(os.getenv("AUTH_SESSION_HOURS", "12"))

    # Evidence signing and runtime tamper monitoring
    EVIDENCE_SIGNING_KEY: str = os.getenv("EVIDENCE_SIGNING_KEY", "")
    EVIDENCE_SIGNING_KEY_PATH: str = os.getenv(
        "EVIDENCE_SIGNING_KEY_PATH",
        str((BACKEND_DIR / ".secrets" / "evidence_signing.key").resolve())
    )
    SOURCE_ATTESTATION_KEY: str = os.getenv("SOURCE_ATTESTATION_KEY", "")
    RTM_ENABLED: bool = os.getenv("RTM_ENABLED", "false").lower() == "true"
    RTM_INTERVAL_SECONDS: int = int(os.getenv("RTM_INTERVAL_SECONDS", "300"))

    # Database
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{str((BACKEND_DIR / 'vigilance.db').resolve())}"
    )

    # Upload constraints
    MAX_FILE_SIZE_MB: int = int(os.getenv("MAX_FILE_SIZE_MB", "100"))
    MAX_FILE_SIZE_BYTES: int = MAX_FILE_SIZE_MB * 1024 * 1024
    # ".xml" covers Windows Event Log XML exports and other XML log formats.
    # Binary ".evtx" is intentionally excluded: it requires conversion to XML
    # (wevtutil epl) before it can be parsed as text.
    ALLOWED_EXTENSIONS: set = {".csv", ".json", ".jsonl", ".log", ".txt", ".xml"}

    # Live multi-source ingestion
    LIVE_SOURCE_ROOT: str = os.getenv(
        "LIVE_SOURCE_ROOT",
        str((PROJECT_ROOT / "sample_data").resolve())
    )
    LIVE_POLL_SECONDS: float = float(os.getenv("LIVE_POLL_SECONDS", "2"))
    LIVE_MAX_LINES_PER_TICK: int = int(os.getenv("LIVE_MAX_LINES_PER_TICK", "12"))
    LIVE_MAX_BYTES_PER_TICK: int = int(os.getenv("LIVE_MAX_BYTES_PER_TICK", "262144"))
    LIVE_AUTO_ANALYZE: bool = os.getenv("LIVE_AUTO_ANALYZE", "true").lower() == "true"

    # Local AI layer
    AI_ENABLED: bool = os.getenv("AI_ENABLED", "true").lower() == "true"
    AI_OVERRIDE_CATEGORY: bool = os.getenv("AI_OVERRIDE_CATEGORY", "false").lower() == "true"
    AI_MIN_CONFIDENCE: float = float(os.getenv("AI_MIN_CONFIDENCE", "0.45"))
    AI_TRAINING_LIMIT: int = int(os.getenv("AI_TRAINING_LIMIT", "2500"))
    AI_INSIGHT_LIMIT: int = int(os.getenv("AI_INSIGHT_LIMIT", "2000"))

    ML_DETECTOR_PATH: str = os.getenv(
        "ML_DETECTOR_PATH",
        str((BACKEND_DIR / "app" / "ml" / "artifacts" / "anomaly_detector.joblib").resolve())
    )
    ML_HYBRID_MODEL_PATH: str = os.getenv(
        "ML_HYBRID_MODEL_PATH",
        str((BACKEND_DIR / "app" / "ml" / "artifacts" / "hybrid_model.joblib.gz").resolve())
    )
    ML_SEQUENCE_MODEL_PATH: str = os.getenv(
        "ML_SEQUENCE_MODEL_PATH",
        str((BACKEND_DIR / "app" / "ml" / "artifacts" / "sequence_model.joblib.gz").resolve())
    )
    ML_CHAIN_LINK_SECONDS: int = int(os.getenv("ML_CHAIN_LINK_SECONDS", "3600"))
    ML_CHAIN_MAX_EVENTS: int = int(os.getenv("ML_CHAIN_MAX_EVENTS", "80"))
    ML_CHAIN_MIN_SCORE: float = float(os.getenv("ML_CHAIN_MIN_SCORE", "0.35"))
    ML_MAX_ALERTS: int = int(os.getenv("ML_MAX_ALERTS", "50"))

    # AIORI Internet Measurement Network bridge
    AIORI_MEASUREMENTS_URL: str = os.getenv("AIORI_MEASUREMENTS_URL", "")
    AIORI_API_TOKEN: str = os.getenv("AIORI_API_TOKEN", "")
    AIORI_TIMEOUT_SECONDS: float = float(os.getenv("AIORI_TIMEOUT_SECONDS", "12"))
    AIORI_MAX_MEASUREMENTS: int = int(os.getenv("AIORI_MAX_MEASUREMENTS", "5000"))

    # CORS
    CORS_ORIGINS: list = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
        "http://localhost:5175",
        "http://127.0.0.1:5175",
    ]
    CORS_ORIGIN_REGEX: str = os.getenv(
        "CORS_ORIGIN_REGEX",
        r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
    )
    SECURITY_HEADERS_ENABLED: bool = (
        os.getenv("SECURITY_HEADERS_ENABLED", "true").lower() == "true"
    )

    class Config:
        env_file = ".env"
        extra = "allow"


settings = Settings()

# Direct constant exports as requested by specifications
EVIDENCE_STORAGE_PATH = settings.EVIDENCE_STORAGE_PATH
REPORTS_PATH = settings.REPORTS_PATH
DATABASE_URL = settings.DATABASE_URL
MAX_FILE_SIZE_MB = settings.MAX_FILE_SIZE_MB
ALLOWED_EXTENSIONS = settings.ALLOWED_EXTENSIONS
LIVE_SOURCE_ROOT = settings.LIVE_SOURCE_ROOT
ML_DETECTOR_PATH = settings.ML_DETECTOR_PATH
ML_HYBRID_MODEL_PATH = settings.ML_HYBRID_MODEL_PATH
ML_MAX_ALERTS = settings.ML_MAX_ALERTS
