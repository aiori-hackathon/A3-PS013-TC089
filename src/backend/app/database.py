"""Database engine, session management, and base declarative class."""

import hashlib
import json

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import declarative_base, sessionmaker
from app.config import DATABASE_URL

connect_args = {}
if DATABASE_URL.startswith("sqlite"):
    connect_args["check_same_thread"] = False
    connect_args["timeout"] = 30

engine = create_engine(
    DATABASE_URL,
    connect_args=connect_args,
    echo=False
)

if DATABASE_URL.startswith("sqlite"):
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, connection_record):
        """Reduce SQLite write amplification while background ingestion is running."""
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
        except Exception:
            pass
        finally:
            cursor.close()


SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

Base = declarative_base()


def get_db():
    """Dependency for obtaining database sessions."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _ensure_indexes():
    """Create model indexes that may be missing from an older existing database."""
    import logging

    logger = logging.getLogger(__name__)
    for table in Base.metadata.tables.values():
        for index in table.indexes:
            try:
                index.create(bind=engine, checkfirst=True)
            except Exception as exc:
                logger.warning("Could not create index %s: %s", index.name, exc)


def _ensure_columns(engine=None):
    """Add columns introduced after the initial schema without dropping data.

    Accepts an optional explicit engine so migrations can be verified against an
    existing (pre-upgrade) database or a fresh one in tests. Defaults to the
    application engine.
    """
    import logging

    logger = logging.getLogger(__name__)
    target_engine = engine if engine is not None else globals()["engine"]
    inspector = inspect(target_engine)
    upgrades = {
        "audit_logs": {
            "sequence": "INTEGER",
            "prev_hash": "VARCHAR(64)",
            "record_hash": "VARCHAR(64)",
        },
        "events": {
            "ai_category": "VARCHAR(100)",
            "ai_confidence": "FLOAT",
            "anomaly_score": "FLOAT",
            "detection_outcome": "VARCHAR(50)",
            "detection_explanation": "TEXT",
        },
        "detection_alerts": {
            "details_json": "TEXT",
        },
        "live_sources": {
            "timezone_hint": "VARCHAR(50)",
            "reference_year": "INTEGER",
            "clock_skew_seconds": "INTEGER DEFAULT 0",
        },
        "evidence_files": {
            "manifest_version": "VARCHAR(32)",
            "manifest_json": "TEXT",
            "manifest_signature": "VARCHAR(128)",
            "source_trust": "VARCHAR(40) DEFAULT 'UNVERIFIED'",
        },
        "triage_measurements": {
            "expected_findings": "INTEGER DEFAULT 0",
            "true_positives": "INTEGER DEFAULT 0",
            "false_positives": "INTEGER DEFAULT 0",
            "false_negatives": "INTEGER DEFAULT 0",
            "precision": "FLOAT",
            "recall": "FLOAT",
            "f1_score": "FLOAT",
        },
    }
    for table_name, columns in upgrades.items():
        if table_name not in inspector.get_table_names():
            continue
        existing = {column["name"] for column in inspector.get_columns(table_name)}
        for column_name, column_type in columns.items():
            if column_name in existing:
                continue
            try:
                with target_engine.begin() as connection:
                    connection.execute(
                        text(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_type}")
                    )
            except Exception as exc:
                logger.warning("Could not add %s.%s: %s", table_name, column_name, exc)


def _backfill_audit_chain():
    """Seal audit rows that existed before the tamper-evident chain was introduced."""
    import logging

    from app.models.models import AuditLog

    logger = logging.getLogger(__name__)
    db = SessionLocal()
    try:
        records = (
            db.query(AuditLog)
            .order_by(AuditLog.timestamp.asc(), AuditLog.id.asc())
            .all()
        )
        previous_hash = "0" * 64
        for sequence, record in enumerate(records, start=1):
            if record.sequence is not None and record.record_hash:
                previous_hash = record.record_hash
                continue
            record.sequence = sequence
            record.prev_hash = previous_hash
            payload = {
                "sequence": record.sequence,
                "prev_hash": record.prev_hash,
                "investigation_id": record.investigation_id,
                "evidence_id": record.evidence_id,
                "action": record.action,
                "actor": record.actor,
                "timestamp": record.timestamp.isoformat() if record.timestamp else None,
                "details": record.details,
            }
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
            record.record_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            previous_hash = record.record_hash
        db.commit()
    except Exception as exc:
        db.rollback()
        logger.warning("Could not backfill audit chain: %s", exc)
    finally:
        db.close()


def init_db():
    """Initialize database tables and apply additive schema upgrades."""
    import app.models.models  # noqa: F401
    Base.metadata.create_all(bind=engine)
    _ensure_columns()
    _backfill_audit_chain()
    _ensure_indexes()
