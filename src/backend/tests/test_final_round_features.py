"""Integration tests for final-round live ingestion, AI, assistant, and integrity APIs."""

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.database import Base, get_db
from app.main import app
from app.models.models import AuditLog, LiveSource
from app.services.ingestion.ingestor import IngestionService
from app.services.live.live_service import LiveIngestionWorker


test_engine = create_engine(
    "sqlite://",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
Base.metadata.create_all(bind=test_engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db
client = TestClient(app)


def _create_investigation(name: str) -> str:
    response = client.post("/api/investigations", json={"name": name})
    assert response.status_code == 201
    return response.json()["id"]


def test_live_source_crud_and_status(tmp_path, monkeypatch):
    root = tmp_path / "live_logs"
    root.mkdir()
    (root / "auth.log").write_text("Oct 30 10:00:00 host sshd: accepted\n", encoding="utf-8")
    monkeypatch.setattr(settings, "LIVE_SOURCE_ROOT", str(root))

    inv_id = _create_investigation("Live Source Case")
    payload = {
        "investigation_id": inv_id,
        "name": "auth feed",
        "source_path": "auth.log",
        "mode": "REPLAY",
        "format_hint": "syslog",
        "poll_seconds": 1,
        "batch_lines": 5,
        "auto_start": False,
    }
    response = client.post("/api/live/sources", json=payload)
    assert response.status_code == 201
    source = response.json()
    assert source["status"] == "PAUSED"
    assert source["mode"] == "REPLAY"

    listed = client.get("/api/live/sources", params={"investigation_id": inv_id})
    assert listed.status_code == 200
    assert len(listed.json()) == 1

    started = client.post(f"/api/live/sources/{source['id']}/start")
    assert started.status_code == 200
    assert started.json()["status"] == "ACTIVE"

    paused = client.post(f"/api/live/sources/{source['id']}/pause")
    assert paused.status_code == 200
    assert paused.json()["status"] == "PAUSED"

    worker = client.get("/api/live/status")
    assert worker.status_code == 200
    assert worker.json()["source_root"] == str(root.resolve())


def test_ai_status_insights_assistant_and_integrity():
    inv_id = _create_investigation("AI Assistant Case")

    status = client.get("/api/ai/status")
    assert status.status_code == 200
    assert status.json()["ready"] is True
    assert len(status.json()["categories"]) >= 4

    insights = client.get(f"/api/ai/insights/{inv_id}")
    assert insights.status_code == 200
    assert insights.json()["investigation_id"] == inv_id
    assert insights.json()["available"] is True

    assistant_status = client.get("/api/assistant/status")
    assert assistant_status.status_code == 200
    assert assistant_status.json()["provider"] in {"local-grounded", "ollama"}

    answer = client.post(
        "/api/assistant/query",
        json={
            "investigation_id": inv_id,
            "question": "What should I do next and how safe is the evidence?",
        },
    )
    assert answer.status_code == 200
    body = answer.json()
    assert body["grounded"] is True
    assert len(body["answer"]) > 20
    assert body["citations"]

    integrity = client.get(f"/api/integrity/chain/{inv_id}")
    assert integrity.status_code == 200
    assert integrity.json()["verified"] is True


def test_live_replay_seals_evidence_and_ingests_events(tmp_path, monkeypatch):
    source_root = tmp_path / "live"
    source_root.mkdir()
    evidence_root = tmp_path / "evidence"
    source_file = source_root / "auth.log"
    source_file.write_text(
        "\n".join(
            f"Oct 30 10:{index:02d}:00 host sshd[1]: Failed password for invalid user u{index} from 192.0.2.{index}"
            for index in range(1, 6)
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(settings, "LIVE_SOURCE_ROOT", str(source_root))
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_PATH", str(evidence_root))

    inv_id = _create_investigation("Live Replay Case")
    response = client.post(
        "/api/live/sources",
        json={
            "investigation_id": inv_id,
            "name": "auth-feed",
            "source_path": "auth.log",
            "mode": "REPLAY",
            "format_hint": "syslog",
            "batch_lines": 10,
            "auto_start": False,
        },
    )
    assert response.status_code == 201

    db = TestingSessionLocal()
    try:
        source = db.query(LiveSource).filter(LiveSource.id == response.json()["id"]).first()
        assert source is not None
        LiveIngestionWorker()._poll_source(db, source)
        db.commit()
    finally:
        db.close()

    sealed = evidence_root / inv_id / "live" / response.json()["id"] / "batch_000001.log"
    assert sealed.is_file()
    assert sealed.read_bytes().startswith(b"Oct 30 10:01:00")

    events = client.get(f"/api/investigations/{inv_id}/events")
    assert events.status_code == 200
    assert len(events.json()["events"]) >= 5

    integrity = client.get(f"/api/integrity/chain/{inv_id}")
    assert integrity.status_code == 200
    assert integrity.json()["verified"] is True
    assert integrity.json()["record_count"] >= 3


def test_audit_chain_detects_tampering():
    inv_id = _create_investigation("Chain Tamper Case")
    db = TestingSessionLocal()
    try:
        record = db.query(AuditLog).filter(AuditLog.investigation_id == inv_id).first()
        assert record is not None
        record.details = "TAMPERED"
        db.commit()
    finally:
        db.close()

    result = client.get(f"/api/integrity/chain/{inv_id}")
    assert result.status_code == 200
    assert result.json()["verified"] is False
    assert result.json()["broken_at_sequence"] is not None


def test_ingestion_automatically_runs_model_detection(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_PATH", str(tmp_path / "evidence"))
    sample = Path(settings.SAMPLE_DATA_PATH) / "scenario_1" / "auth_log.csv"
    inv_id = _create_investigation("Auto Analysis Case")

    db = TestingSessionLocal()
    try:
        IngestionService(db).ingest_file(
            investigation_id=inv_id,
            file_bytes=sample.read_bytes(),
            original_filename="auth_log.csv",
            source_system="sshd",
        )
    finally:
        db.close()

    alerts = client.get(f"/api/investigations/{inv_id}/alerts")
    assert alerts.status_code == 200
    assert len(alerts.json()) > 0

    db = TestingSessionLocal()
    try:
        auto_runs = (
            db.query(AuditLog)
            .filter(
                AuditLog.investigation_id == inv_id,
                AuditLog.action == "AUTO_ANALYSIS_EXECUTED",
            )
            .count()
        )
    finally:
        db.close()
    assert auto_runs >= 1
