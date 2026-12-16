import hashlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.database import Base, get_db
from app.main import app
from app.models.models import Investigation, LiveSource
from app.services.ingestion import ingestor as ingestor_module
from app.services.ingestion.ingestor import IngestionService
from app.services.live.live_service import LiveIngestionWorker


def _make_session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    return sessionmaker(autocommit=False, autoflush=False, bind=engine)()


def _add_source(
    db,
    source_root: Path,
    content: bytes,
    batch_lines: int,
    format_hint: str = "syslog",
    timezone_hint: str = "UTC",
    reference_year: int = 2024,
    clock_skew_seconds: int = 0,
):
    source_root.mkdir(parents=True, exist_ok=True)
    source_path = source_root / "source.log"
    source_path.write_bytes(content)
    investigation = Investigation(name="Live Hardening Case", status="ACTIVE")
    db.add(investigation)
    db.flush()
    source = LiveSource(
        investigation_id=investigation.id,
        name="source",
        source_path=str(source_path),
        mode="TAIL",
        format_hint=format_hint,
        timezone_hint=timezone_hint,
        reference_year=reference_year,
        clock_skew_seconds=clock_skew_seconds,
        poll_seconds=1,
        batch_lines=batch_lines,
        status="ACTIVE",
        offset=0,
        replay_index=0,
    )
    db.add(source)
    db.commit()
    db.refresh(source)
    return investigation, source


def test_tail_cursor_uses_exact_bytes_and_skips_blank_lines(tmp_path, monkeypatch):
    db = _make_session()
    source_root = tmp_path / "live"
    content = b"first\r\n\r\nsecond\nthird\r\n"
    _, source = _add_source(db, source_root, content, batch_lines=2)
    monkeypatch.setattr(settings, "LIVE_SOURCE_ROOT", str(source_root))
    monkeypatch.setattr(settings, "LIVE_MAX_BYTES_PER_TICK", 1024 * 1024)

    sealed_batches = []

    def capture_batch(_db, _source, lines):
        sealed_batches.append(list(lines))

    worker = LiveIngestionWorker()
    monkeypatch.setattr(worker, "_seal_and_ingest", capture_batch)

    worker._poll_source(db, source)
    assert sealed_batches == [["first", "second"]]
    assert source.offset == content.index(b"third")

    worker._poll_source(db, source)
    assert sealed_batches == [["first", "second"], ["third"]]
    assert source.offset == len(content)

    worker._poll_source(db, source)
    assert len(sealed_batches) == 2
    assert source.offset == len(content)
    db.close()


def test_csv_live_batches_reinject_the_header(tmp_path, monkeypatch):
    db = _make_session()
    source_root = tmp_path / "live"
    evidence_root = tmp_path / "evidence"
    content = (
        b"timestamp,user,action\n"
        b"2024-01-01T00:00:00Z,alice,login\n"
        b"2024-01-01T00:00:01Z,bob,login\n"
    )
    investigation, source = _add_source(
        db,
        source_root,
        content,
        batch_lines=2,
        format_hint="csv",
        timezone_hint="UTC+05:30",
        reference_year=2025,
        clock_skew_seconds=120,
    )
    monkeypatch.setattr(settings, "LIVE_SOURCE_ROOT", str(source_root))
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_PATH", str(evidence_root))

    process_calls = []

    def skip_processing(_self, evidence_id, job_id, source_system=None, **kwargs):
        process_calls.append({
            "evidence_id": evidence_id,
            "job_id": job_id,
            "source_system": source_system,
            **kwargs,
        })

    monkeypatch.setattr(IngestionService, "process_evidence", skip_processing)
    worker = LiveIngestionWorker()

    worker._poll_source(db, source)
    worker._poll_source(db, source)

    batch_dir = evidence_root / investigation.id / "live" / source.id
    first_batch = (batch_dir / "batch_000001.log").read_text(encoding="utf-8")
    second_batch = (batch_dir / "batch_000002.log").read_text(encoding="utf-8")
    assert first_batch == (
        "timestamp,user,action\n"
        "2024-01-01T00:00:00Z,alice,login\n"
    )
    assert second_batch == (
        "timestamp,user,action\n"
        "2024-01-01T00:00:01Z,bob,login\n"
    )
    assert process_calls[-1]["timezone_hint"] == "UTC+05:30"
    assert process_calls[-1]["reference_year"] == 2025
    assert process_calls[-1]["clock_skew_seconds"] == 120
    db.close()


def test_live_batch_runs_detection_once(tmp_path, monkeypatch):
    db = _make_session()
    source_root = tmp_path / "live"
    evidence_root = tmp_path / "evidence"
    content = (
        b"Oct 30 10:01:00 host sshd[1]: Failed password for invalid user "
        b"u1 from 192.0.2.1\n"
    )
    _, source = _add_source(db, source_root, content, batch_lines=1)
    monkeypatch.setattr(settings, "LIVE_SOURCE_ROOT", str(source_root))
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_PATH", str(evidence_root))

    detection_calls = []

    def count_detection(investigation_id, db_session, force_rescore=False):
        detection_calls.append((investigation_id, force_rescore))
        return []

    monkeypatch.setattr(ingestor_module, "run_ml_detection", count_detection)
    worker = LiveIngestionWorker()

    worker._poll_source(db, source)

    assert len(detection_calls) == 1
    db.close()


@pytest.fixture
def api_client():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def test_live_source_metadata_can_be_created_and_updated(tmp_path, monkeypatch, api_client):
    source_root = tmp_path / "live"
    source_root.mkdir()
    (source_root / "auth.log").write_text("Oct 30 10:00:00 host sshd: accepted\n", encoding="utf-8")
    monkeypatch.setattr(settings, "LIVE_SOURCE_ROOT", str(source_root))

    investigation = api_client.post("/api/investigations", json={"name": "Metadata Case"})
    assert investigation.status_code == 201
    investigation_id = investigation.json()["id"]

    created = api_client.post("/api/live/sources", json={
        "investigation_id": investigation_id,
        "name": "metadata feed",
        "source_path": "auth.log",
        "mode": "REPLAY",
        "format_hint": "syslog",
        "timezone_hint": "UTC",
        "reference_year": 2024,
        "clock_skew_seconds": 0,
        "poll_seconds": 1,
        "batch_lines": 5,
        "auto_start": False,
    })
    assert created.status_code == 201
    assert created.json()["timezone_hint"] == "UTC"
    assert created.json()["reference_year"] == 2024

    source_id = created.json()["id"]
    updated = api_client.put(f"/api/live/sources/{source_id}", json={
        "timezone_hint": "UTC+05:30",
        "reference_year": 2025,
        "clock_skew_seconds": 120,
    })
    assert updated.status_code == 200
    assert updated.json()["timezone_hint"] == "UTC+05:30"
    assert updated.json()["reference_year"] == 2025
    assert updated.json()["clock_skew_seconds"] == 120

    invalid = api_client.put(f"/api/live/sources/{source_id}", json={
        "timezone_hint": "UTC",
        "reference_year": 1969,
        "clock_skew_seconds": 0,
    })
    assert invalid.status_code == 422


def test_push_endpoint_propagates_time_metadata(tmp_path, monkeypatch, api_client):
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_PATH", str(tmp_path / "evidence"))
    process_calls = []

    def skip_processing(_self, evidence_id, job_id, source_system=None, **kwargs):
        process_calls.append({
            "evidence_id": evidence_id,
            "job_id": job_id,
            "source_system": source_system,
            **kwargs,
        })

    monkeypatch.setattr(IngestionService, "process_evidence", skip_processing)
    investigation = api_client.post("/api/investigations", json={"name": "Push Metadata Case"})
    investigation_id = investigation.json()["id"]

    response = api_client.post("/api/live/push", json={
        "investigation_id": investigation_id,
        "source_name": "pushed feed",
        "format_hint": "syslog",
        "timezone_hint": "UTC-03:00",
        "reference_year": 2026,
        "clock_skew_seconds": -45,
        "records": [{"raw": "Oct 30 10:01:00 host sshd: accepted"}],
    })
    assert response.status_code == 201
    assert response.json()["records_received"] == 1
    assert process_calls[-1]["timezone_hint"] == "UTC-03:00"
    assert process_calls[-1]["reference_year"] == 2026
    assert process_calls[-1]["clock_skew_seconds"] == -45

    sources = api_client.get("/api/live/sources", params={"investigation_id": investigation_id})
    assert sources.status_code == 200
    source = sources.json()[0]
    assert source["mode"] == "PUSH"
    assert source["timezone_hint"] == "UTC-03:00"
    assert source["reference_year"] == 2026
    assert source["clock_skew_seconds"] == -45


def test_tamper_endpoint_propagates_time_metadata(tmp_path, monkeypatch, api_client):
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_PATH", str(tmp_path / "evidence"))
    process_calls = []

    def skip_processing(_self, evidence_id, job_id, source_system=None, **kwargs):
        process_calls.append({
            "evidence_id": evidence_id,
            "job_id": job_id,
            "source_system": source_system,
            **kwargs,
        })

    monkeypatch.setattr(IngestionService, "process_evidence", skip_processing)
    investigation = api_client.post("/api/investigations", json={"name": "Tamper Metadata Case"})
    investigation_id = investigation.json()["id"]

    response = api_client.post("/api/live/tamper-check", json={
        "investigation_id": investigation_id,
        "source_name": "tamper feed",
        "modified_raw": "Oct 30 10:01:00 host sshd: modified",
        "expected_original_hash": "a" * 64,
        "format_hint": "syslog",
        "timezone_hint": "UTC+02:00",
        "reference_year": 2025,
        "clock_skew_seconds": 30,
    })
    assert response.status_code == 201
    assert response.json()["result"] == "MISMATCH"
    assert process_calls[-1]["timezone_hint"] == "UTC+02:00"
    assert process_calls[-1]["reference_year"] == 2025
    assert process_calls[-1]["clock_skew_seconds"] == 30

    sources = api_client.get("/api/live/sources", params={"investigation_id": investigation_id})
    assert sources.status_code == 200
    source = sources.json()[0]
    assert source["timezone_hint"] == "UTC+02:00"
    assert source["reference_year"] == 2025
    assert source["clock_skew_seconds"] == 30


def test_tamper_check_matches_exact_original_bytes(tmp_path, monkeypatch, api_client):
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_PATH", str(tmp_path / "evidence"))
    process_calls = []

    def skip_processing(_self, evidence_id, job_id, source_system=None, **kwargs):
        process_calls.append({"evidence_id": evidence_id, "job_id": job_id, "source_system": source_system, **kwargs})

    monkeypatch.setattr(IngestionService, "process_evidence", skip_processing)
    investigation = api_client.post("/api/investigations", json={"name": "Tamper Match Case"})
    investigation_id = investigation.json()["id"]

    raw = "Oct 30 10:01:00 host sshd: accepted\n"
    expected_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    response = api_client.post("/api/live/tamper-check", json={
        "investigation_id": investigation_id,
        "source_name": "tamper feed",
        "modified_raw": raw,
        "expected_original_hash": expected_hash,
        "format_hint": "syslog",
        "timezone_hint": "UTC",
        "reference_year": 2024,
        "clock_skew_seconds": 0,
    })
    assert response.status_code == 201
    assert response.json()["result"] == "MATCH"
    assert response.json()["recalculated_hash"] == expected_hash
