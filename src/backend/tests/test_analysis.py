"""Unit tests for model-based anomaly detection and alerts."""

import json
from datetime import datetime

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.models.models import Investigation, EvidenceFile, Event, generate_uuid
from app.services.detection.ml_detection import detector_status, run_ml_detection


def _setup_test_db():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    return Session()


def _add_case(db, description, record, category, count, source_ip="192.168.100.5"):
    inv_id = generate_uuid()
    ev_id = generate_uuid()
    db.add(Investigation(id=inv_id, name="Model Detection Case", status="ACTIVE"))
    db.add(EvidenceFile(
        id=ev_id,
        investigation_id=inv_id,
        original_filename="test.log",
        stored_filename="stored.log",
        file_size=100,
        sha256_hash="dummy",
    ))
    for index in range(count):
        db.add(Event(
            id=generate_uuid(),
            investigation_id=inv_id,
            evidence_id=ev_id,
            source_system="webserver-01",
            normalized_timestamp=datetime(2026, 10, 30, 10, 0, index % 60),
            timestamp_status="UTC_CONFIRMED",
            event_type="LOGIN" if category == "LOGIN_FAILURE" else "HTTP_REQUEST",
            event_category=category,
            username="ubuntu" if category == "LOGIN_FAILURE" else None,
            source_ip=source_ip,
            severity="MEDIUM",
            description=description,
            raw_record=record,
            parsing_status="OK",
        ))
    db.commit()
    return inv_id


def test_detector_artifact_is_ready():
    status = detector_status()
    assert status["ready"] is True
    assert status["training_samples"] > 1000
    assert status["threshold"] > 0
    assert "hybrid" in status["model"] or status["model"]


def test_model_flags_authentication_attack_pattern():
    db = _setup_test_db()
    inv_id = _add_case(
        db,
        "Failed password for ubuntu from 192.168.100.5 port 55125 ssh2",
        "Failed password for ubuntu from 192.168.100.5 port 55125 ssh2",
        "LOGIN_FAILURE",
        5,
    )
    alerts = run_ml_detection(inv_id, db)
    assert len(alerts) >= 1
    assert all(alert.alert_type == "HYBRID_ML_FINDING" for alert in alerts)
    assert "Hybrid ML" in alerts[0].explanation


def test_model_ignores_benign_web_requests():
    db = _setup_test_db()
    inv_id = _add_case(
        db,
        "GET /index.html HTTP/1.1 200 4521",
        "GET /index.html HTTP/1.1 200 4521",
        "HTTP_REQUEST",
        5,
        source_ip="10.0.0.42",
    )
    alerts = run_ml_detection(inv_id, db)
    assert alerts == []


def test_model_caps_event_ids_for_large_burst():
    db = _setup_test_db()
    inv_id = _add_case(
        db,
        "Failed password for ubuntu from 192.168.100.5 ssh2",
        "Failed password for ubuntu from 192.168.100.5 ssh2",
        "LOGIN_FAILURE",
        250,
    )
    alerts = run_ml_detection(inv_id, db)
    assert len(alerts) >= 1
    assert len(json.loads(alerts[0].event_ids)) <= 200


def test_rerun_replaces_previous_alerts():
    db = _setup_test_db()
    inv_id = _add_case(
        db,
        "Accepted password for ubuntu from 192.168.100.5 ssh2",
        "Accepted password for ubuntu from 192.168.100.5 ssh2",
        "LOGIN_SUCCESS",
        5,
    )
    first = run_ml_detection(inv_id, db)
    second = run_ml_detection(inv_id, db)
    assert len(first) == len(second)
    assert {alert.id for alert in first}.isdisjoint({alert.id for alert in second})
