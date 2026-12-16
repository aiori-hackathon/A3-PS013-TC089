from datetime import datetime

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.models.models import DetectionAlert, Event, EvidenceFile, Investigation, generate_uuid
from app.services.detection import ml_detection
from app.services.detection.ml_detection import run_ml_detection


def _setup_db(tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'alerts.db').as_posix()}")
    Base.metadata.create_all(bind=engine)
    return engine, sessionmaker(bind=engine)


def _add_case(db, count=5):
    inv_id = generate_uuid()
    ev_id = generate_uuid()
    db.add(Investigation(id=inv_id, name="Alert Atomicity Case", status="ACTIVE"))
    db.add(EvidenceFile(
        id=ev_id,
        investigation_id=inv_id,
        original_filename="test.log",
        stored_filename="stored.log",
        file_size=100,
        sha256_hash="dummy",
    ))
    description = "Failed password for ubuntu from 192.0.2.55 port 55125 ssh2"
    for index in range(count):
        db.add(Event(
            id=generate_uuid(),
            investigation_id=inv_id,
            evidence_id=ev_id,
            source_system="sshd",
            normalized_timestamp=datetime(2026, 10, 30, 10, 0, index),
            timestamp_status="UTC_CONFIRMED",
            event_type="LOGIN_FAILURE",
            event_category="LOGIN_FAILURE",
            username="ubuntu",
            source_ip="192.0.2.55",
            severity="MEDIUM",
            description=description,
            raw_record=description,
            parsing_status="OK",
        ))
    db.commit()
    return inv_id, ev_id, description


def test_rerun_never_commits_an_empty_alert_set(tmp_path):
    _, Session = _setup_db(tmp_path)
    db = Session()
    inv_id, _, _ = _add_case(db)

    first = run_ml_detection(inv_id, db)
    assert first
    first_ids = {alert.id for alert in first}

    observed_counts = []

    def probe_committed_alerts(session):
        reader = Session()
        try:
            observed_counts.append(
                reader.query(DetectionAlert)
                .filter(DetectionAlert.investigation_id == inv_id)
                .count()
            )
        finally:
            reader.close()

    event.listen(db, "after_commit", probe_committed_alerts)
    try:
        second = run_ml_detection(inv_id, db)
    finally:
        event.remove(db, "after_commit", probe_committed_alerts)

    assert observed_counts
    assert 0 not in observed_counts
    assert observed_counts[0] == len(first_ids)
    assert observed_counts[-1] == len(second)
    assert first_ids.isdisjoint({alert.id for alert in second})
    db.close()


def test_scoring_failure_preserves_chain_and_rule_alerts(tmp_path, monkeypatch):
    _, Session = _setup_db(tmp_path)
    db = Session()
    inv_id, ev_id, description = _add_case(db)

    first = run_ml_detection(inv_id, db)
    assert first
    first_ids = {alert.id for alert in first}

    rule_alert = DetectionAlert(
        id=generate_uuid(),
        investigation_id=inv_id,
        rule_name="RULE_TEST",
        severity="HIGH",
        explanation="Rule alert preserved",
        event_ids="[]",
        ip_addresses="[]",
        usernames="[]",
        created_at=datetime.utcnow(),
        alert_type="RULE_TEST_RESULT",
    )
    db.add(rule_alert)
    db.add(Event(
        id=generate_uuid(),
        investigation_id=inv_id,
        evidence_id=ev_id,
        source_system="sshd",
        normalized_timestamp=datetime(2026, 10, 30, 10, 1, 0),
        timestamp_status="UTC_CONFIRMED",
        event_type="LOGIN_FAILURE",
        event_category="LOGIN_FAILURE",
        username="root",
        source_ip="192.0.2.55",
        severity="MEDIUM",
        description=description,
        raw_record=description,
        parsing_status="OK",
    ))
    db.commit()

    def fail_scoring(texts):
        raise RuntimeError("model unavailable")

    monkeypatch.setattr(ml_detection, "predict_texts", fail_scoring)
    with pytest.raises(RuntimeError):
        run_ml_detection(inv_id, db)

    remaining = (
        db.query(DetectionAlert)
        .filter(DetectionAlert.investigation_id == inv_id)
        .all()
    )
    assert first_ids.issubset({alert.id for alert in remaining})
    assert rule_alert.id in {alert.id for alert in remaining}
    db.close()
