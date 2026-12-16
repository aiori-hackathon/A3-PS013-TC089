"""Forensic analysis, correlation, and detection alerts API routes."""

import json
from datetime import datetime
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.services.cache import invalidate_cache
from app.models.models import Investigation, DetectionAlert, Event, AuditLog
from app.schemas.schemas import DetectionAlertResponse, AnalyzeResponse, MLModelStatus
from app.services.detection import (
    detector_status,
    run_ml_detection,
    run_rule_detection,
    run_all_detection,
    get_rule_alerts,
)

router = APIRouter(tags=["Analysis & Alerts"])


@router.get("/ml/status", response_model=MLModelStatus)
def get_ml_model_status():
    from app.services.detection.ml_detection import detector_status
    return MLModelStatus(**detector_status())


def _alert_to_response(alert: DetectionAlert):
    """Helper to convert DetectionAlert ORM model to response schema."""
    def _load(value, default):
        try:
            return json.loads(value) if value else default
        except (TypeError, ValueError):
            return default

    event_ids = _load(alert.event_ids, [])
    details = _load(getattr(alert, "details_json", None), {})
    if not isinstance(details, dict):
        details = {}
    duration_seconds = details.get("duration_seconds")
    if duration_seconds is None and alert.explanation:
        import re
        match = re.search(r'over (\d+\.?\d*)s\.', alert.explanation)
        if match:
            try:
                duration_seconds = float(match.group(1))
            except ValueError:
                duration_seconds = None
    return {
        "id": alert.id,
        "investigation_id": alert.investigation_id,
        "detector_name": alert.rule_name,
        "severity": alert.severity,
        "explanation": alert.explanation,
        "event_ids": event_ids,
        "ip_addresses": _load(alert.ip_addresses, []),
        "usernames": _load(alert.usernames, []),
        "created_at": alert.created_at,
        "alert_type": alert.alert_type,
        "duration_seconds": duration_seconds,
        "anomalous_event_ids": details.get("anomalous_event_ids", []),
        "supporting_event_ids": details.get("supporting_event_ids", event_ids),
        "event_count": details.get("event_count", len(event_ids)),
        "supporting_event_count": details.get("supporting_event_count", len(event_ids)),
        "source_count": details.get("source_count", 0),
        "chain_score": details.get("chain_score"),
        "peak_anomaly": details.get("peak_anomaly"),
        "confidence": details.get("confidence"),
        "evidence_quality": details.get("evidence_quality"),
        "severity_explanation": details.get("severity_explanation"),
    }


@router.post("/investigations/{investigation_id}/analyze")
def analyze_investigation(investigation_id: str, db: Session = Depends(get_db)):
    """Score unified investigation events with both rule-based and ML engines."""
    from app.models.models import Investigation
    from app.services.detection.ml_detection import detector_status

    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' was not found."
        )

    model_status = detector_status()
    if not model_status["ready"]:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=model_status["error"] or "ML detector is not ready",
        )

    events_scored = db.query(
        __import__("app.models.models", fromlist=["Event"]).Event
    ).filter(
        __import__("app.models.models", fromlist=["Event"]).Event.investigation_id == investigation_id
    ).count()

    analysis_started = datetime.utcnow()
    alerts = run_all_detection(investigation_id, db, force_rescore=True)
    analysis_completed = datetime.utcnow()
    analysis_seconds = round((analysis_completed - analysis_started).total_seconds(), 4)

    audit = AuditLog(
        investigation_id=investigation_id,
        action="ANALYSIS_EXECUTED",
        actor="INVESTIGATOR",
        timestamp=datetime.utcnow(),
        details=json.dumps({
            "event_model": model_status["model"],
            "sequence_model": model_status["sequence_model"],
            "sequence_mode": model_status["sequence_mode"],
            "events_scored": events_scored,
            "rescore_existing_events": True,
            "analysis_started_at": analysis_started.isoformat(),
            "analysis_completed_at": analysis_completed.isoformat(),
            "duration_seconds": analysis_seconds,
            "event_threshold": model_status["threshold"],
            "chain_threshold": model_status["sequence_threshold"],
            "alerts_generated": len(alerts),
            "alert_severities": [a.severity for a in alerts],
            "rule_alerts": len([a for a in alerts if a.alert_type.startswith("RULE_")]),
            "ml_alerts": len([a for a in alerts if a.alert_type.startswith("CHAIN_ML") or a.alert_type.startswith("ML_")]),
        }),
    )
    db.add(audit)
    db.commit()
    invalidate_cache()

    return {
        "investigation_id": investigation_id,
        "model": f"{model_status['model']} + {model_status['sequence_model']}",
        "events_scored": events_scored,
        "threshold": model_status["sequence_threshold"],
        "alerts_generated": len(alerts),
        "alerts": [_alert_to_response(a) for a in alerts],
        "analysis_duration_seconds": analysis_seconds,
    }


@router.get("/investigations/{investigation_id}/alerts")
def list_investigation_alerts(investigation_id: str, db: Session = Depends(get_db)):
    """List all alerts (rule-based and ML) for an investigation."""
    from app.models.models import Investigation
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' was not found."
        )

    alerts = (
        db.query(__import__("app.models.models", fromlist=["DetectionAlert"]).DetectionAlert)
        .filter(__import__("app.models.models", fromlist=["DetectionAlert"]).DetectionAlert.investigation_id == investigation_id)
        .order_by(__import__("app.models.models", fromlist=["DetectionAlert"]).DetectionAlert.created_at.desc())
        .all()
    )
    return [_alert_to_response(a) for a in alerts]


@router.get("/investigations/{investigation_id}/alerts/rule-based")
def list_rule_alerts(investigation_id: str, db: Session = Depends(get_db)):
    """List only rule-based alerts for an investigation."""
    from app.models.models import Investigation
    from app.services.detection.rule_detection import get_rule_alerts
    
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' was not found."
        )

    alerts = get_rule_alerts(investigation_id, db)
    return [_alert_to_response(a) for a in alerts]


@router.get("/investigations/{investigation_id}/alerts/ml")
def list_ml_alerts(investigation_id: str, db: Session = Depends(get_db)):
    """List only ML-based alerts for an investigation."""
    from app.models.models import Investigation, DetectionAlert
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' was not found."
        )

    alerts = (
        db.query(DetectionAlert)
        .filter(DetectionAlert.investigation_id == investigation_id)
        .filter(DetectionAlert.alert_type.like("CHAIN_%"))
        .order_by(DetectionAlert.created_at.desc())
        .all()
    )
    return [_alert_to_response(a) for a in alerts]


@router.get("/alerts/{alert_id}")
def get_alert_detail(alert_id: str, db: Session = Depends(get_db)):
    """Retrieve full details of a specific detection alert."""
    from app.models.models import DetectionAlert
    alert = db.query(DetectionAlert).filter(DetectionAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{alert_id}' was not found."
        )
    return _alert_to_response(alert)
