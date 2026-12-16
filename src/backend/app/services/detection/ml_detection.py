"""Hybrid ML detection: event scoring plus temporal/entity chain scoring."""

import json
from datetime import datetime
from typing import List

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models.models import DetectionAlert, Event, generate_uuid
from app.services.ai.hybrid_engine import predict_texts, status as hybrid_status
from app.services.ai.sequence_engine import score_investigation, status as sequence_status
from app.services.detection.alert_parameters import (
    ALERT_PARAMETERS_VERSION,
    EVENT_CONFIDENCE_MIN,
    EVENT_OUTCOME_THRESHOLDS,
)


MAX_EVENT_IDS = 20000
MAX_IPS = 200
MAX_USERNAMES = 200


def detector_status() -> dict:
    hybrid = hybrid_status()
    chain = sequence_status()
    return {
        "ready": hybrid["ready"] and chain["ready"],
        "model": hybrid["model"],
        "training_samples": hybrid.get("training_samples", 0),
        "threshold": EVENT_CONFIDENCE_MIN,
        "threshold_definition": "minimum classifier confidence before outcome escalation",
        "event_outcome_thresholds": EVENT_OUTCOME_THRESHOLDS,
        "alert_parameters_version": ALERT_PARAMETERS_VERSION,
        "metrics": hybrid.get("metrics", {}),
        "evaluation": hybrid.get("evaluation", {}),
        "sequence_model": chain["model"],
        "sequence_mode": chain["mode"],
        "sequence_threshold": chain["threshold"],
        "sequence_feature_version": chain["feature_version"],
        "sequence_method": chain["method"],
        "sequence_metrics": chain.get("metrics", {}),
        "sequence_evaluation": chain.get("evaluation", {}),
        "sources": {
            "hybrid_training_dataset": "data/training_logs/processed/hybrid_training_dataset.csv",
            "sequence_features": "normalized event time, entity, category, confidence and anomaly context",
            "sequence_scoring": "frozen published weights; no fitting on investigation, demo or evaluation data",
        },
        "error": hybrid.get("error") or chain.get("error"),
    }


def _bounded(values: set, limit: int) -> list:
    return sorted(str(item) for item in values if item)[:limit]


def _ensure_predictions(events: List[Event], force_rescore: bool = False) -> List[dict]:
    rescore_idx = list(range(len(events))) if force_rescore else [
        i for i, event in enumerate(events) if not event.detection_outcome
    ]
    predictions: List[dict | None] = [None] * len(events)
    if not force_rescore:
        for i, event in enumerate(events):
            if event.detection_outcome:
                predictions[i] = {
                    "predicted_category": event.ai_category or event.event_category or "UNKNOWN_NEEDS_INVESTIGATION",
                    "classification_confidence": float(event.ai_confidence or 0.0),
                    "anomaly_score": float(event.anomaly_score or 0.0),
                    "outcome": event.detection_outcome,
                    "severity": event.severity or "INFO",
                    "explanation": event.detection_explanation or "",
                }
    if rescore_idx:
        texts = [(events[i].description or events[i].raw_record or "") for i in rescore_idx]
        computed = predict_texts(texts)
        for offset, prediction in zip(rescore_idx, computed):
            predictions[offset] = prediction
            event = events[offset]
            event.ai_category = prediction["predicted_category"]
            event.ai_confidence = prediction["classification_confidence"]
            event.anomaly_score = prediction["anomaly_score"]
            event.detection_outcome = prediction["outcome"]
            event.detection_explanation = prediction["explanation"]
    return predictions


def run_ml_detection(
    investigation_id: str,
    db: Session,
    force_rescore: bool = False,
) -> List[DetectionAlert]:
    try:
        # Only delete ML alerts (CHAIN_ML_*), preserve rule-based alerts (RULE_%)
        db.query(DetectionAlert).filter(
            DetectionAlert.investigation_id == investigation_id,
            DetectionAlert.alert_type.like("CHAIN_ML_%")
        ).delete(synchronize_session=False)

        events = db.execute(
            select(Event).where(Event.investigation_id == investigation_id)
        ).scalars().all()
        predictions = _ensure_predictions(events, force_rescore=force_rescore)
        findings = score_investigation(events, predictions)

        # Keep only the highest-scoring chain alert
        if findings:
            best_finding = max(findings, key=lambda f: f["chain_score"])
            findings = [best_finding]
        else:
            findings = []

        alerts: List[DetectionAlert] = []
        for finding in findings[: settings.ML_MAX_ALERTS]:
            explanation = finding["explanation"]
            total_linked = len(finding["event_ids"])
            stored_ids = list(dict.fromkeys(finding["event_ids"]))[:MAX_EVENT_IDS]
            if total_linked > MAX_EVENT_IDS:
                explanation += (
                    f" Note: {total_linked} events are linked to this chain; "
                    f"the first {MAX_EVENT_IDS} are attached to this record as references."
                )
            details = {
                "anomalous_event_ids": finding["anomalous_event_ids"],
                "supporting_event_ids": finding["supporting_event_ids"],
                "event_count": finding["event_count"],
                "anomalous_event_count": finding["anomalous_event_count"],
                "supporting_event_count": finding["supporting_event_count"],
                "source_count": finding["source_count"],
                "duration_seconds": finding["duration_seconds"],
                "missing_timestamp_count": finding["missing_timestamp_count"],
                "clock_skew_event_count": finding["clock_skew_event_count"],
                "chain_score": finding["chain_score"],
                "peak_anomaly": finding["peak_anomaly"],
                "confidence": finding["confidence"],
                "evidence_quality": finding["evidence_quality"],
                "severity_explanation": finding["severity_explanation"],
                "model": finding["model"],
                "method": finding["method"],
            }
            alert = DetectionAlert(
                id=generate_uuid(),
                investigation_id=investigation_id,
                rule_name=finding["rule_name"],
                severity=finding["severity"],
                explanation=explanation,
                event_ids=json.dumps(stored_ids),
                ip_addresses=json.dumps(_bounded(set(finding["ip_addresses"]), MAX_IPS)),
                usernames=json.dumps(_bounded(set(finding["usernames"]), MAX_USERNAMES)),
                created_at=datetime.utcnow(),
                alert_type=finding["alert_type"],
                details_json=json.dumps(details, default=str),
            )
            alerts.append(alert)
            db.add(alert)

        db.commit()
        for alert in alerts:
            db.refresh(alert)
        return alerts
    except Exception:
        db.rollback()
        raise
