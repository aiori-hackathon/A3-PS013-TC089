"""Hybrid ML detection: uses stored per-event predictions, falls back to on-demand scoring."""

import json
from collections import defaultdict
from datetime import datetime
from typing import Dict, List

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models.models import DetectionAlert, Event, generate_uuid
from app.services.ai.hybrid_engine import predict_texts, status as hybrid_status


MAX_EVENT_IDS = 200
MAX_IPS = 200
MAX_USERNAMES = 200
SCORE_BATCH_SIZE = 512
FLAG_OUTCOMES = {"Suspicious", "Anomalous", "Needs Investigation"}


def detector_status() -> dict:
    s = hybrid_status()
    return {
        "ready": s["ready"],
        "model": s["model"],
        "training_samples": s.get("training_samples", 0),
        "threshold": 0.55,
        "metrics": s.get("metrics", {}),
        "sources": {"hybrid_training_dataset": "data/training_logs/processed/hybrid_training_dataset.csv"},
        "error": s.get("error"),
    }


def _bounded_sorted(values: set, limit: int) -> list:
    return sorted(str(item) for item in values if item)[:limit]


def _severity_for(outcome: str, confidence: float, anomaly_score: float) -> str:
    if outcome == "Anomalous" and anomaly_score >= 0.85:
        return "CRITICAL"
    if outcome in ("Anomalous", "Suspicious") and (confidence >= 0.8 or anomaly_score >= 0.7):
        return "HIGH"
    if outcome in ("Anomalous", "Suspicious"):
        return "MEDIUM"
    return "LOW"


def _ensure_predictions(events: List[Event]) -> List[dict]:
    missing_idx = [i for i, e in enumerate(events) if not e.detection_outcome]
    predictions = [None] * len(events)
    for i, e in enumerate(events):
        if e.detection_outcome:
            predictions[i] = {
                "predicted_category": e.ai_category or e.event_category or "UNKNOWN_NEEDS_INVESTIGATION",
                "classification_confidence": float(e.ai_confidence or 0.0),
                "anomaly_score": float(e.anomaly_score or 0.0),
                "outcome": e.detection_outcome,
                "severity": e.severity or "INFO",
                "explanation": e.detection_explanation or "",
            }
    if missing_idx:
        texts = [(events[i].description or events[i].raw_record or "") for i in missing_idx]
        computed = predict_texts(texts)
        for offset, pred in zip(missing_idx, computed):
            predictions[offset] = pred
            e = events[offset]
            e.ai_category = pred["predicted_category"]
            e.ai_confidence = pred["classification_confidence"]
            e.anomaly_score = pred["anomaly_score"]
            e.detection_outcome = pred["outcome"]
            e.detection_explanation = pred["explanation"]
    return predictions


def run_ml_detection(investigation_id: str, db: Session) -> List[DetectionAlert]:
    db.query(DetectionAlert).filter(DetectionAlert.investigation_id == investigation_id).delete()
    db.commit()

    event_stream = db.execute(
        select(Event).where(Event.investigation_id == investigation_id)
    ).scalars().yield_per(SCORE_BATCH_SIZE)

    flagged: Dict[tuple, dict] = defaultdict(lambda: {
        "top": [], "count": 0, "ips": set(), "usernames": set(),
        "max_conf": 0.0, "max_anom": 0.0, "sum_conf": 0.0, "sum_anom": 0.0,
    })

    batch: List[Event] = []
    for event in event_stream:
        batch.append(event)
        if len(batch) < SCORE_BATCH_SIZE:
            continue
        _process_batch(batch, flagged, db)
        batch = []
    if batch:
        _process_batch(batch, flagged, db)
    db.commit()

    alerts: List[DetectionAlert] = []
    for (category, outcome, source_system), group in sorted(
        flagged.items(), key=lambda item: (item[1]["max_anom"], item[1]["max_conf"]), reverse=True
    )[: settings.ML_MAX_ALERTS]:
        ranked = sorted(group["top"], key=lambda item: item[1]["anomaly_score"], reverse=True)
        count = group["count"]
        mean_conf = group["sum_conf"] / count
        mean_anom = group["sum_anom"] / count
        top_event, top_pred = ranked[0]
        explanation = (
            f"Hybrid ML ({detector_status()['model']}) classified {count} event(s) from {source_system} "
            f"as {category} with outcome {outcome} across {len(group['ips'])} source IP(s). "
            f"Mean confidence {mean_conf:.3f}, mean anomaly {mean_anom:.3f}, peak anomaly {group['max_anom']:.3f}. "
            f"Top evidence: {(top_event.description or top_event.raw_record)[:220]}. "
            f"Model prediction is an investigative indicator, not confirmed malicious activity."
        )
        alert = DetectionAlert(
            id=generate_uuid(),
            investigation_id=investigation_id,
            rule_name=f"HYBRID_{outcome.upper().replace(' ', '_')}_{category}",
            severity=_severity_for(outcome, group["max_conf"], group["max_anom"]),
            explanation=explanation,
            event_ids=json.dumps([e.id for e, _ in ranked[:MAX_EVENT_IDS]]),
            ip_addresses=json.dumps(_bounded_sorted(group["ips"], MAX_IPS)),
            usernames=json.dumps(_bounded_sorted(group["usernames"], MAX_USERNAMES)),
            created_at=datetime.utcnow(),
            alert_type="HYBRID_ML_FINDING",
        )
        alerts.append(alert)
        db.add(alert)

    db.commit()
    for alert in alerts:
        db.refresh(alert)
    return alerts


def _process_batch(batch: List[Event], flagged: Dict[tuple, dict], db: Session) -> None:
    predictions = _ensure_predictions(batch)
    for event, pred in zip(batch, predictions):
        outcome = pred["outcome"]
        if outcome not in FLAG_OUTCOMES:
            continue
        category = pred["predicted_category"]
        key = (category, outcome, event.source_system or "UNKNOWN")
        group = flagged[key]
        top = group["top"]
        entry = (event, pred)
        if len(top) < MAX_EVENT_IDS:
            top.append(entry)
        else:
            min_idx = min(range(len(top)), key=lambda i: top[i][1]["anomaly_score"])
            if pred["anomaly_score"] > top[min_idx][1]["anomaly_score"]:
                top[min_idx] = entry
        group["count"] += 1
        if event.source_ip:
            group["ips"].add(event.source_ip)
        if event.username:
            group["usernames"].add(event.username)
        group["max_conf"] = max(group["max_conf"], pred["classification_confidence"])
        group["max_anom"] = max(group["max_anom"], pred["anomaly_score"])
        group["sum_conf"] += pred["classification_confidence"]
        group["sum_anom"] += pred["anomaly_score"]
