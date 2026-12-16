"""Shared forensic report data model for VIGILANCE report generation."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.config import settings
from app.models.models import (
    DetectionAlert,
    Event,
    EvidenceFile,
    IntegrityVerification,
    Investigation,
    InvestigationReport,
    ProcessingJob,
    generate_uuid,
)

REPORT_TYPES = ("full", "executive", "technical", "integrity", "timeline")
REPORT_VERSION = "1.0.0-phase1"
DEFAULT_MAX_EVENTS = 5000
DEFAULT_MAX_ALERTS = 1000


def compute_document_sha256(file_path: str) -> str:
    digest = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _utc_iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _json_list(value: Optional[str]) -> List[str]:
    if not value:
        return []
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return []
    if isinstance(parsed, list):
        return [str(item) for item in parsed]
    return [str(parsed)]


def _json_dict(value: Optional[str]) -> Dict[str, Any]:
    if not value:
        return {}
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _serialize_event(event: Event, include_raw: bool = False) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "id": event.id,
        "evidence_id": event.evidence_id,
        "source_system": event.source_system,
        "original_timestamp": event.original_timestamp,
        "normalized_timestamp": _utc_iso(event.normalized_timestamp),
        "timestamp_status": event.timestamp_status,
        "event_type": event.event_type,
        "event_category": event.event_category,
        "ai_category": event.ai_category,
        "ai_confidence": event.ai_confidence,
        "anomaly_score": event.anomaly_score,
        "detection_outcome": event.detection_outcome,
        "detection_explanation": event.detection_explanation,
        "username": event.username,
        "source_ip": event.source_ip,
        "dest_ip": event.dest_ip,
        "severity": event.severity,
        "description": event.description,
        "parsing_status": event.parsing_status,
    }
    if include_raw:
        data["raw_record"] = event.raw_record
        try:
            data["extra_fields"] = json.loads(event.extra_fields) if event.extra_fields else None
        except (TypeError, ValueError):
            data["extra_fields"] = {"raw_extra": event.extra_fields}
    return data


def _serialize_alert(
    alert: DetectionAlert,
    event_time_map: Dict[str, Optional[datetime]],
    valid_event_ids: Set[str],
    source_map: Optional[Dict[str, Optional[str]]] = None,
) -> Dict[str, Any]:
    source_map = source_map or {}
    event_ids = _json_list(alert.event_ids)
    valid_ids = [eid for eid in event_ids if eid in valid_event_ids]
    invalid_ids = [eid for eid in event_ids if eid not in valid_event_ids]
    times = [event_time_map.get(eid) for eid in valid_ids if event_time_map.get(eid) is not None]
    first_observed = min(times) if times else None
    last_observed = max(times) if times else None
    is_ml = alert.alert_type.startswith("ML_") or alert.alert_type.startswith("CHAIN_ML")
    details = _json_dict(getattr(alert, "details_json", None))
    anomalous_ids = [eid for eid in _json_list(details.get("anomalous_event_ids")) if eid in valid_event_ids]
    raw_supporting_ids = _json_list(details.get("supporting_event_ids")) or event_ids
    supporting_ids = [eid for eid in raw_supporting_ids if eid in valid_event_ids]
    invalid_supporting = [eid for eid in raw_supporting_ids if eid not in valid_event_ids]
    all_cited_ids = list(dict.fromkeys(event_ids + raw_supporting_ids + _json_list(details.get("anomalous_event_ids"))))
    invalid_ids = [eid for eid in all_cited_ids if eid not in valid_event_ids]
    effective_supporting = supporting_ids or valid_ids
    return {
        "id": alert.id,
        "detector_name": alert.rule_name,
        "severity": alert.severity,
        "explanation": alert.explanation,
        "alert_type": alert.alert_type,
        "finding_type": "ML" if is_ml else "RULE",
        "event_ids": event_ids,
        "anomalous_event_ids": anomalous_ids,
        "supporting_event_ids": effective_supporting,
        "invalid_supporting_event_ids": invalid_ids,
        "supporting_event_count": len(effective_supporting),
        "event_count": details.get("event_count", len(event_ids)),
        "anomalous_event_count": details.get("anomalous_event_count", len(anomalous_ids)),
        "source_count": details.get("source_count", 0),
        "duration_seconds": details.get("duration_seconds"),
        "evidence_quality": details.get("evidence_quality"),
        "confidence": details.get("confidence"),
        "severity_explanation": details.get("severity_explanation"),
        "all_supporting_events_valid": len(invalid_ids) == 0 and len(all_cited_ids) > 0,
        "evidence_coverage": "full" if len(supporting_ids) == len(raw_supporting_ids) and raw_supporting_ids else ("partial" if supporting_ids else "none"),
        "ip_addresses": _json_list(alert.ip_addresses),
        "usernames": _json_list(alert.usernames),
        "created_at": _utc_iso(alert.created_at),
        "first_observed_utc": _utc_iso(first_observed),
        "last_observed_utc": _utc_iso(last_observed),
        "triggering_condition": alert.explanation,
        "recommended_action": "Review supporting events and correlate with evidence before action.",
        "chain_risk_score": details.get("chain_score"),
        "score_is_probability": False,
        "predicted_category": None,
        "classifier_confidence": details.get("confidence"),
        "anomaly_score": details.get("peak_anomaly"),
        "source_systems": sorted({source_map.get(eid) for eid in effective_supporting if source_map.get(eid)}),
        "reason_for_linking": alert.explanation if is_ml else None,
        "conclusion": "INCONCLUSIVE" if is_ml and not effective_supporting else "REVIEW_REQUIRED",
        "model_limitations": "ML scores are anomaly indicators, not attack probabilities." if is_ml else None,
    }


def _latest_verifications(db: Session, investigation_id: str) -> Dict[str, Any]:
    rows = (
        db.query(IntegrityVerification, EvidenceFile)
        .join(EvidenceFile, IntegrityVerification.evidence_id == EvidenceFile.id)
        .filter(EvidenceFile.investigation_id == investigation_id)
        .order_by(IntegrityVerification.verified_at.desc())
        .all()
    )
    latest: Dict[str, Any] = {}
    for verification, evidence in rows:
        if evidence.id in latest:
            continue
        latest[evidence.id] = {
            "evidence_id": evidence.id,
            "original_filename": evidence.original_filename,
            "verification_id": verification.id,
            "verified_at": _utc_iso(verification.verified_at),
            "original_hash": verification.original_hash,
            "recalculated_hash": verification.recalculated_hash,
            "result": verification.result,
            "notes": verification.notes,
        }
    return latest


def _model_status() -> Dict[str, Any]:
    try:
        from app.services.ai.hybrid_engine import status as hybrid_status

        status = hybrid_status()
        return {
            "model": status.get("model"),
            "model_ready": bool(status.get("ready")),
            "metrics": status.get("metrics", {}),
            "sequence_model": status.get("sequence_model", ""),
            "sequence_mode": status.get("sequence_mode", ""),
            "sequence_threshold": status.get("sequence_threshold", 0.0),
            "evaluation": status.get("evaluation", {}),
        }
    except Exception as exc:
        return {
            "model": None,
            "model_ready": False,
            "metrics": {},
            "sequence_model": "",
            "sequence_mode": "",
            "sequence_threshold": 0.0,
            "evaluation": {},
            "status_error": str(exc),
        }


def build_report_data(
    investigation_id: str,
    db: Session,
    report_type: str = "full",
    include_raw_events: bool = False,
    include_alerts: bool = True,
    include_evidence_inventory: bool = True,
    max_events: Optional[int] = None,
    max_alerts: Optional[int] = None,
) -> Dict[str, Any]:
    if report_type not in REPORT_TYPES:
        report_type = "full"

    limit_events = max_events if max_events is not None else DEFAULT_MAX_EVENTS
    limit_alerts = max_alerts if max_alerts is not None else DEFAULT_MAX_ALERTS

    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if inv is None:
        raise ValueError(f"Investigation {investigation_id} not found.")

    evidence_items = (
        db.query(EvidenceFile)
        .filter(EvidenceFile.investigation_id == investigation_id)
        .order_by(EvidenceFile.upload_timestamp.asc())
        .all()
    )
    verifications = _latest_verifications(db, investigation_id)
    verification_results = [verifications[ev.id] for ev in evidence_items if ev.id in verifications]

    total_events = db.query(func.count(Event.id)).filter(Event.investigation_id == investigation_id).scalar() or 0
    parsing_status_counts = dict(
        db.query(Event.parsing_status, func.count(Event.id))
        .filter(Event.investigation_id == investigation_id)
        .group_by(Event.parsing_status)
        .all()
    )
    timestamp_status_counts = dict(
        db.query(Event.timestamp_status, func.count(Event.id))
        .filter(Event.investigation_id == investigation_id)
        .group_by(Event.timestamp_status)
        .all()
    )
    severity_counts = dict(
        db.query(Event.severity, func.count(Event.id))
        .filter(Event.investigation_id == investigation_id)
        .group_by(Event.severity)
        .all()
    )
    category_counts = dict(
        db.query(Event.event_category, func.count(Event.id))
        .filter(Event.investigation_id == investigation_id)
        .group_by(Event.event_category)
        .all()
    )
    source_counts = dict(
        db.query(Event.source_system, func.count(Event.id))
        .filter(Event.investigation_id == investigation_id)
        .group_by(Event.source_system)
        .all()
    )

    timeline_sample = (
        db.query(Event)
        .filter(Event.investigation_id == investigation_id)
        .order_by(Event.normalized_timestamp.asc().nulls_last())
        .limit(limit_events)
        .all()
    )

    total_alerts = 0
    rule_findings: List[Dict[str, Any]] = []
    ml_findings: List[Dict[str, Any]] = []
    event_time_map: Dict[str, Optional[datetime]] = {}
    event_id_set: Set[str] = set()

    if include_alerts:
        alerts = (
            db.query(DetectionAlert)
            .filter(DetectionAlert.investigation_id == investigation_id)
            .order_by(DetectionAlert.created_at.asc())
            .all()
        )
        total_alerts = len(alerts)
        referenced_ids = set()
        for alert in alerts:
            referenced_ids.update(_json_list(alert.event_ids))
        if referenced_ids:
            rows = (
                db.query(Event.id, Event.normalized_timestamp, Event.source_system)
                .filter(Event.id.in_(referenced_ids), Event.investigation_id == investigation_id)
                .all()
            )
            event_id_set = {row[0] for row in rows}
            event_time_map = {row[0]: row[1] for row in rows}
            source_map = {row[0]: row[2] for row in rows}
        else:
            source_map = {}

        for alert in alerts[:limit_alerts]:
            finding = _serialize_alert(alert, event_time_map, event_id_set, source_map)
            if finding["finding_type"] == "ML":
                ml_findings.append(finding)
            else:
                rule_findings.append(finding)

    warnings: List[str] = []
    if not evidence_items:
        warnings.append("No evidence files are registered for this investigation.")
    mismatch_evidence = [v for v in verification_results if v["result"] != "MATCH"]
    unverified_evidence = [
        ev.original_filename for ev in evidence_items if ev.id not in verifications
    ]
    if mismatch_evidence:
        warnings.append(
            "Evidence integrity verification failed for: "
            + ", ".join(v["original_filename"] for v in mismatch_evidence)
        )
    if unverified_evidence:
        warnings.append(
            "Evidence integrity has not been verified for: " + ", ".join(unverified_evidence)
        )
    bad_parsing = {k: v for k, v in parsing_status_counts.items() if k not in ("OK", None)}
    if bad_parsing:
        warnings.append(
            "Parsing gaps detected: " + ", ".join(f"{k}={v}" for k, v in bad_parsing.items())
        )
    uncertain_ts = timestamp_status_counts.get("UNCERTAIN", 0) + timestamp_status_counts.get(None, 0)
    if uncertain_ts:
        warnings.append(f"{uncertain_ts} event(s) have uncertain timestamps.")
    if total_events == 0:
        warnings.append("No timeline events have been ingested for this investigation.")
    outcome_counts: Dict[str, int] = {}
    for event in timeline_sample:
        outcome = event.detection_outcome or "Unscored"
        outcome_counts[outcome] = outcome_counts.get(outcome, 0) + 1
    zero_support_ml = [f for f in ml_findings if f["evidence_coverage"] == "none"]
    if zero_support_ml:
        warnings.append(
            "ML findings with no valid supporting event IDs: "
            + ", ".join(f["detector_name"] for f in zero_support_ml)
        )

    model = _model_status()

    data: Dict[str, Any] = {
        "report_metadata": {
            "platform": "VIGILANCE Digital Forensics Platform",
            "report_format": report_type,
            "report_version": REPORT_VERSION,
            "generated_at": datetime.utcnow().replace(tzinfo=timezone.utc).isoformat(),
            "investigation_id": investigation_id,
        },
        "investigation": {
            "id": inv.id,
            "name": inv.name,
            "description": inv.description,
            "category": inv.category,
            "status": inv.status,
            "created_at": _utc_iso(inv.created_at),
            "updated_at": _utc_iso(inv.updated_at),
        },
        "executive_summary": {
            "investigation_name": inv.name,
            "investigation_id": inv.id,
            "status": inv.status,
            "evidence_files": len(evidence_items),
            "total_events": total_events,
            "rule_findings": len(rule_findings),
            "ml_findings": len(ml_findings),
            "total_alerts": total_alerts,
            "severity_distribution": severity_counts,
            "main_findings_requiring_attention": [
                f["detector_name"] for f in rule_findings + ml_findings if f["severity"] in ("HIGH", "CRITICAL")
            ][:10],
            "overall_status": "PENDING_HUMAN_REVIEW",
        },
        "scope_and_methodology": {
            "evidence_sources": [
                {
                    "original_filename": ev.original_filename,
                    "source_system": ev.source_system,
                    "source_category": ev.source_category,
                    "file_format": ev.file_format,
                    "timezone_hint": ev.timezone_hint,
                }
                for ev in evidence_items
            ],
            "collection_and_ingestion": "Evidence is streamed to disk, SHA-256 sealed, and parsed in bounded batches.",
            "parsing_and_normalization": "Parsers normalize timestamps to UTC while preserving original values and uncertainty.",
            "utc_conversion_and_timezone_assumptions": "Original timestamps and timezone hints are retained; conversions are marked uncertain when ambiguous.",
            "clock_skew_handling": "Clock-skew offsets are recorded at ingestion and retained as assumptions.",
            "rule_based_detection": "Deterministic rules detect known patterns such as brute force, success-after-failures, and password spray.",
            "ml_classification_and_anomaly_detection": "Hybrid ML classification and per-investigation anomaly scoring are used as investigative indicators only.",
            "correlation_methodology": "Events are linked by shared entities and time windows; unrelated events are not combined solely by proximity.",
            "known_limitations": "Weakly-supervised model labels; anomalies are not confirmed compromise.",
        },
        "evidence_inventory": [
            {
                "id": ev.id,
                "original_filename": ev.original_filename,
                "stored_filename": ev.stored_filename,
                "source_system": ev.source_system,
                "source_category": ev.source_category,
                "file_size": ev.file_size,
                "file_type": ev.file_format,
                "collection_timestamp": _utc_iso(ev.collection_timestamp),
                "upload_timestamp": _utc_iso(ev.upload_timestamp),
                "sha256_hash": ev.sha256_hash,
                "storage_reference": str(Path(settings.EVIDENCE_STORAGE_PATH) / ev.investigation_id / ev.stored_filename),
                "processing_status": ev.processing_status,
                "integrity_verification": verifications.get(ev.id),
            }
            for ev in evidence_items
        ],
        "event_statistics": {
            "total_events": total_events,
            "timeline_sample_count": len(timeline_sample),
            "parsing_status_counts": parsing_status_counts,
            "timestamp_status_counts": timestamp_status_counts,
            "severity_counts": severity_counts,
            "category_counts": category_counts,
            "source_counts": source_counts,
            "detection_outcome_counts": outcome_counts,
            "model_status": model,
        },
        "timeline": [
            _serialize_event(event, include_raw=include_raw_events)
            for event in timeline_sample
        ],
        "timeline_note": "The timeline is a sample when the investigation contains more events than the configured limit. It is not complete.",
        "rule_findings": rule_findings,
        "ml_findings": ml_findings,
        "cross_source_correlation": {
            "note": "Correlations are shown only when detection rules link events by shared entities and time relationships.",
            "sources": list(source_counts.keys()),
        },
        "findings_assessment": [
            {
                "finding_id": f["id"],
                "finding_title": f["detector_name"],
                "severity": f["severity"],
                "detection_method": f["finding_type"],
                "affected_host_or_ip": ", ".join(f["ip_addresses"][:3]) or "-",
                "supporting_evidence_count": f["supporting_event_count"],
                "confidence_or_uncertainty": f["conclusion"],
                "review_status": "PENDING",
            }
            for f in rule_findings + ml_findings
        ],
        "recommended_actions": [
            {
                "finding_id": f["id"],
                "why_attention": f["explanation"],
                "verification_steps": "Inspect supporting event IDs and raw evidence bytes.",
                "containment_considerations": "Isolate affected accounts/hosts only after analyst confirmation.",
                "next_evidence_to_collect": "Related logs from the same source system and time window.",
            }
            for f in (rule_findings + ml_findings)[:10]
        ],
        "parsing_and_forensic_limitations": {
            "unsupported_or_partial_formats": [
                k for k, v in parsing_status_counts.items() if k not in ("OK", None)
            ],
            "malformed_or_rejected_records": parsing_status_counts.get("FAILED", 0),
            "missing_fields": [],
            "timestamp_ambiguity": timestamp_status_counts.get("UNCERTAIN", 0),
            "timezone_assumptions": [],
            "clock_skew_uncertainty": [],
            "missing_telemetry": [],
            "ml_limitations": "Model predictions are investigative indicators, not confirmed malicious activity.",
        },
        "conclusion_and_review": {
            "summary": "Report generated from investigation data without modifying evidence or hashes.",
            "findings_requiring_further_investigation": [
                f["detector_name"] for f in rule_findings + ml_findings if f["severity"] in ("HIGH", "CRITICAL")
            ],
            "unresolved_questions": [],
            "human_review_status": "PENDING",
            "investigator_notes": None,
            "final_conclusion_status": "INCONCLUSIVE",
        },
        "appendices": {
            "detection_rule_details": rule_findings,
            "evidence_hash_manifest": [
                {"evidence_id": ev.id, "original_filename": ev.original_filename, "sha256_hash": ev.sha256_hash}
                for ev in evidence_items
            ],
            "parsing_statistics": {
                "total_events": total_events,
                "parsing_status_counts": parsing_status_counts,
            },
            "model_evaluation_information": model,
            "report_generation_metadata": {
                "report_type": report_type,
                "version": REPORT_VERSION,
                "generated_at": datetime.utcnow().replace(tzinfo=timezone.utc).isoformat(),
            },
        },
        "warnings": warnings,
    }
    return data


def upsert_report_metadata(
    db: Session,
    report: InvestigationReport,
    report_type: str,
    document_sha256: Optional[str],
    warnings: List[str],
    investigator_notes: Optional[str] = None,
    conclusion_status: Optional[str] = None,
) -> Any:
    ReportMetadata = __import__("app.models.models", fromlist=["ReportMetadata"]).ReportMetadata
    metadata = db.query(ReportMetadata).filter_by(report_id=report.id).first()
    if metadata is None:
        metadata = ReportMetadata(
            report_id=report.id,
            report_type=report_type,
            version=REPORT_VERSION,
            document_sha256=document_sha256,
            warnings_json=json.dumps(warnings or []),
            investigator_notes=investigator_notes,
            conclusion_status=conclusion_status,
        )
        db.add(metadata)
    else:
        metadata.report_type = report_type
        metadata.version = REPORT_VERSION
        metadata.document_sha256 = document_sha256
        metadata.warnings_json = json.dumps(warnings or [])
        if investigator_notes is not None:
            metadata.investigator_notes = investigator_notes
        if conclusion_status is not None:
            metadata.conclusion_status = conclusion_status
    db.commit()
    db.refresh(metadata)
    return metadata