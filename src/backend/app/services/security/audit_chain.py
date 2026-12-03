"""Tamper-evident audit chain and evidence seal verification."""

import hashlib
import json
from typing import Dict, Optional

from sqlalchemy.orm import Session

from app.models.models import AuditLog


GENESIS_HASH = "0" * 64


def _canonical(record: AuditLog) -> str:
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
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def verify_audit_chain(db: Session, investigation_id: str) -> Dict[str, object]:
    records = (
        db.query(AuditLog)
        .filter(AuditLog.investigation_id == investigation_id)
        .order_by(AuditLog.sequence.asc(), AuditLog.timestamp.asc())
        .all()
    )
    expected_prev = GENESIS_HASH
    broken_at: Optional[int] = None
    head_hash = GENESIS_HASH

    for record in records:
        if record.sequence is None or not record.record_hash:
            broken_at = broken_at or record.sequence or 0
            continue
        if record.prev_hash != expected_prev:
            broken_at = broken_at or record.sequence
        actual = hashlib.sha256(_canonical(record).encode("utf-8")).hexdigest()
        if actual != record.record_hash:
            broken_at = broken_at or record.sequence
        expected_prev = record.record_hash
        head_hash = record.record_hash

    return {
        "verified": broken_at is None,
        "record_count": len(records),
        "head_hash": head_hash,
        "broken_at_sequence": broken_at,
    }
