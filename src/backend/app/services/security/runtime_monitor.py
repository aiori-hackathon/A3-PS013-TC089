"""Runtime Tamper Monitoring (RTM) for evidence artifacts.

RTM re-hashes stored evidence and validates signed manifests after acquisition.
It detects post-hash manipulation on disk or custody-metadata tampering. It does
not prove that an upstream source log was truthful before receipt; that requires
source attestation.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.config import settings
from app.database import SessionLocal
from app.models.models import AuditLog, EvidenceFile
from app.services.hashing.hasher import calculate_sha256
from app.services.security.signing import verify_payload

_lock = threading.Lock()
_stop_event = threading.Event()
_thread: Optional[threading.Thread] = None
_last_status: Dict[str, Any] = {
    "enabled": bool(getattr(settings, "RTM_ENABLED", False)),
    "running": False,
    "last_check_at": None,
    "files_checked": 0,
    "mismatches": [],
    "duration_seconds": None,
    "interval_seconds": int(getattr(settings, "RTM_INTERVAL_SECONDS", 300)),
}


def _manifest_valid(evidence: EvidenceFile) -> bool:
    if not evidence.manifest_signature or not evidence.manifest_json:
        return False
    try:
        manifest = json.loads(evidence.manifest_json)
    except (TypeError, ValueError):
        return False
    return verify_payload(manifest, evidence.manifest_signature)


def check_evidence_integrity(db: Session, limit: Optional[int] = None) -> Dict[str, Any]:
    """Re-hash evidence, verify manifests, and record a tamper-monitor audit event."""
    started = datetime.utcnow()
    query = db.query(EvidenceFile).order_by(EvidenceFile.upload_timestamp.desc())
    if limit is not None:
        query = query.limit(max(1, limit))
    evidence_files = query.all()

    mismatches: List[Dict[str, Any]] = []
    for evidence in evidence_files:
        path = (
            Path(settings.EVIDENCE_STORAGE_PATH)
            / evidence.investigation_id
            / evidence.stored_filename
        )
        hash_status = "MATCH"
        if not evidence.manifest_signature or not evidence.manifest_json:
            manifest_status = "UNSIGNED"
        else:
            manifest_status = "VALID" if _manifest_valid(evidence) else "INVALID"
        if not path.is_file():
            hash_status = "MISSING"
        else:
            try:
                current_hash = calculate_sha256(str(path))
                if current_hash.lower() != evidence.sha256_hash.lower():
                    hash_status = "MISMATCH"
            except Exception:
                hash_status = "ERROR"

        if hash_status != "MATCH" or manifest_status == "INVALID":
            mismatches.append(
                {
                    "evidence_id": evidence.id,
                    "filename": evidence.original_filename,
                    "hash_status": hash_status,
                    "manifest_status": manifest_status,
                    "source_trust": evidence.source_trust,
                }
            )

    elapsed = round((datetime.utcnow() - started).total_seconds(), 3)
    status = {
        "enabled": bool(getattr(settings, "RTM_ENABLED", False)),
        "running": bool(_thread and _thread.is_alive()),
        "last_check_at": datetime.utcnow().isoformat(),
        "files_checked": len(evidence_files),
        "mismatches": mismatches,
        "duration_seconds": elapsed,
        "interval_seconds": int(getattr(settings, "RTM_INTERVAL_SECONDS", 300)),
    }

    db.add(
        AuditLog(
            investigation_id=None,
            evidence_id=None,
            action="RUNTIME_TAMPER_CHECK",
            actor="RTM",
            timestamp=datetime.utcnow(),
            details=json.dumps(
                {
                    "files_checked": len(evidence_files),
                    "mismatch_count": len(mismatches),
                    "mismatches": mismatches,
                    "duration_seconds": elapsed,
                },
                sort_keys=True,
            ),
        )
    )
    db.commit()

    with _lock:
        _last_status.update(status)
    return status


def get_status() -> Dict[str, Any]:
    with _lock:
        return dict(_last_status)


def _loop() -> None:
    while not _stop_event.wait(int(getattr(settings, "RTM_INTERVAL_SECONDS", 300))):
        db = SessionLocal()
        try:
            check_evidence_integrity(db)
        except Exception:
            db.rollback()
        finally:
            db.close()


def start_runtime_monitor() -> None:
    global _thread
    if not getattr(settings, "RTM_ENABLED", False) or _thread:
        return
    _stop_event.clear()
    _thread = threading.Thread(target=_loop, name="vigilance-rtm", daemon=True)
    _thread.start()


def stop_runtime_monitor() -> None:
    global _thread
    _stop_event.set()
    if _thread:
        _thread.join(timeout=2)
        _thread = None
