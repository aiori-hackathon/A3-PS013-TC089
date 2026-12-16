"""Case-wide integrity and audit-chain verification endpoints."""

from pathlib import Path
from typing import List

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models.models import EvidenceFile, Investigation
from app.schemas.schemas import IntegrityChainResult
from app.services.hashing.hasher import calculate_sha256
from app.services.security.audit_chain import verify_audit_chain
from app.services.security.runtime_monitor import check_evidence_integrity, get_status as get_rtm_status


router = APIRouter(tags=["Integrity"])


@router.get("/integrity/chain/{investigation_id}", response_model=IntegrityChainResult)
def verify_investigation_integrity(investigation_id: str, db: Session = Depends(get_db)):
    investigation = (
        db.query(Investigation)
        .filter(Investigation.id == investigation_id)
        .first()
    )
    if not investigation:
        raise HTTPException(status_code=404, detail="Investigation not found")

    chain = verify_audit_chain(db, investigation_id)
    mismatches: List[str] = []
    for evidence in (
        db.query(EvidenceFile)
        .filter(EvidenceFile.investigation_id == investigation_id)
        .all()
    ):
        path = (
            Path(settings.EVIDENCE_STORAGE_PATH)
            / evidence.investigation_id
            / evidence.stored_filename
        )
        try:
            current_hash = calculate_sha256(str(path))
        except FileNotFoundError:
            mismatches.append(f"{evidence.original_filename}: file missing")
            continue
        if current_hash.lower() != evidence.sha256_hash.lower():
            mismatches.append(evidence.original_filename)

    return IntegrityChainResult(
        investigation_id=investigation_id,
        verified=bool(chain["verified"]) and not mismatches,
        record_count=int(chain["record_count"]),
        head_hash=str(chain["head_hash"]),
        broken_at_sequence=chain.get("broken_at_sequence"),
        evidence_mismatches=mismatches,
    )



@router.get("/integrity/runtime")
def runtime_tamper_status():
    """Return the latest Runtime Tamper Monitoring (RTM) status."""
    return get_rtm_status()


@router.post("/integrity/runtime/check")
def run_runtime_tamper_check(db: Session = Depends(get_db)):
    """Re-hash all evidence and verify signed manifests on demand."""
    return check_evidence_integrity(db)
