"""Live multi-source ingestion management endpoints."""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models.models import AuditLog, EvidenceFile, IntegrityVerification, Investigation, LiveSource, generate_uuid
from app.schemas.schemas import (
    LiveSourceCreate,
    LiveSourceMetadataUpdate,
    LiveSourceResponse,
    LiveWorkerStatus,
)
from app.services.cache import invalidate_cache
from app.services.hashing.hasher import calculate_sha256_bytes
from app.services.ingestion.ingestor import IngestionService, detect_file_format_bytes
from app.services.live.live_service import live_worker


router = APIRouter(tags=["Live Ingestion"])


def _to_response(source: LiveSource) -> LiveSourceResponse:
    return LiveSourceResponse(
        id=source.id,
        investigation_id=source.investigation_id,
        name=source.name,
        source_path=str(source.source_path),
        mode=source.mode,
        format_hint=source.format_hint,
        timezone_hint=source.timezone_hint,
        reference_year=source.reference_year,
        clock_skew_seconds=int(source.clock_skew_seconds or 0),
        poll_seconds=source.poll_seconds,
        batch_lines=source.batch_lines,
        status=source.status,
        offset=source.offset,
        replay_index=source.replay_index,
        batches_sealed=source.batches_sealed,
        events_ingested=source.events_ingested,
        last_error=source.last_error,
        last_seen_at=source.last_seen_at,
        created_at=source.created_at,
    )


@router.get("/live/status", response_model=LiveWorkerStatus)
def get_live_status(db: Session = Depends(get_db)):
    worker_status = live_worker.status()
    active = db.query(LiveSource).filter(LiveSource.status == "ACTIVE").count()
    return LiveWorkerStatus(
        running=bool(worker_status["running"]),
        active_sources=active,
        poll_seconds=float(worker_status["poll_seconds"]),
        source_root=str(worker_status["source_root"]),
    )


@router.get("/live/sources", response_model=List[LiveSourceResponse])
def list_live_sources(
    investigation_id: str = Query(...),
    db: Session = Depends(get_db),
):
    return [
        _to_response(source)
        for source in db.query(LiveSource)
        .filter(LiveSource.investigation_id == investigation_id)
        .order_by(LiveSource.created_at.asc())
        .all()
    ]


@router.post("/live/sources", response_model=LiveSourceResponse, status_code=status.HTTP_201_CREATED)
def create_live_source(payload: LiveSourceCreate, db: Session = Depends(get_db)):
    investigation = (
        db.query(Investigation)
        .filter(Investigation.id == payload.investigation_id)
        .first()
    )
    if not investigation:
        raise HTTPException(status_code=404, detail="Investigation not found")

    if payload.mode == "PUSH":
        resolved = payload.source_path
    else:
        try:
            resolved = live_worker.validate_source_path(payload.source_path)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    source = LiveSource(
        investigation_id=payload.investigation_id,
        name=payload.name,
        source_path=str(resolved),
        mode=payload.mode,
        format_hint=payload.format_hint,
        timezone_hint=payload.timezone_hint,
        reference_year=payload.reference_year,
        clock_skew_seconds=payload.clock_skew_seconds,
        poll_seconds=payload.poll_seconds,
        batch_lines=payload.batch_lines,
        status="ACTIVE" if payload.auto_start else "PAUSED",
        offset=0,
        replay_index=0,
    )
    db.add(source)
    db.commit()
    db.refresh(source)
    return _to_response(source)


@router.post("/live/sources/{source_id}/start", response_model=LiveSourceResponse)
def start_live_source(source_id: str, db: Session = Depends(get_db)):
    source = db.query(LiveSource).filter(LiveSource.id == source_id).first()
    if not source:
        raise HTTPException(status_code=404, detail="Live source not found")
    source.status = "ACTIVE"
    source.last_error = None
    db.commit()
    db.refresh(source)
    return _to_response(source)


@router.post("/live/sources/{source_id}/pause", response_model=LiveSourceResponse)
def pause_live_source(source_id: str, db: Session = Depends(get_db)):
    source = db.query(LiveSource).filter(LiveSource.id == source_id).first()
    if not source:
        raise HTTPException(status_code=404, detail="Live source not found")
    source.status = "PAUSED"
    db.commit()
    db.refresh(source)
    return _to_response(source)


@router.put("/live/sources/{source_id}", response_model=LiveSourceResponse)
def update_live_source_metadata(source_id: str, payload: LiveSourceMetadataUpdate, db: Session = Depends(get_db)):
    source = db.query(LiveSource).filter(LiveSource.id == source_id).first()
    if not source:
        raise HTTPException(status_code=404, detail="Live source not found")
    source.timezone_hint = payload.timezone_hint
    source.reference_year = payload.reference_year
    source.clock_skew_seconds = payload.clock_skew_seconds
    db.commit()
    db.refresh(source)
    return _to_response(source)


@router.delete("/live/sources/{source_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_live_source(source_id: str, db: Session = Depends(get_db)):
    source = db.query(LiveSource).filter(LiveSource.id == source_id).first()
    if not source:
        raise HTTPException(status_code=404, detail="Live source not found")
    db.delete(source)
    db.commit()
    return None


class LivePushRecord(BaseModel):
    raw: str = Field(..., min_length=1)
    event_id: Optional[str] = None
    source: Optional[str] = None
    format: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class LivePushRequest(BaseModel):
    investigation_id: str
    source_name: str = Field(..., min_length=1, max_length=200)
    source_path: str = Field("stream://generator", min_length=1)
    mode: str = Field("PUSH", pattern="^(PUSH|STREAM)$")
    format_hint: Optional[str] = None
    csv_header: Optional[str] = None
    timezone_hint: Optional[str] = Field(None, max_length=50)
    reference_year: Optional[int] = Field(None, ge=1970, le=9999)
    clock_skew_seconds: Optional[int] = Field(None, ge=-86400, le=86400)
    records: List[LivePushRecord] = Field(..., min_length=1, max_length=5000)


class LivePushResponse(BaseModel):
    source_id: str
    evidence_id: str
    job_id: str
    sha256: str
    detected_format: str
    records_received: int
    status: str


def _upsert_push_source(
    db: Session,
    investigation_id: str,
    source_name: str,
    source_path: str,
    fmt: str,
    timezone_hint: Optional[str] = None,
    reference_year: Optional[int] = None,
    clock_skew_seconds: Optional[int] = None,
) -> LiveSource:
    source = (
        db.query(LiveSource)
        .filter(
            LiveSource.investigation_id == investigation_id,
            LiveSource.name == source_name,
            LiveSource.mode == "PUSH",
        )
        .first()
    )
    if source is None:
        source = LiveSource(
            investigation_id=investigation_id,
            name=source_name,
            source_path=source_path or "stream://generator",
            mode="PUSH",
            format_hint=fmt,
            timezone_hint=timezone_hint,
            reference_year=reference_year,
            clock_skew_seconds=clock_skew_seconds or 0,
            poll_seconds=1.0,
            batch_lines=0,
            status="ACTIVE",
        )
        db.add(source)
        db.flush()
    else:
        source.status = "ACTIVE"
        source.source_path = source_path or source.source_path
        if fmt:
            source.format_hint = fmt
        if timezone_hint is not None:
            source.timezone_hint = timezone_hint.strip() or None
        if reference_year is not None:
            source.reference_year = reference_year
        if clock_skew_seconds is not None:
            source.clock_skew_seconds = clock_skew_seconds
        source.last_error = None
    return source


@router.post("/live/push", response_model=LivePushResponse, status_code=status.HTTP_201_CREATED)
def push_live_records(payload: LivePushRequest, db: Session = Depends(get_db)):
    """Accept pushed raw log records, seal them as evidence, and ingest via VIGILANCE.

    This endpoint preserves the raw bytes and lets VIGILANCE parse/normalize them.
    It is used by the standalone Log Generator to feed the existing Live Feed.
    """
    investigation = db.query(Investigation).filter(Investigation.id == payload.investigation_id).first()
    if not investigation:
        raise HTTPException(status_code=404, detail="Investigation not found")

    raw_lines = [r.raw.rstrip("\r\n") for r in payload.records if r.raw and r.raw.strip()]
    if not raw_lines:
        raise HTTPException(status_code=400, detail="No non-empty records supplied")

    record_count = len(raw_lines)
    probe = ("\n".join(raw_lines) + "\n").encode("utf-8")
    detected_format = (payload.format_hint or "").lower().strip()
    if not detected_format:
        detected_format = detect_file_format_bytes(probe[:4096], filename=payload.source_name) or "generic"
    if detected_format.startswith("."):
        detected_format = detected_format[1:]

    if payload.csv_header and detected_format == "csv":
        header = payload.csv_header.rstrip("\r\n")
        if header and raw_lines[0] != header:
            raw_lines.insert(0, header)

    content = ("\n".join(raw_lines) + "\n").encode("utf-8")
    sha256 = calculate_sha256_bytes(content)
    timezone_hint = payload.timezone_hint.strip() or None if payload.timezone_hint else None

    source = _upsert_push_source(
        db,
        payload.investigation_id,
        payload.source_name,
        payload.source_path,
        detected_format,
        timezone_hint,
        payload.reference_year,
        payload.clock_skew_seconds,
    )

    batch_number = int(source.batches_sealed or 0) + 1
    batch_dir = Path(settings.EVIDENCE_STORAGE_PATH) / payload.investigation_id / "live" / source.id
    batch_dir.mkdir(parents=True, exist_ok=True)
    stored = batch_dir / f"batch_{batch_number:06d}.log"
    stored.write_bytes(content)
    os.chmod(stored, 0o444)

    service = IngestionService(db)
    evidence, job = service.register_stored_file(
        investigation_id=payload.investigation_id,
        stored_filename=str(stored.relative_to(Path(settings.EVIDENCE_STORAGE_PATH) / payload.investigation_id)),
        original_filename=f"{payload.source_name}-batch-{batch_number:06d}.log",
        file_size=len(content),
        sha256_hash=sha256,
        detected_format=detected_format,
        source_system=payload.source_name,
        source_category="Live Push",
        timezone_hint=timezone_hint,
        reference_year=payload.reference_year,
        clock_skew_seconds=payload.clock_skew_seconds,
        actor="LOG_GENERATOR",
    )
    db.add(AuditLog(
        investigation_id=payload.investigation_id,
        evidence_id=evidence.id,
        action="LIVE_PUSH_BATCH_SEALED",
        actor="LOG_GENERATOR",
        details=json.dumps({
            "source_id": source.id,
            "source_name": payload.source_name,
            "mode": "PUSH",
            "batch": batch_number,
            "records": record_count,
            "sha256": sha256,
            "format": detected_format,
            "timezone_hint": timezone_hint,
            "reference_year": payload.reference_year,
            "clock_skew_seconds": payload.clock_skew_seconds,
        }),
    ))
    db.commit()

    service.process_evidence(
        evidence_id=evidence.id,
        job_id=job.id,
        source_system=payload.source_name,
        timezone_hint=timezone_hint,
        reference_year=payload.reference_year,
        clock_skew_seconds=payload.clock_skew_seconds,
    )
    db.refresh(job)

    source.batches_sealed = batch_number
    source.events_ingested = int(source.events_ingested or 0) + int(job.parsed_ok or 0) + int(job.parsed_partial or 0)
    source.last_seen_at = datetime.utcnow()
    source.last_error = None
    db.commit()
    invalidate_cache()

    return LivePushResponse(
        source_id=source.id,
        evidence_id=evidence.id,
        job_id=job.id,
        sha256=sha256,
        detected_format=detected_format,
        records_received=record_count,
        status=job.status,
    )


class TamperCheckRequest(BaseModel):
    investigation_id: str
    source_name: str = Field("tamper-lab", min_length=1, max_length=200)
    original_raw: Optional[str] = None
    modified_raw: str = Field(..., min_length=1)
    expected_original_hash: str = Field(..., min_length=16)
    format_hint: Optional[str] = None
    timezone_hint: Optional[str] = Field(None, max_length=50)
    reference_year: Optional[int] = Field(None, ge=1970, le=9999)
    clock_skew_seconds: Optional[int] = Field(None, ge=-86400, le=86400)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class TamperCheckResponse(BaseModel):
    evidence_id: str
    job_id: str
    result: str
    original_hash: str
    recalculated_hash: str
    tampered: bool
    detected_format: str
    notes: str


@router.post("/live/tamper-check", response_model=TamperCheckResponse, status_code=status.HTTP_201_CREATED)
def tamper_check(payload: TamperCheckRequest, db: Session = Depends(get_db)):
    """Ingest a modified record and compare its actual hash to the trusted original hash.

    VIGILANCE computes the hash of the bytes it receives. It never trusts the
    generator's claim that a modified record is "original".
    """
    investigation = db.query(Investigation).filter(Investigation.id == payload.investigation_id).first()
    if not investigation:
        raise HTTPException(status_code=404, detail="Investigation not found")

    received_bytes = payload.modified_raw.encode("utf-8")
    actual_hash = calculate_sha256_bytes(received_bytes)
    stored_content = received_bytes if received_bytes.endswith(b"\n") else received_bytes + b"\n"
    stored_hash = calculate_sha256_bytes(stored_content)
    expected = payload.expected_original_hash.strip().lower()
    is_match = actual_hash.lower() == expected

    detected_format = (payload.format_hint or "").lower().strip()
    if not detected_format:
        detected_format = detect_file_format_bytes(received_bytes[:4096], filename=payload.source_name) or "generic"
    if detected_format.startswith("."):
        detected_format = detected_format[1:]
    timezone_hint = payload.timezone_hint.strip() or None if payload.timezone_hint else None

    source = _upsert_push_source(
        db,
        payload.investigation_id,
        payload.source_name,
        "stream://tamper-lab",
        detected_format,
        timezone_hint,
        payload.reference_year,
        payload.clock_skew_seconds,
    )
    batch_number = int(source.batches_sealed or 0) + 1
    batch_dir = Path(settings.EVIDENCE_STORAGE_PATH) / payload.investigation_id / "live" / source.id
    batch_dir.mkdir(parents=True, exist_ok=True)
    stored = batch_dir / f"tamper_{batch_number:06d}.log"
    stored.write_bytes(stored_content)
    os.chmod(stored, 0o444)

    service = IngestionService(db)
    evidence, job = service.register_stored_file(
        investigation_id=payload.investigation_id,
        stored_filename=str(stored.relative_to(Path(settings.EVIDENCE_STORAGE_PATH) / payload.investigation_id)),
        original_filename=f"{payload.source_name}-tamper-{batch_number:06d}.log",
        file_size=len(stored_content),
        sha256_hash=stored_hash,
        detected_format=detected_format,
        source_system=payload.source_name,
        source_category="Tamper Check",
        timezone_hint=timezone_hint,
        reference_year=payload.reference_year,
        clock_skew_seconds=payload.clock_skew_seconds,
        actor="LOG_GENERATOR",
    )

    result = "MATCH" if is_match else "MISMATCH"
    notes = (
        "Received bytes hash matches the trusted original hash."
        if is_match
        else "CRITICAL: Received bytes hash does not match the trusted original hash. Record was modified."
    )

    verification = IntegrityVerification(
        id=generate_uuid(),
        evidence_id=evidence.id,
        verified_at=datetime.utcnow(),
        original_hash=expected,
        recalculated_hash=actual_hash,
        result=result,
        notes=notes,
    )
    db.add(verification)
    db.add(AuditLog(
        investigation_id=payload.investigation_id,
        evidence_id=evidence.id,
        action="TAMPER_CHECK",
        actor="LOG_GENERATOR",
        details=json.dumps({
            "source_name": payload.source_name,
            "expected_original_hash": expected,
            "actual_hash": actual_hash,
            "stored_hash": stored_hash,
            "result": result,
            "timezone_hint": timezone_hint,
            "reference_year": payload.reference_year,
            "clock_skew_seconds": payload.clock_skew_seconds,
            "metadata": payload.metadata,
        }),
    ))
    db.commit()

    service.process_evidence(
        evidence_id=evidence.id,
        job_id=job.id,
        source_system=payload.source_name,
        timezone_hint=timezone_hint,
        reference_year=payload.reference_year,
        clock_skew_seconds=payload.clock_skew_seconds,
    )
    db.refresh(job)

    source.batches_sealed = batch_number
    source.events_ingested = int(source.events_ingested or 0) + int(job.parsed_ok or 0) + int(job.parsed_partial or 0)
    source.last_seen_at = datetime.utcnow()
    db.commit()
    invalidate_cache()

    return TamperCheckResponse(
        evidence_id=evidence.id,
        job_id=job.id,
        result=result,
        original_hash=expected,
        recalculated_hash=actual_hash,
        tampered=not is_match,
        detected_format=detected_format,
        notes=notes,
    )
