"""Live multi-source ingestion management endpoints."""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.models import Investigation, LiveSource
from app.schemas.schemas import LiveSourceCreate, LiveSourceResponse, LiveWorkerStatus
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


@router.delete("/live/sources/{source_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_live_source(source_id: str, db: Session = Depends(get_db)):
    source = db.query(LiveSource).filter(LiveSource.id == source_id).first()
    if not source:
        raise HTTPException(status_code=404, detail="Live source not found")
    db.delete(source)
    db.commit()
    return None
