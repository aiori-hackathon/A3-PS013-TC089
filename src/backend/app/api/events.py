"""Forensic event timeline, filtering, and processing summary API routes."""

import csv
import io
import json
from datetime import datetime
from typing import Dict, Iterator, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import get_db
from app.services.cache import get_cached, invalidate_cache, set_cached
from app.models.models import (
    AuditLog,
    Event,
    EventAnnotation,
    EventTag,
    Investigation,
    SavedTimelineView,
)
from app.schemas.schemas import (
    EventAnnotationCreate,
    EventAnnotationResponse,
    EventAnnotationUpdate,
    EventResponse,
    EventTagCreate,
    EventTagResponse,
    PaginatedEventsResponse,
    ProcessingSummaryResponse,
    SavedTimelineViewCreate,
    SavedTimelineViewResponse,
    SavedTimelineViewUpdate,
)
from app.services.security.session_auth import (
    SESSION_COOKIE,
    public_user,
    verify_session,
)
from app.services.timeline.timeline_builder import TimelineBuilder

router = APIRouter(tags=["Events & Timeline"])


def _actor_from_request(request: Request) -> str:
    """Return the signed-in investigator identity, or the local workspace actor."""
    payload = verify_session(request.cookies.get(SESSION_COOKIE))
    if payload:
        user = public_user(payload)
        return user.get("email") or user.get("name") or "INVESTIGATOR"
    return "INVESTIGATOR"


def _normalize_tag(value: str) -> str:
    return " ".join(value.strip().lower().split())


def _require_investigation(db: Session, investigation_id: str) -> Investigation:
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )
    return inv


def _require_event(db: Session, event_id: str) -> Event:
    event = db.query(Event).filter(Event.id == event_id).first()
    if not event:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Event '{event_id}' was not found.",
        )
    return event


def _collaboration_maps(db: Session, event_ids: List[str]):
    """Load tags and annotation counts for a page of events in two queries."""
    tags: Dict[str, List[str]] = {}
    annotation_counts: Dict[str, int] = {}
    if not event_ids:
        return tags, annotation_counts

    for event_id, tag in (
        db.query(EventTag.event_id, EventTag.tag)
        .filter(EventTag.event_id.in_(event_ids))
        .order_by(EventTag.tag.asc())
        .all()
    ):
        tags.setdefault(event_id, []).append(tag)

    for event_id, count in (
        db.query(EventAnnotation.event_id, func.count())
        .filter(EventAnnotation.event_id.in_(event_ids))
        .group_by(EventAnnotation.event_id)
        .all()
    ):
        annotation_counts[event_id] = count

    return tags, annotation_counts


def _event_to_response(
    e: Event,
    tags: Optional[List[str]] = None,
    annotation_count: int = 0,
    annotations: Optional[List[EventAnnotation]] = None,
) -> EventResponse:
    """Helper to convert Event ORM model to EventResponse schema."""
    extra = None
    if e.extra_fields:
        try:
            extra = json.loads(e.extra_fields)
        except Exception:
            extra = {"raw_extra": e.extra_fields}

    return EventResponse(
        id=e.id,
        investigation_id=e.investigation_id,
        evidence_id=e.evidence_id,
        source_system=e.source_system,
        original_timestamp=e.original_timestamp,
        normalized_timestamp=e.normalized_timestamp,
        timestamp_status=e.timestamp_status,
        event_type=e.event_type,
        event_category=e.event_category,
        username=e.username,
        source_ip=e.source_ip,
        dest_ip=e.dest_ip,
        severity=e.severity,
        description=e.description,
        raw_record=e.raw_record,
        parsing_status=e.parsing_status,
        extra_fields=extra,
        ai_category=e.ai_category,
        ai_confidence=e.ai_confidence,
        anomaly_score=e.anomaly_score,
        detection_outcome=e.detection_outcome,
        detection_explanation=e.detection_explanation,
        tags=tags or [],
        annotation_count=annotation_count,
        annotations=[
            EventAnnotationResponse.model_validate(annotation)
            for annotation in (annotations or [])
        ],
    )


@router.get("/investigations/{investigation_id}/events", response_model=PaginatedEventsResponse)
def get_investigation_events(
    investigation_id: str,
    search: Optional[str] = Query(None, description="Keyword search across description, raw text, and IPs"),
    ip: Optional[str] = Query(None, description="Filter by source IP"),
    username: Optional[str] = Query(None, description="Filter by targeted username"),
    category: Optional[str] = Query(None, description="Filter by normalized event category"),
    severity: Optional[str] = Query(None, description="Filter by severity level"),
    source: Optional[str] = Query(None, description="Filter by source system"),
    tag: Optional[str] = Query(None, description="Filter by analyst tag"),
    start_date: Optional[datetime] = Query(None, description="UTC start datetime filter"),
    end_date: Optional[datetime] = Query(None, description="UTC end datetime filter"),
    sort_asc: bool = Query(True, description="Sort chronologically ascending"),
    page: int = Query(1, ge=1, description="Page number"),
    page_size: int = Query(50, ge=1, le=500, description="Page size"),
    db: Session = Depends(get_db)
):
    """Retrieve filtered, paginated forensic event logs for an investigation."""
    _require_investigation(db, investigation_id)

    builder = TimelineBuilder(db)
    events, total_count, total_pages = builder.query_timeline(
        investigation_id=investigation_id,
        search=search,
        source_ip=ip,
        username=username,
        category=category,
        severity=severity,
        source_system=source,
        tag=tag,
        start_date=start_date,
        end_date=end_date,
        sort_asc=sort_asc,
        page=page,
        page_size=page_size,
    )

    tags, annotation_counts = _collaboration_maps(db, [event.id for event in events])

    return PaginatedEventsResponse(
        total=total_count,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
        events=[
            _event_to_response(
                event,
                tags=tags.get(event.id, []),
                annotation_count=annotation_counts.get(event.id, 0),
            )
            for event in events
        ],
    )


@router.get("/investigations/{investigation_id}/timeline", response_model=PaginatedEventsResponse)
def get_investigation_timeline(
    investigation_id: str,
    search: Optional[str] = Query(None),
    ip: Optional[str] = Query(None),
    username: Optional[str] = Query(None),
    category: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    tag: Optional[str] = Query(None),
    start_date: Optional[datetime] = Query(None),
    end_date: Optional[datetime] = Query(None),
    sort_asc: bool = Query(True),
    page: int = Query(1, ge=1),
    page_size: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db)
):
    """Retrieve chronological unified forensic timeline optimized for timeline visualization."""
    return get_investigation_events(
        investigation_id=investigation_id,
        search=search,
        ip=ip,
        username=username,
        category=category,
        severity=severity,
        source=source,
        tag=tag,
        start_date=start_date,
        end_date=end_date,
        sort_asc=sort_asc,
        page=page,
        page_size=page_size,
        db=db,
    )


@router.get("/events/{event_id}", response_model=EventResponse)
def get_event_detail(event_id: str, db: Session = Depends(get_db)):
    """Retrieve full forensic details of a single event, including collaboration."""
    event = _require_event(db, event_id)
    tags = [
        row.tag
        for row in db.query(EventTag)
        .filter(EventTag.event_id == event_id)
        .order_by(EventTag.tag.asc())
        .all()
    ]
    annotations = (
        db.query(EventAnnotation)
        .filter(EventAnnotation.event_id == event_id)
        .order_by(EventAnnotation.created_at.asc())
        .all()
    )
    return _event_to_response(
        event,
        tags=tags,
        annotation_count=len(annotations),
        annotations=annotations,
    )


@router.get("/investigations/{investigation_id}/processing-summary", response_model=ProcessingSummaryResponse)
def get_processing_summary(investigation_id: str, db: Session = Depends(get_db)):
    """Retrieve comprehensive parsing statistics and timestamp validation status breakdown."""
    _require_investigation(db, investigation_id)

    cache_key = f"processing-summary:{investigation_id}"
    cached = get_cached(cache_key)
    if cached is not None:
        return ProcessingSummaryResponse(**cached)

    builder = TimelineBuilder(db)
    summary = builder.get_processing_summary(investigation_id)
    set_cached(cache_key, summary, 30)
    return ProcessingSummaryResponse(**summary)


def _view_to_response(view: SavedTimelineView) -> SavedTimelineViewResponse:
    try:
        filters = json.loads(view.filters_json or "{}")
    except (TypeError, ValueError):
        filters = {}
    if not isinstance(filters, dict):
        filters = {}
    return SavedTimelineViewResponse(
        id=view.id,
        investigation_id=view.investigation_id,
        name=view.name,
        filters=filters,
        created_by=view.created_by,
        created_at=view.created_at,
        updated_at=view.updated_at,
    )


def _serialize_saved_filters(filters: Dict[str, object]) -> str:
    encoded = json.dumps(filters, sort_keys=True, separators=(",", ":"), default=str)
    if len(encoded) > 16_000:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Saved view filters are too large.",
        )
    return encoded


@router.get("/investigations/{investigation_id}/event-tags", response_model=List[EventTagResponse])
def list_event_tags(
    investigation_id: str,
    event_id: Optional[str] = Query(None),
    tag: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    """List analyst tags in an investigation, optionally for one event or tag value."""
    _require_investigation(db, investigation_id)
    query = db.query(EventTag).filter(EventTag.investigation_id == investigation_id)
    if event_id:
        query = query.filter(EventTag.event_id == event_id)
    if tag:
        query = query.filter(EventTag.tag == _normalize_tag(tag))
    return query.order_by(EventTag.created_at.asc()).all()


@router.post("/events/{event_id}/tags", response_model=EventTagResponse, status_code=status.HTTP_201_CREATED)
def add_event_tag(
    event_id: str,
    payload: EventTagCreate,
    request: Request,
    db: Session = Depends(get_db),
):
    """Tag an event for collaborative triage without altering the raw record."""
    event = _require_event(db, event_id)
    tag_value = _normalize_tag(payload.tag)
    existing = (
        db.query(EventTag)
        .filter(EventTag.event_id == event_id, EventTag.tag == tag_value)
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Event already has tag '{tag_value}'.",
        )

    actor = _actor_from_request(request)
    row = EventTag(
        event_id=event.id,
        investigation_id=event.investigation_id,
        tag=tag_value,
        created_by=actor,
        created_at=datetime.utcnow(),
    )
    db.add(row)
    db.add(AuditLog(
        investigation_id=event.investigation_id,
        action="EVENT_TAG_ADDED",
        actor=actor,
        timestamp=datetime.utcnow(),
        details=json.dumps({"event_id": event.id, "tag": tag_value}),
    ))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Event already has tag '{tag_value}'.",
        )
    db.refresh(row)
    invalidate_cache()
    return row


@router.delete("/events/{event_id}/tags/{tag}")
def remove_event_tag(event_id: str, tag: str, request: Request, db: Session = Depends(get_db)):
    """Remove one analyst tag from an event."""
    event = _require_event(db, event_id)
    tag_value = _normalize_tag(tag)
    row = (
        db.query(EventTag)
        .filter(EventTag.event_id == event_id, EventTag.tag == tag_value)
        .first()
    )
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tag not found.")

    actor = _actor_from_request(request)
    db.delete(row)
    db.add(AuditLog(
        investigation_id=event.investigation_id,
        action="EVENT_TAG_REMOVED",
        actor=actor,
        timestamp=datetime.utcnow(),
        details=json.dumps({"event_id": event.id, "tag": tag_value}),
    ))
    db.commit()
    invalidate_cache()
    return {"success": True, "event_id": event_id, "tag": tag_value}


@router.get("/events/{event_id}/annotations", response_model=List[EventAnnotationResponse])
def list_event_annotations(event_id: str, db: Session = Depends(get_db)):
    """List analyst notes attached to an event in chronological order."""
    _require_event(db, event_id)
    return (
        db.query(EventAnnotation)
        .filter(EventAnnotation.event_id == event_id)
        .order_by(EventAnnotation.created_at.asc())
        .all()
    )


@router.post("/events/{event_id}/annotations", response_model=EventAnnotationResponse, status_code=status.HTTP_201_CREATED)
def add_event_annotation(
    event_id: str,
    payload: EventAnnotationCreate,
    request: Request,
    db: Session = Depends(get_db),
):
    """Add an analyst note to an event without mutating the evidence record."""
    event = _require_event(db, event_id)
    note = payload.note.strip()
    if not note:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Annotation note cannot be empty.",
        )
    actor = _actor_from_request(request)
    now = datetime.utcnow()
    row = EventAnnotation(
        event_id=event.id,
        investigation_id=event.investigation_id,
        note=note,
        created_by=actor,
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.flush()
    db.add(AuditLog(
        investigation_id=event.investigation_id,
        action="EVENT_ANNOTATION_ADDED",
        actor=actor,
        timestamp=now,
        details=json.dumps({"event_id": event.id, "annotation_id": row.id}),
    ))
    db.commit()
    db.refresh(row)
    invalidate_cache()
    return row


@router.put("/event-annotations/{annotation_id}", response_model=EventAnnotationResponse)
def update_event_annotation(
    annotation_id: str,
    payload: EventAnnotationUpdate,
    request: Request,
    db: Session = Depends(get_db),
):
    """Edit an analyst annotation while preserving its original author."""
    row = db.query(EventAnnotation).filter(EventAnnotation.id == annotation_id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Annotation not found.")

    note = payload.note.strip()
    if not note:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Annotation note cannot be empty.",
        )
    actor = _actor_from_request(request)
    row.note = note
    row.updated_at = datetime.utcnow()
    db.add(AuditLog(
        investigation_id=row.investigation_id,
        action="EVENT_ANNOTATION_UPDATED",
        actor=actor,
        timestamp=datetime.utcnow(),
        details=json.dumps({"event_id": row.event_id, "annotation_id": row.id}),
    ))
    db.commit()
    db.refresh(row)
    invalidate_cache()
    return row


@router.delete("/event-annotations/{annotation_id}")
def delete_event_annotation(annotation_id: str, request: Request, db: Session = Depends(get_db)):
    """Delete an analyst annotation."""
    row = db.query(EventAnnotation).filter(EventAnnotation.id == annotation_id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Annotation not found.")

    actor = _actor_from_request(request)
    details = {"event_id": row.event_id, "annotation_id": row.id}
    investigation_id = row.investigation_id
    db.delete(row)
    db.add(AuditLog(
        investigation_id=investigation_id,
        action="EVENT_ANNOTATION_DELETED",
        actor=actor,
        timestamp=datetime.utcnow(),
        details=json.dumps(details),
    ))
    db.commit()
    invalidate_cache()
    return {"success": True, **details}


@router.get("/investigations/{investigation_id}/saved-views", response_model=List[SavedTimelineViewResponse])
def list_saved_timeline_views(investigation_id: str, db: Session = Depends(get_db)):
    """List saved timeline filter presets for an investigation."""
    _require_investigation(db, investigation_id)
    rows = (
        db.query(SavedTimelineView)
        .filter(SavedTimelineView.investigation_id == investigation_id)
        .order_by(SavedTimelineView.name.asc())
        .all()
    )
    return [_view_to_response(row) for row in rows]


@router.post("/investigations/{investigation_id}/saved-views", response_model=SavedTimelineViewResponse, status_code=status.HTTP_201_CREATED)
def create_saved_timeline_view(
    investigation_id: str,
    payload: SavedTimelineViewCreate,
    request: Request,
    db: Session = Depends(get_db),
):
    """Save a named timeline filter preset for the investigation workspace."""
    _require_investigation(db, investigation_id)
    name = " ".join(payload.name.strip().split())
    if not name:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Saved view name cannot be empty.",
        )
    existing = (
        db.query(SavedTimelineView)
        .filter(SavedTimelineView.investigation_id == investigation_id, SavedTimelineView.name == name)
        .first()
    )
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="A saved view with that name already exists.")

    actor = _actor_from_request(request)
    now = datetime.utcnow()
    row = SavedTimelineView(
        investigation_id=investigation_id,
        name=name,
        filters_json=_serialize_saved_filters(payload.filters),
        created_by=actor,
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.flush()
    db.add(AuditLog(
        investigation_id=investigation_id,
        action="TIMELINE_VIEW_SAVED",
        actor=actor,
        timestamp=now,
        details=json.dumps({"view_id": row.id, "name": name}),
    ))
    db.commit()
    db.refresh(row)
    return _view_to_response(row)


@router.put("/saved-views/{view_id}", response_model=SavedTimelineViewResponse)
def update_saved_timeline_view(
    view_id: str,
    payload: SavedTimelineViewUpdate,
    request: Request,
    db: Session = Depends(get_db),
):
    """Rename or replace filters on a saved timeline view."""
    row = db.query(SavedTimelineView).filter(SavedTimelineView.id == view_id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Saved view not found.")

    if payload.name is not None:
        new_name = " ".join(payload.name.strip().split())
        if not new_name:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Saved view name cannot be empty.",
            )
        duplicate = (
            db.query(SavedTimelineView)
            .filter(
                SavedTimelineView.investigation_id == row.investigation_id,
                SavedTimelineView.name == new_name,
                SavedTimelineView.id != row.id,
            )
            .first()
        )
        if duplicate:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="A saved view with that name already exists.")
        row.name = new_name
    if payload.filters is not None:
        row.filters_json = _serialize_saved_filters(payload.filters)
    row.updated_at = datetime.utcnow()

    db.add(AuditLog(
        investigation_id=row.investigation_id,
        action="TIMELINE_VIEW_UPDATED",
        actor=_actor_from_request(request),
        timestamp=datetime.utcnow(),
        details=json.dumps({"view_id": row.id, "name": row.name}),
    ))
    db.commit()
    db.refresh(row)
    return _view_to_response(row)


@router.delete("/saved-views/{view_id}")
def delete_saved_timeline_view(view_id: str, request: Request, db: Session = Depends(get_db)):
    """Delete a saved timeline filter preset."""
    row = db.query(SavedTimelineView).filter(SavedTimelineView.id == view_id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Saved view not found.")

    details = {"view_id": row.id, "name": row.name}
    investigation_id = row.investigation_id
    db.delete(row)
    db.add(AuditLog(
        investigation_id=investigation_id,
        action="TIMELINE_VIEW_DELETED",
        actor=_actor_from_request(request),
        timestamp=datetime.utcnow(),
        details=json.dumps(details),
    ))
    db.commit()
    return {"success": True, **details}


@router.get("/investigations/{investigation_id}/timeline/export")
def export_investigation_timeline(
    investigation_id: str,
    request: Request,
    export_format: str = Query("csv", alias="format", pattern="^(csv|jsonl)$"),
    search: Optional[str] = Query(None),
    ip: Optional[str] = Query(None),
    username: Optional[str] = Query(None),
    category: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    tag: Optional[str] = Query(None),
    start_date: Optional[datetime] = Query(None),
    end_date: Optional[datetime] = Query(None),
    sort_asc: bool = Query(True),
    db: Session = Depends(get_db),
):
    """Stream the filtered timeline as interoperable CSV or JSON Lines."""
    _require_investigation(db, investigation_id)
    builder = TimelineBuilder(db)
    actor = _actor_from_request(request)
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"timeline_{investigation_id[:8]}_{timestamp}.{export_format}"

    db.add(AuditLog(
        investigation_id=investigation_id,
        action="TIMELINE_EXPORTED",
        actor=actor,
        timestamp=datetime.utcnow(),
        details=json.dumps({
            "format": export_format,
            "filters": {
                "search": search,
                "ip": ip,
                "username": username,
                "category": category,
                "severity": severity,
                "source": source,
                "tag": tag,
                "start_date": start_date.isoformat() if start_date else None,
                "end_date": end_date.isoformat() if end_date else None,
                "sort_asc": sort_asc,
            },
        }),
    ))
    db.commit()

    def rows() -> Iterator[dict]:
        page = 1
        while True:
            events, _, total_pages = builder.query_timeline(
                investigation_id=investigation_id,
                search=search,
                source_ip=ip,
                username=username,
                category=category,
                severity=severity,
                source_system=source,
                tag=tag,
                start_date=start_date,
                end_date=end_date,
                sort_asc=sort_asc,
                page=page,
                page_size=500,
            )
            if not events:
                break
            tags, counts = _collaboration_maps(db, [event.id for event in events])
            for event in events:
                yield {
                    "event_id": event.id,
                    "normalized_timestamp_utc": event.normalized_timestamp.isoformat() if event.normalized_timestamp else "",
                    "timestamp_status": event.timestamp_status,
                    "original_timestamp": event.original_timestamp or "",
                    "severity": event.severity,
                    "event_category": event.event_category,
                    "event_type": event.event_type or "",
                    "source_ip": event.source_ip or "",
                    "dest_ip": event.dest_ip or "",
                    "username": event.username or "",
                    "source_system": event.source_system or "",
                    "description": event.description or "",
                    "parsing_status": event.parsing_status,
                    "tags": ";".join(tags.get(event.id, [])),
                    "annotation_count": counts.get(event.id, 0),
                    "raw_record": event.raw_record or "",
                }
            if page >= total_pages:
                break
            page += 1

    if export_format == "csv":
        fieldnames = [
            "event_id",
            "normalized_timestamp_utc",
            "timestamp_status",
            "original_timestamp",
            "severity",
            "event_category",
            "event_type",
            "source_ip",
            "dest_ip",
            "username",
            "source_system",
            "description",
            "parsing_status",
            "tags",
            "annotation_count",
            "raw_record",
        ]

        def csv_stream() -> Iterator[str]:
            buffer = io.StringIO()
            writer = csv.DictWriter(buffer, fieldnames=fieldnames)
            writer.writeheader()
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate(0)
            for row in rows():
                writer.writerow(row)
                yield buffer.getvalue()
                buffer.seek(0)
                buffer.truncate(0)

        return StreamingResponse(
            csv_stream(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    def jsonl_stream() -> Iterator[str]:
        for row in rows():
            payload = dict(row)
            payload["tags"] = [tag for tag in payload["tags"].split(";") if tag]
            yield json.dumps(payload, ensure_ascii=False) + "\n"

    return StreamingResponse(
        jsonl_stream(),
        media_type="application/x-ndjson; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
