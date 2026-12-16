"""Forensic report generation and download API routes."""

import json
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.models import Investigation, InvestigationReport, ReportMetadata, AuditLog
from app.schemas.schemas import (
    ReportGenerateRequest,
    ReportResponse,
    ReportPreviewResponse,
    ReportReviewUpdate,
    ReportMetadataResponse,
)
from app.services.reporting import (
    build_report_data,
    compute_document_sha256,
    upsert_report_metadata,
)
from app.services.reporting.csv_reporter import generate_csv_report
from app.services.reporting.json_reporter import generate_json_report
from app.services.reporting.pdf_reporter import generate_pdf_report

router = APIRouter(tags=["Reports"])


def _report_to_response(rep: InvestigationReport, metadata: Optional[ReportMetadata] = None) -> ReportResponse:
    warnings: Optional[List[str]] = None
    if metadata and metadata.warnings_json:
        try:
            warnings = json.loads(metadata.warnings_json)
        except (TypeError, ValueError):
            warnings = None
    return ReportResponse(
        id=rep.id,
        investigation_id=rep.investigation_id,
        filename=Path(rep.file_path).name,
        format=rep.format,
        file_path=rep.file_path,
        generated_at=rep.generated_at,
        file_size=rep.file_size,
        download_url=f"/api/reports/{rep.id}/download",
        report_type=metadata.report_type if metadata else None,
        version=metadata.version if metadata else None,
        document_sha256=metadata.document_sha256 if metadata else None,
        warnings=warnings,
    )


@router.post("/investigations/{investigation_id}/report", response_model=ReportResponse, status_code=status.HTTP_201_CREATED)
def create_report(
    investigation_id: str,
    payload: ReportGenerateRequest,
    db: Session = Depends(get_db)
):
    """Generate a formal forensic investigation report in PDF, CSV, or JSON format."""
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' was not found."
        )

    report_data = build_report_data(
        investigation_id,
        db,
        report_type=payload.report_type,
        include_raw_events=payload.include_raw_events,
        include_alerts=payload.include_alerts,
        include_evidence_inventory=payload.include_evidence_inventory,
        max_events=payload.max_events,
        max_alerts=payload.max_alerts,
    )
    warnings = report_data.get("warnings", [])

    fmt = payload.format.lower().strip()
    try:
        if fmt == "pdf":
            report_record = generate_pdf_report(
                investigation_id,
                db,
                report_type=payload.report_type,
                include_raw_events=payload.include_raw_events,
                max_events=payload.max_events,
                max_alerts=payload.max_alerts,
                investigator_notes=payload.investigator_notes,
                conclusion_status=payload.conclusion_status,
            )
        elif fmt == "csv":
            report_record = generate_csv_report(investigation_id, db)
        elif fmt == "json":
            report_record = generate_json_report(
                investigation_id,
                db,
                report_type=payload.report_type,
                include_raw_events=payload.include_raw_events,
                max_events=payload.max_events,
                max_alerts=payload.max_alerts,
            )
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported report format '{payload.format}'. Allowed: pdf, csv, json."
            )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Report generation error: {str(e)}"
        )

    document_sha256 = compute_document_sha256(report_record.file_path)
    metadata = upsert_report_metadata(
        db,
        report_record,
        payload.report_type,
        document_sha256,
        warnings,
        investigator_notes=payload.investigator_notes,
        conclusion_status=payload.conclusion_status,
    )

    audit = AuditLog(
        investigation_id=investigation_id,
        action="REPORT_GENERATED",
        actor="INVESTIGATOR",
        timestamp=datetime.utcnow(),
        details=json.dumps({
            "report_id": report_record.id,
            "format": report_record.format,
            "report_type": payload.report_type,
            "file_size": report_record.file_size,
            "document_sha256": document_sha256,
        }),
    )
    db.add(audit)
    db.commit()

    return _report_to_response(report_record, metadata)


@router.get("/investigations/{investigation_id}/reports", response_model=List[ReportResponse])
def list_investigation_reports(investigation_id: str, db: Session = Depends(get_db)):
    """List all previously generated reports for an investigation."""
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' was not found."
        )

    reports = (
        db.query(InvestigationReport)
        .filter(InvestigationReport.investigation_id == investigation_id)
        .order_by(InvestigationReport.generated_at.desc())
        .all()
    )
    metadata_by_report: dict = {}
    if reports:
        metadata_rows = (
            db.query(ReportMetadata)
            .filter(ReportMetadata.report_id.in_([rep.id for rep in reports]))
            .all()
        )
        metadata_by_report = {row.report_id: row for row in metadata_rows}
    return [_report_to_response(rep, metadata_by_report.get(rep.id)) for rep in reports]


@router.get("/investigations/{investigation_id}/report/preview", response_model=ReportPreviewResponse)
def preview_report(
    investigation_id: str,
    report_type: str = Query("full", pattern="^(full|executive|technical|integrity|timeline)$"),
    include_raw_events: bool = Query(False),
    max_events: Optional[int] = Query(None, ge=1, le=100000),
    max_alerts: Optional[int] = Query(None, ge=1, le=10000),
    db: Session = Depends(get_db),
):
    """Return a report preview without creating a report file."""
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' was not found."
        )

    data = build_report_data(
        investigation_id,
        db,
        report_type=report_type,
        include_raw_events=include_raw_events,
        max_events=max_events,
        max_alerts=max_alerts,
    )
    return ReportPreviewResponse(
        investigation_id=investigation_id,
        report_type=report_type,
        generated_at=datetime.utcnow(),
        version="1.0.0-phase1",
        data=data,
        warnings=data.get("warnings", []),
        stats=data.get("event_statistics", {}),
    )


@router.post("/investigations/{investigation_id}/reports/{report_id}/review", response_model=ReportMetadataResponse)
def review_report(
    investigation_id: str,
    report_id: str,
    payload: ReportReviewUpdate,
    db: Session = Depends(get_db),
):
    """Record investigator notes and an explicit conclusion for a generated report."""
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' was not found."
        )
    report = (
        db.query(InvestigationReport)
        .filter(
            InvestigationReport.id == report_id,
            InvestigationReport.investigation_id == investigation_id,
        )
        .first()
    )
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Report '{report_id}' was not found for this investigation."
        )

    metadata = db.query(ReportMetadata).filter(ReportMetadata.report_id == report.id).first()
    if metadata is None:
        metadata = ReportMetadata(report_id=report.id, report_type="full", version="1.0.0-phase1")
        db.add(metadata)

    if payload.investigator_notes is not None:
        metadata.investigator_notes = payload.investigator_notes
    if payload.conclusion_status is not None:
        metadata.conclusion_status = payload.conclusion_status
    if payload.reviewed_by is not None:
        metadata.reviewed_by = payload.reviewed_by
    if payload.conclusion_status is not None or payload.investigator_notes is not None:
        metadata.reviewed_at = datetime.utcnow()

    audit = AuditLog(
        investigation_id=investigation_id,
        action="REPORT_REVIEWED",
        actor=payload.reviewed_by or "INVESTIGATOR",
        timestamp=datetime.utcnow(),
        details=json.dumps({
            "report_id": report.id,
            "conclusion_status": payload.conclusion_status,
        }),
    )
    db.add(audit)
    db.commit()
    db.refresh(metadata)
    return ReportMetadataResponse(
        id=metadata.id,
        report_id=metadata.report_id,
        report_type=metadata.report_type,
        version=metadata.version,
        document_sha256=metadata.document_sha256,
        warnings=json.loads(metadata.warnings_json) if metadata.warnings_json else [],
        investigator_notes=metadata.investigator_notes,
        conclusion_status=metadata.conclusion_status,
        reviewed_by=metadata.reviewed_by,
        reviewed_at=metadata.reviewed_at,
        created_at=metadata.created_at,
    )


@router.get("/reports/{report_id}/download")
def download_report(report_id: str, db: Session = Depends(get_db)):
    """Download generated forensic report file."""
    report = db.query(InvestigationReport).filter(InvestigationReport.id == report_id).first()
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Report '{report_id}' was not found."
        )

    file_path = Path(report.file_path)
    if not file_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report file does not exist on disk."
        )

    media_types = {
        "pdf": "application/pdf",
        "csv": "text/csv",
        "json": "application/json",
    }
    media_type = media_types.get(report.format.lower(), "application/octet-stream")

    return FileResponse(
        path=str(file_path),
        filename=file_path.name,
        media_type=media_type,
    )