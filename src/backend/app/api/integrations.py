"""External integration endpoints, including the AIORI measurement bridge."""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.services.integrations import aiori_adapter

router = APIRouter(prefix="/integrations", tags=["Integrations"])


class AIORIImportRequest(BaseModel):
    investigation_id: str
    measurements: List[Dict[str, Any]] = Field(..., min_length=1)
    source_signature: Optional[str] = None
    collector_id: Optional[str] = None


class AIORIFetchRequest(BaseModel):
    investigation_id: str
    limit: Optional[int] = Field(default=500, ge=1, le=5000)


@router.get("/aiori/status")
def aiori_status():
    """Describe the AIORI-IMN bridge and whether a remote feed is configured."""
    return aiori_adapter.status()


@router.post("/aiori/import", status_code=status.HTTP_201_CREATED)
def import_aiori_measurements(payload: AIORIImportRequest, db: Session = Depends(get_db)):
    """Seal an AIORI measurement snapshot as evidence and create network events."""
    try:
        return aiori_adapter.import_measurements(
            db,
            payload.investigation_id,
            payload.measurements,
            source_signature=payload.source_signature,
            collector_id=payload.collector_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/aiori/fetch", status_code=status.HTTP_201_CREATED)
def fetch_and_import_aiori(payload: AIORIFetchRequest, db: Session = Depends(get_db)):
    """Fetch measurements from the configured AIORI feed and import them."""
    try:
        measurements, meta = aiori_adapter.fetch_remote_measurements(payload.limit)
        result = aiori_adapter.import_measurements(
            db,
            payload.investigation_id,
            measurements,
            actor="AIORI_BRIDGE",
        )
        result.update(meta)
        return result
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
