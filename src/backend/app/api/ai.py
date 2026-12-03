"""Local AI intelligence endpoints."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.models import Investigation
from app.schemas.schemas import AIInsightsResponse, AIModelStatus
from app.services.ai.hybrid_engine import status as hybrid_status


router = APIRouter(tags=["AI Intelligence"])


@router.get("/ai/status", response_model=AIModelStatus)
def get_ai_status():
    data = hybrid_status()
    return AIModelStatus(
        enabled=True,
        ready=data["ready"],
        model=data["model"],
        training_samples=data["training_samples"],
        categories=data.get("categories", []),
        override_enabled=False,
        min_confidence=0.55,
        detector_ready=data["ready"],
        detector_model=data["model"],
        detector_threshold=0.65,
        detector_training_samples=data["training_samples"],
        detector_metrics=data.get("metrics", {}),
        error=data.get("error"),
    )


@router.get("/ai/insights/{investigation_id}", response_model=AIInsightsResponse)
def get_ai_insights(investigation_id: str, db: Session = Depends(get_db)):
    investigation = (
        db.query(Investigation)
        .filter(Investigation.id == investigation_id)
        .first()
    )
    if not investigation:
        raise HTTPException(status_code=404, detail="Investigation not found")
    from app.services.ai.threat_ai import ThreatAIService
    return AIInsightsResponse(**ThreatAIService.instance().insights(db, investigation_id))
