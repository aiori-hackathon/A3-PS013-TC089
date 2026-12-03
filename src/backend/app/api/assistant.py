"""Grounded AI assistant endpoints."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.schemas import AssistantQuery, AssistantResponse, AssistantStatus
from app.services.ai.assistant_service import AssistantService


router = APIRouter(tags=["AI Assistant"])


@router.get("/assistant/status", response_model=AssistantStatus)
def get_assistant_status():
    return AssistantStatus(**AssistantService().status())


@router.post("/assistant/query", response_model=AssistantResponse)
def query_assistant(payload: AssistantQuery, db: Session = Depends(get_db)):
    result = AssistantService().answer(db, payload.investigation_id, payload.question)
    if result["answer"] == "Investigation not found.":
        raise HTTPException(status_code=404, detail="Investigation not found")
    return AssistantResponse(**result)
