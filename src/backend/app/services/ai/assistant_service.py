"""Grounded investigation assistant with optional local Ollama generation."""

import json
from collections import Counter
from typing import Any, Dict, List

import httpx
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.config import settings
from app.models.models import (
    DetectionAlert,
    Event,
    EvidenceFile,
    IntegrityVerification,
    Investigation,
)
from app.services.ai.threat_ai import ThreatAIService
from app.services.security.audit_chain import verify_audit_chain
from app.services.triage.human_estimator import HumanTriageEstimator


class AssistantService:
    """Answers case questions from bounded, cited investigation context."""

    def status(self) -> Dict[str, Any]:
        if not settings.OLLAMA_ENABLED:
            return {
                "provider": "local-grounded",
                "ollama_enabled": False,
                "ollama_model": settings.OLLAMA_MODEL,
                "ollama_available": False,
            }
        available = False
        try:
            response = httpx.get(f"{settings.OLLAMA_HOST}/api/tags", timeout=3)
            available = response.status_code == 200
        except Exception:
            available = False
        return {
            "provider": "ollama" if available else "local-grounded",
            "ollama_enabled": True,
            "ollama_model": settings.OLLAMA_MODEL,
            "ollama_available": available,
        }

    def _context(self, db: Session, investigation_id: str) -> Dict[str, Any]:
        inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
        if not inv:
            return {}

        event_count = (
            db.query(func.count(Event.id))
            .filter(Event.investigation_id == investigation_id)
            .scalar()
            or 0
        )
        severity_rows = (
            db.query(Event.severity, func.count())
            .filter(Event.investigation_id == investigation_id)
            .group_by(Event.severity)
            .all()
        )
        ip_rows = (
            db.query(Event.source_ip, func.count())
            .filter(
                Event.investigation_id == investigation_id,
                Event.source_ip.isnot(None),
            )
            .group_by(Event.source_ip)
            .order_by(func.count().desc())
            .limit(5)
            .all()
        )
        timestamp_rows = (
            db.query(Event.timestamp_status, func.count())
            .filter(Event.investigation_id == investigation_id)
            .group_by(Event.timestamp_status)
            .all()
        )
        alerts = (
            db.query(DetectionAlert)
            .filter(DetectionAlert.investigation_id == investigation_id)
            .order_by(DetectionAlert.created_at.desc())
            .limit(10)
            .all()
        )
        evidence = (
            db.query(EvidenceFile)
            .filter(EvidenceFile.investigation_id == investigation_id)
            .order_by(EvidenceFile.upload_timestamp.desc())
            .limit(10)
            .all()
        )
        verification_rows = (
            db.query(IntegrityVerification)
            .join(EvidenceFile, IntegrityVerification.evidence_id == EvidenceFile.id)
            .filter(EvidenceFile.investigation_id == investigation_id)
            .order_by(IntegrityVerification.verified_at.desc())
            .limit(10)
            .all()
        )
        chain = verify_audit_chain(db, investigation_id)
        estimate = HumanTriageEstimator(db).estimate(investigation_id)
        ai = ThreatAIService.instance().insights(db, investigation_id)

        context = {
            "investigation": {
                "id": inv.id,
                "name": inv.name,
                "description": inv.description,
            },
            "event_count": event_count,
            "severity_counts": {str(row[0]): int(row[1]) for row in severity_rows},
            "top_ips": [{"ip": str(row[0]), "events": int(row[1])} for row in ip_rows],
            "timestamp_status": {str(row[0]): int(row[1]) for row in timestamp_rows},
            "alerts": [
                {
                    "id": alert.id,
                    "detector": alert.rule_name,
                    "severity": alert.severity,
                    "explanation": alert.explanation,
                }
                for alert in alerts
            ],
            "evidence": [
                {
                    "id": evidence_file.id,
                    "name": evidence_file.original_filename,
                    "sha256": evidence_file.sha256_hash,
                    "status": evidence_file.processing_status,
                }
                for evidence_file in evidence
            ],
            "verifications": [
                {
                    "id": verification.id,
                    "evidence_id": verification.evidence_id,
                    "result": verification.result,
                }
                for verification in verification_rows
            ],
            "audit_chain": chain,
            "triage": {
                "estimated_minutes": estimate.get("estimated_minutes"),
                "complexity": estimate.get("complexity"),
                "findings": estimate.get("findings"),
            },
            "ai_summary": ai.get("summary"),
        }
        return context

    def _citations(self, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        citations: List[Dict[str, Any]] = []
        inv_id = context.get("investigation", {}).get("id")
        if inv_id:
            citations.append(
                {"label": "Investigation timeline", "id": inv_id, "href": f"/timeline?investigation_id={inv_id}"}
            )
        for alert in context.get("alerts", [])[:3]:
            citations.append(
                {
                    "label": alert["detector"],
                    "id": alert["id"],
                    "href": f"/analysis?investigation_id={inv_id}",
                }
            )
        for item in context.get("evidence", [])[:2]:
            citations.append(
                {
                    "label": item["name"],
                    "id": item["id"],
                    "href": f"/integrity?investigation_id={inv_id}",
                }
            )
        return citations

    def _local_answer(self, question: str, context: Dict[str, Any]) -> str:
        if not context:
            return "Investigation not found."

        q = question.lower()
        inv = context["investigation"]
        alerts = context.get("alerts", [])
        top_ips = context.get("top_ips", [])
        severity = context.get("severity_counts", {})
        ai_summary = str(context.get("ai_summary") or "not available").rstrip(".")

        if any(word in q for word in ("tamper", "integrity", "hash", "alter", "safety", "secure")):
            chain = context.get("audit_chain", {})
            verification_results = Counter(
                item["result"] for item in context.get("verifications", [])
            )
            return (
                f"Evidence safety for {inv['name']}: {len(context.get('evidence', []))} sealed artifacts "
                f"are tracked with SHA-256 hashes and a tamper-evident audit chain. "
                f"The chain is {'verified' if chain.get('verified') else 'BROKEN'} across "
                f"{chain.get('record_count', 0)} records. "
                f"Verification results: {dict(verification_results) or 'no manual verification yet'}. "
                f"Original files are stored read-only and every acquisition, batch seal, and analysis action is chained."
            )

        if any(word in q for word in ("who", "ip", "attacker", "source", "targeted")):
            if not top_ips:
                return "No source IP addresses have been ingested for this investigation yet."
            ips = ", ".join(f"{item['ip']} ({item['events']} events)" for item in top_ips[:5])
            return f"The highest-volume source IPs are {ips}. Correlate these with the alerts in Analysis before attributing intent."

        if any(word in q for word in ("alert", "threat", "detect", "model", "attack")):
            if not alerts:
                return "No alerts matched this case. Detection runs automatically when evidence is ingested."
            lines = [f"{item['severity']}: {item['detector']}" for item in alerts[:5]]
            return "Current priority alerts: " + "; ".join(lines) + ". Each alert links back to its supporting events."

        if any(word in q for word in ("happened", "summarize", "summary", "overview")):
            top_ip = top_ips[0] if top_ips else None
            top_source = (
                f"The highest-volume source is {top_ip['ip']} with {top_ip['events']} events. "
                if top_ip
                else "No source IP has been correlated yet. "
            )
            priority = (
                f"The leading detection is {alerts[0]['severity']} {alerts[0]['detector']}. "
                if alerts
                else "No detection alerts have been stored yet. "
            )
            return (
                f"{inv['name']} contains {context.get('event_count', 0)} normalized events from "
                f"{len(context.get('evidence', []))} sealed artifacts. {top_source}{priority}"
                f"Severity distribution: {dict(severity) or 'none'}. "
                f"AI assessment: {ai_summary}."
            )

        if any(word in q for word in ("time", "triage", "saved", "effort", "minutes")):
            triage = context.get("triage", {})
            return (
                f"Manual triage is estimated at {triage.get('estimated_minutes')} minutes with "
                f"{triage.get('complexity')} complexity. The measured pipeline provides a separate real runtime. "
                f"The estimate is heuristic and is never presented as a human measurement."
            )

        if any(word in q for word in ("recommend", "next", "should", "action")):
            missing = context.get("timestamp_status", {}).get("MISSING", 0)
            return (
                "Recommended next steps: review CRITICAL alerts first, pivot on the top source IPs, "
                f"then resolve {missing} missing-timestamp events and verify all sealed evidence before reporting."
            )

        return (
            f"{inv['name']} contains {context.get('event_count', 0)} normalized events and "
            f"{len(alerts)} stored alerts. Severity distribution: {dict(severity) or 'none'}. "
            f"AI assessment: {ai_summary}. "
            f"{context['investigation'].get('description') or ''}"
        ).strip()

    def _ollama_answer(self, question: str, context: Dict[str, Any]) -> str:
        compact = json.dumps(context, default=str)[: settings.ASSISTANT_MAX_CONTEXT_CHARS]
        prompt = (
            "You are a forensic case assistant. Answer only from the provided case context. "
            "Do not invent facts. Be concise and mention evidence limitations.\n\n"
            f"CASE CONTEXT:\n{compact}\n\nQUESTION:\n{question}\n\nANSWER:"
        )
        response = httpx.post(
            f"{settings.OLLAMA_HOST}/api/generate",
            json={"model": settings.OLLAMA_MODEL, "prompt": prompt, "stream": False},
            timeout=settings.OLLAMA_TIMEOUT_SECONDS,
        )
        response.raise_for_status()
        return str(response.json().get("response", "")).strip()

    def answer(self, db: Session, investigation_id: str, question: str) -> Dict[str, Any]:
        context = self._context(db, investigation_id)
        if not context:
            return {
                "answer": "Investigation not found.",
                "provider": "none",
                "grounded": False,
                "citations": [],
                "context_summary": "",
            }

        provider = "local-grounded"
        answer = self._local_answer(question, context)
        if settings.OLLAMA_ENABLED:
            try:
                generated = self._ollama_answer(question, context)
                if generated:
                    answer = generated
                    provider = "ollama"
            except Exception:
                pass

        return {
            "answer": answer,
            "provider": provider,
            "grounded": True,
            "citations": self._citations(context),
            "context_summary": json.dumps(
                {
                    "events": context.get("event_count"),
                    "alerts": len(context.get("alerts", [])),
                    "evidence": len(context.get("evidence", [])),
                }
            ),
        }
