"""Compatibility AI service backed by hybrid ML engine."""

from collections import Counter
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.config import settings
from app.models.models import Event
from app.services.ai.hybrid_engine import predict_text, status as hybrid_status


class ThreatAIService:
    _instance: Optional["ThreatAIService"] = None

    @classmethod
    def instance(cls) -> "ThreatAIService":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def status(self) -> Dict[str, Any]:
        s = hybrid_status()
        return {
            "enabled": True,
            "ready": s["ready"],
            "model": s["model"],
            "training_samples": s.get("training_samples", 0),
            "categories": s.get("categories", []),
            "override_enabled": False,
            "min_confidence": 0.55,
            "error": s.get("error"),
        }

    def classify(self, text: Optional[str], event_type: Optional[str] = None) -> Optional[Dict[str, Any]]:
        if not text:
            return None
        p = predict_text(text)
        return {
            "category": p["predicted_category"],
            "confidence": round(float(p["classification_confidence"]), 4),
            "model": p["model"],
            "accepted": p["classification_confidence"] >= 0.55,
            "anomaly_score": p["anomaly_score"],
            "outcome": p["outcome"],
        }

    def insights(self, db: Session, investigation_id: str) -> Dict[str, Any]:
        s = hybrid_status()
        limit = settings.AI_INSIGHT_LIMIT
        rows = (
            db.query(
                Event.id,
                Event.source_ip,
                Event.severity,
                Event.event_category,
                Event.description,
                Event.raw_record,
            )
            .filter(Event.investigation_id == investigation_id)
            .limit(limit)
            .all()
        )

        categories: Counter = Counter()
        ip_totals: Counter = Counter()
        ip_critical: Counter = Counter()
        ip_failed: Counter = Counter()

        for row in rows:
            text = row.description or row.raw_record or ""
            prediction = self.classify(text)
            if prediction and prediction["accepted"]:
                categories[prediction["category"]] += 1
            if row.source_ip:
                ip_totals[row.source_ip] += 1
                if row.severity in ("HIGH", "CRITICAL"):
                    ip_critical[row.source_ip] += 1
                if (row.event_category or "").upper() == "LOGIN_FAILURE":
                    ip_failed[row.source_ip] += 1

        counts = list(ip_totals.values())
        mean_count = sum(counts) / len(counts) if counts else 0.0
        variance = sum((value - mean_count) ** 2 for value in counts) / len(counts) if counts else 0.0
        std_count = variance ** 0.5

        anomalies: List[Dict[str, Any]] = []
        for ip, count in ip_totals.most_common(10):
            zscore = (count - mean_count) / std_count if std_count > 0 else 0.0
            critical_ratio = ip_critical[ip] / count if count else 0.0
            failed_ratio = ip_failed[ip] / count if count else 0.0
            score = round(min(100.0, max(0.0, zscore * 18 + critical_ratio * 45 + failed_ratio * 35)), 1)
            reasons = []
            if zscore >= 1:
                reasons.append("high event volume")
            if critical_ratio >= 0.5:
                reasons.append("high severity ratio")
            if failed_ratio >= 0.2:
                reasons.append("authentication failures")
            anomalies.append(
                {
                    "source_ip": ip,
                    "event_count": count,
                    "critical_events": ip_critical[ip],
                    "failed_events": ip_failed[ip],
                    "anomaly_score": score,
                    "reason": ", ".join(reasons) or "statistical outlier",
                }
            )

        top_categories = [
            {"category": category, "count": count}
            for category, count in categories.most_common(10)
        ]
        top_ip = anomalies[0]["source_ip"] if anomalies else "none"
        return {
            "investigation_id": investigation_id,
            "available": s["ready"],
            "model": s["model"],
            "analyzed_events": len(rows),
            "suggested_categories": top_categories,
            "anomalies": anomalies,
            "summary": (
                f"Local AI analysed {len(rows)} events and flagged {len(anomalies)} source "
                f"anomalies; highest scoring source is {top_ip}."
            ),
        }
