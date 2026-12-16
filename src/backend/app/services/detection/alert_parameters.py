"""Single source of truth for VIGILANCE alert-generation parameters.

The values in this module are imported by the scoring engines and exposed through
the API so judges, analysts and auditors can see the exact decision rules that
produced an alert. Changing a threshold here changes both behaviour and the
published parameter registry.
"""

from __future__ import annotations

import os
from typing import Any, Dict

from app.config import settings

ALERT_PARAMETERS_VERSION = "1.2.0"

EVENT_RISK_WEIGHTS = {
    "anomaly": 0.45,
    "low_confidence": 0.20,
    "category_prior": 0.35,
}

EVENT_CONFIDENCE_MIN = 0.40

EVENT_OUTCOME_THRESHOLDS = {
    "anomalous": 0.75,
    "suspicious": 0.55,
    "needs_investigation": 0.30,
}

EVENT_SEVERITY_RULES = {
    "anomalous": "HIGH",
    "suspicious_low_confidence": "MEDIUM",
    "suspicious_high_confidence": "HIGH",
    "suspicious_high_confidence_min": 0.80,
    "needs_investigation": "LOW",
    "normal": "INFO",
}

CHAIN_EVENT_RISK_WEIGHTS = {
    "sequence_context": 0.40,
    "anomaly": 0.20,
    "category_prior": 0.25,
    "confidence_prior": 0.15,
}

CHAIN_SCORE_WEIGHTS = {
    "max_event_risk": 0.45,
    "mean_event_risk": 0.20,
    "peak_anomaly": 0.15,
    "high_risk_category_density": 0.12,
    "distinct_high_risk_categories": 0.08,
}

HIGH_RISK_CATEGORIES = {
    "AUTHENTICATION_FAILURE",
    "ACCESS_DENIED",
    "PRIVILEGE_RELATED",
    "SUSPICIOUS_REQUEST",
    "WEB_RECONNAISSANCE",
    "CONFIGURATION_ACCESS",
    "AUTHENTICATION_SUCCESS",
}

CHAIN_MIN_SCORE = float(getattr(settings, "ML_CHAIN_MIN_SCORE", 0.38))

CHAIN_SEVERITY_THRESHOLDS = {
    "critical": 0.82,
    "high": 0.58,
    "medium": 0.38,
    "critical_peak_anomaly": 0.70,
}

CHAIN_FLAG_QUANTILE = 0.85
CHAIN_FLAG_MAX_RATIO = 0.15
CHAIN_FLAG_MIN = 3
CHAIN_LINK_SECONDS = int(getattr(settings, "ML_CHAIN_LINK_SECONDS", 21600))
CHAIN_MAX_EVENTS = int(getattr(settings, "ML_CHAIN_MAX_EVENTS", 80))
MAX_ALERTS = int(getattr(settings, "ML_MAX_ALERTS", 50))

NORMAL_PRIOR_MULTIPLIER = 0.10
REPEAT_BURST_PEAK_ANOMALY = 0.15
REPEAT_BURST_MIN_DESCRIPTIONS = 2

EVENT_RISK_FORMULA = (
    "risk = 0.45*anomaly_score + 0.20*(1-classifier_confidence) "
    "+ 0.35*learned_category_prior"
)
CHAIN_RISK_FORMULA = (
    "chain_score = 0.45*max(event_risk) + 0.20*mean(event_risk) "
    "+ 0.15*peak_anomaly_score + 0.12*high_risk_category_density "
    "+ 0.08*log_scaled_distinct_high_risk_categories"
)
CHAIN_EVENT_RISK_FORMULA = (
    "event_risk = 0.40*frozen_context_score + 0.20*anomaly_score "
    "+ 0.25*category_prior + 0.15*classifier_confidence*category_prior; "
    "frozen_context_score = 0.30*anomaly + 0.30*confidence*category_prior "
    "+ 0.15*category_prior + 0.12*repeat_density + 0.08*entity_density "
    "+ 0.05*source_diversity (+ 0.15 for repeated authentication successes)"
)


def get_alert_parameters() -> Dict[str, Any]:
    """Return the complete, machine-readable alert-parameter registry."""
    return {
        "version": ALERT_PARAMETERS_VERSION,
        "event": {
            "model": "hybrid-tfidf-logreg-isoforest-v2",
            "risk_formula": EVENT_RISK_FORMULA,
            "risk_weights": EVENT_RISK_WEIGHTS,
            "confidence_floor": EVENT_CONFIDENCE_MIN,
            "outcome_thresholds": EVENT_OUTCOME_THRESHOLDS,
            "severity_rules": EVENT_SEVERITY_RULES,
            "normal_prior_multiplier": NORMAL_PRIOR_MULTIPLIER,
            "inputs": [
                "classifier confidence for the predicted category",
                "Isolation Forest anomaly score normalised to 0-1",
                "learned category prior from category_risk.json",
            ],
            "outcomes": {
                "Normal": "risk below the Needs Investigation threshold",
                "Needs Investigation": "low confidence or ambiguous evidence requiring review",
                "Suspicious": "risk at or above the suspicious threshold",
                "Anomalous": "risk at or above the anomalous threshold",
            },
        },
        "chain": {
            "model": "chain-frozen-evidence-v1",
            "mode": "frozen_fixed_weights" if not os.getenv("ML_SEQUENCE_MODEL_PATH") else "artifact_if_compatible",
            "event_risk_formula": CHAIN_EVENT_RISK_FORMULA,
            "event_risk_weights": CHAIN_EVENT_RISK_WEIGHTS,
            "chain_risk_formula": CHAIN_RISK_FORMULA,
            "score_weights": CHAIN_SCORE_WEIGHTS,
            "high_risk_categories": sorted(HIGH_RISK_CATEGORIES),
            "minimum_alert_score": CHAIN_MIN_SCORE,
            "severity_thresholds": CHAIN_SEVERITY_THRESHOLDS,
            "flagging": {
                "quantile": CHAIN_FLAG_QUANTILE,
                "max_ratio_of_events": CHAIN_FLAG_MAX_RATIO,
                "minimum_candidates": CHAIN_FLAG_MIN,
            },
            "linking": {
                "max_gap_seconds": CHAIN_LINK_SECONDS,
                "requires_shared_entity": True,
                "max_events_per_alert": CHAIN_MAX_EVENTS,
                "requires_supporting_events": True,
                "requires_distinct_timestamps": True,
                "anomalous_and_supporting_event_ids_are_disjoint": True,
            },
            "suppression": {
                "repeat_only_min_descriptions": REPEAT_BURST_MIN_DESCRIPTIONS,
                "repeat_only_peak_anomaly_below": REPEAT_BURST_PEAK_ANOMALY,
                "rule": (
                    "A chain with fewer distinct event descriptions than the minimum "
                    "and peak anomaly below the cutoff is suppressed as a repeated-log burst."
                ),
            },
        },
        "runtime": {
            "max_alerts_per_investigation": MAX_ALERTS,
            "chain_link_seconds": CHAIN_LINK_SECONDS,
            "chain_max_events": CHAIN_MAX_EVENTS,
            "chain_min_score": CHAIN_MIN_SCORE,
        },
        "data_sources": {
            "event_priors": "ml/artifacts/category_risk.json",
            "event_model": "ml/artifacts/hybrid_model.joblib.gz",
            "public_validation": "ml/artifacts/sequence_validation.json",
        },
        "caveats": [
            "Event-model metrics come from weak labels, not analyst-confirmed ground truth.",
            "The fallback chain scorer uses fixed weights and is not fitted on investigation, demo or evaluation data.",
            "A compatible frozen sequence artifact is used when present; no runtime training is performed.",
            "Public HDFS/BGL checks are event-level; they are not a product false-positive rate.",
            "An alert is an investigative indicator, not proof of malicious activity.",
        ],
    }
