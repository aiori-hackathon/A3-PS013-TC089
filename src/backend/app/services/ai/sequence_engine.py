"""Temporal/entity chain model for sequence-level anomaly detection."""

from __future__ import annotations

import gzip
import json
import math
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import joblib
import numpy as np
from dateutil import parser as dt_parser

from app.config import settings
from app.models.models import Event
from app.services.ai.hybrid_engine import CATEGORIES
from app.services.detection.alert_parameters import (
    ALERT_PARAMETERS_VERSION,
    CHAIN_EVENT_RISK_WEIGHTS,
    CHAIN_FLAG_MAX_RATIO,
    CHAIN_FLAG_MIN,
    CHAIN_FLAG_QUANTILE,
    CHAIN_LINK_SECONDS,
    HIGH_RISK_CATEGORIES,
    CHAIN_MAX_EVENTS,
    CHAIN_MIN_SCORE,
    CHAIN_SCORE_WEIGHTS,
    CHAIN_SEVERITY_THRESHOLDS,
    NORMAL_PRIOR_MULTIPLIER,
    REPEAT_BURST_MIN_DESCRIPTIONS,
    REPEAT_BURST_PEAK_ANOMALY,
)

# Internal IP ranges (RFC 1918 + localhost)
INTERNAL_IP_PREFIXES = (
    "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.22.", "172.23.", "172.24.",
    "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.",
    "172.31.", "127.0.0.1", "::1", "fe80::", "fc00:", "fd00:",
)


def _is_internal_ip(ip: Optional[str]) -> bool:
    """Check if an IP address is internal/private."""
    if not ip:
        return False
    return any(ip.startswith(prefix) for prefix in INTERNAL_IP_PREFIXES)


FEATURE_VERSION = "chain-sequence-v1"
MODEL_VERSION = "chain-frozen-evidence-v1"
FROZEN_METHOD = "frozen_weighted_evidence"
FROZEN_SCORE_WEIGHTS = {
    "anomaly": 0.30,
    "confidence_category": 0.30,
    "category_prior": 0.15,
    "repeat_density": 0.12,
    "entity_density": 0.08,
    "source_diversity": 0.05,
    "repeated_success_context": 0.15,
}
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

BASE_FEATURE_NAMES = [
    "confidence",
    "anomaly_score",
    "minute_sin",
    "minute_cos",
    "log_gap_global",
    "log_gap_entity",
    "log_prior_entity_count",
    "log_prior_source_count",
    "window_unique_entities",
    "window_unique_categories",
    "window_unique_sources",
    "window_category_entropy",
    "window_anomaly_mean",
    "window_confidence_mean",
    "window_event_rate",
    "novel_user",
    "novel_source_ip",
    "novel_dest_ip",
    "novel_host",
    "novel_category",
    "transition_novel",
    "transition_probability",
    "cross_source_transition",
    "repeat_entity_ratio",
    "position_ratio",
    "same_entity_density",
]

FEATURE_NAMES = BASE_FEATURE_NAMES + [f"category_{name}" for name in CATEGORIES]

FRIENDLY_FEATURE_NAMES = {
    "confidence": "classifier confidence",
    "anomaly_score": "event anomaly score",
    "log_gap_global": "time since preceding event",
    "log_gap_entity": "time since same-entity event",
    "log_prior_entity_count": "prior activity for entity",
    "log_prior_source_count": "prior activity for source",
    "window_unique_entities": "entity diversity in recent window",
    "window_unique_categories": "category diversity in recent window",
    "window_unique_sources": "cross-source diversity",
    "window_category_entropy": "category entropy",
    "window_anomaly_mean": "recent anomaly density",
    "window_confidence_mean": "recent classifier confidence",
    "window_event_rate": "event rate",
    "novel_user": "new user",
    "novel_source_ip": "new source IP",
    "novel_dest_ip": "new destination IP",
    "novel_host": "new host",
    "novel_category": "new event category",
    "transition_novel": "novel category transition",
    "transition_probability": "low-probability transition",
    "cross_source_transition": "cross-source transition",
    "repeat_entity_ratio": "repeated entity activity",
    "position_ratio": "sequence position",
    "same_entity_density": "same-entity density",
}


def _artifact_path() -> Path:
    configured = getattr(settings, "ML_SEQUENCE_MODEL_PATH", None)
    if configured:
        return Path(configured)
    base = Path(__file__).resolve().parents[2] / "ml" / "artifacts"
    compressed = base / "sequence_model.joblib.gz"
    if compressed.exists():
        return compressed
    return base / "sequence_model.joblib"


def _load_artifact() -> Optional[dict]:
    path = _artifact_path()
    if not path.exists():
        return None
    if path.suffix == ".gz":
        with gzip.open(path, "rb") as handle:
            return joblib.load(handle)
    return joblib.load(path)


def _category_risks() -> Dict[str, float]:
    path = _artifact_path().with_name("category_risk.json")
    if not path.exists():
        path = _artifact_path().with_name("hybrid_metrics.json")
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
    except Exception:
        return {}
    prior = data.get("category_anomaly_prior", data)
    if not isinstance(prior, dict):
        return {}
    return {str(key): float(value) for key, value in prior.items()}


def _load_validation() -> dict:
    path = _artifact_path().with_name("sequence_validation.json")
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}


def _event_extra(event: Event) -> Dict[str, Any]:
    if not event.extra_fields:
        return {}
    try:
        data = json.loads(event.extra_fields)
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _event_time(event: Event) -> Optional[datetime]:
    value = event.normalized_timestamp
    if value is not None:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    if not event.original_timestamp:
        return None
    try:
        parsed = dt_parser.parse(str(event.original_timestamp))
    except (TypeError, ValueError, OverflowError):
        return None
    if parsed.tzinfo is None:
        return None

    skew = _event_extra(event).get("clock_skew_seconds")
    if skew is not None:
        try:
            parsed = parsed + timedelta(seconds=float(skew))
        except (TypeError, ValueError, OverflowError):
            pass
    return parsed.astimezone(timezone.utc)


def _event_entities(event: Event) -> Set[str]:
    entities: Set[str] = set()
    if event.username:
        entities.add(f"user:{event.username.lower()}")
    if event.source_ip:
        entities.add(f"src:{event.source_ip}")
    if event.dest_ip:
        entities.add(f"dst:{event.dest_ip}")
    if event.source_system:
        entities.add(f"host:{event.source_system.lower()}")
    return entities


def _prediction_category(prediction: dict, event: Event) -> str:
    value = prediction.get("predicted_category") or event.ai_category or "UNKNOWN_NEEDS_INVESTIGATION"
    return str(value)


def _prediction_confidence(prediction: dict, event: Event) -> float:
    value = prediction.get("classification_confidence", event.ai_confidence)
    try:
        return float(value or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _prediction_anomaly(prediction: dict, event: Event) -> float:
    value = prediction.get("anomaly_score", event.anomaly_score)
    try:
        return float(value or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _seconds_between(later: Optional[datetime], earlier: Optional[datetime]) -> Optional[float]:
    if later is None or earlier is None:
        return None
    return max(0.0, (later - earlier).total_seconds())


def _entropy(values: Sequence[str]) -> float:
    if not values:
        return 0.0
    counts = Counter(values)
    total = float(len(values))
    return -sum((count / total) * math.log(count / total + 1e-12) for count in counts.values())


def _category_vector(category: str) -> List[float]:
    return [1.0 if category == name else 0.0 for name in CATEGORIES]


def _build_features(
    events: List[Event], predictions: List[dict]
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, List[str]]:
    n = len(events)
    times = [_event_time(event) for event in events]
    entities = [_event_entities(event) for event in events]
    categories = [_prediction_category(predictions[i], events[i]) for i in range(n)]
    confidences = [_prediction_confidence(predictions[i], events[i]) for i in range(n)]
    anomalies = [_prediction_anomaly(predictions[i], events[i]) for i in range(n)]
    sources = [events[i].source_system or "UNKNOWN" for i in range(n)]

    transition_counts: Dict[str, Counter] = defaultdict(Counter)
    transition_totals: Counter = Counter()

    seen_entities: Counter = Counter()
    seen_sources: Counter = Counter()
    seen_users: Set[str] = set()
    seen_source_ips: Set[str] = set()
    seen_dest_ips: Set[str] = set()
    seen_hosts: Set[str] = set()
    seen_categories: Set[str] = set()
    last_entity_index: Dict[str, int] = {}

    rows: List[List[float]] = []
    for i, event in enumerate(events):
        current_time = times[i]
        previous_time = times[i - 1] if i > 0 else None
        global_gap = _seconds_between(current_time, previous_time)

        same_entity_indices = [last_entity_index[entity] for entity in entities[i] if entity in last_entity_index]
        same_entity_index = max(same_entity_indices) if same_entity_indices else None
        same_entity_gap = (
            _seconds_between(current_time, times[same_entity_index])
            if same_entity_index is not None
            else None
        )
        prior_entity_count = sum(seen_entities[entity] for entity in entities[i])
        prior_source_count = seen_sources.get(sources[i], 0)

        window_start = max(0, i - 5)
        window_indices = list(range(window_start, i))
        window_entities: Set[str] = set()
        window_categories: List[str] = []
        window_sources: List[str] = []
        window_anomalies: List[float] = []
        window_confidences: List[float] = []
        for index in window_indices:
            window_entities.update(entities[index])
            window_categories.append(categories[index])
            window_sources.append(sources[index])
            window_anomalies.append(anomalies[index])
            window_confidences.append(confidences[index])

        window_start_time = times[window_start] if window_indices else None
        window_duration = _seconds_between(current_time, window_start_time) if window_start_time else None
        event_rate = (len(window_indices) / window_duration) if window_duration and window_duration > 0 else 0.0

        previous_category = categories[i - 1] if i > 0 else ""
        transition_probability = 1.0
        if previous_category:
            transition_probability = (
                transition_counts[previous_category].get(categories[i], 0) + 1.0
            ) / (transition_totals[previous_category] + len(CATEGORIES))

        minute_of_day = (
            current_time.hour * 60 + current_time.minute if current_time is not None else 0
        )
        angle = 2.0 * math.pi * minute_of_day / 1440.0

        user_key = f"user:{event.username.lower()}" if event.username else ""
        source_key = f"src:{event.source_ip}" if event.source_ip else ""
        dest_key = f"dst:{event.dest_ip}" if event.dest_ip else ""
        host_key = f"host:{event.source_system.lower()}" if event.source_system else ""

        row = [
            confidences[i],
            anomalies[i],
            math.sin(angle),
            math.cos(angle),
            math.log1p(global_gap or 0.0),
            math.log1p(same_entity_gap or 0.0),
            math.log1p(prior_entity_count),
            math.log1p(prior_source_count),
            float(len(window_entities)),
            float(len(set(window_categories))),
            float(len(set(window_sources))),
            _entropy(window_categories),
            float(np.mean(window_anomalies)) if window_anomalies else 0.0,
            float(np.mean(window_confidences)) if window_confidences else 0.0,
            event_rate,
            1.0 if user_key and user_key not in seen_users else 0.0,
            1.0 if source_key and source_key not in seen_source_ips else 0.0,
            1.0 if dest_key and dest_key not in seen_dest_ips else 0.0,
            1.0 if host_key and host_key not in seen_hosts else 0.0,
            1.0 if categories[i] not in seen_categories else 0.0,
            1.0 if previous_category and previous_category != categories[i] else 0.0,
            transition_probability,
            1.0 if i > 0 and sources[i] != sources[i - 1] else 0.0,
            prior_entity_count / max(1, i),
            i / max(1, n - 1),
            prior_entity_count / max(1, len(window_indices) + 1),
        ]
        row.extend(_category_vector(categories[i]))
        rows.append(row)

        for entity in entities[i]:
            seen_entities[entity] += 1
            last_entity_index[entity] = i
        if previous_category:
            transition_counts[previous_category][categories[i]] += 1
            transition_totals[previous_category] += 1
        seen_sources[sources[i]] += 1
        if user_key:
            seen_users.add(user_key)
        if source_key:
            seen_source_ips.add(source_key)
        if dest_key:
            seen_dest_ips.add(dest_key)
        if host_key:
            seen_hosts.add(host_key)
        seen_categories.add(categories[i])

    return np.asarray(rows, dtype=float), np.asarray(times, dtype=object), np.asarray(categories, dtype=object), FEATURE_NAMES


def _normalize_scores(raw: np.ndarray) -> np.ndarray:
    if raw.size == 0:
        return raw
    low = float(np.percentile(raw, 5))
    high = float(np.percentile(raw, 95))
    if math.isclose(low, high):
        low = float(raw.min())
        high = float(raw.max())
    return np.clip((raw - low) / (high - low + 1e-9), 0.0, 1.0)


def _frozen_scores(
    features: np.ndarray,
    predictions: List[dict],
    events: List[Event],
    categories: np.ndarray,
) -> np.ndarray:
    priors = _category_risks()
    scores = np.zeros(len(events), dtype=float)
    for index, event in enumerate(events):
        category = str(categories[index])
        prior = float(priors.get(category, 0.35))
        outcome = str(predictions[index].get("outcome", "")).lower()
        if outcome == "normal" and prior < 0.2:
            prior *= NORMAL_PRIOR_MULTIPLIER
        confidence = _prediction_confidence(predictions[index], event)
        anomaly = _prediction_anomaly(predictions[index], event)
        repeat_ratio = float(features[index, FEATURE_NAMES.index("repeat_entity_ratio")])
        same_density = float(features[index, FEATURE_NAMES.index("same_entity_density")])
        source_count = float(features[index, FEATURE_NAMES.index("window_unique_sources")])
        score = (
            FROZEN_SCORE_WEIGHTS["anomaly"] * anomaly
            + FROZEN_SCORE_WEIGHTS["confidence_category"] * confidence * prior
            + FROZEN_SCORE_WEIGHTS["category_prior"] * prior
            + FROZEN_SCORE_WEIGHTS["repeat_density"] * min(1.0, repeat_ratio / 3.0)
            + FROZEN_SCORE_WEIGHTS["entity_density"] * min(1.0, same_density / 3.0)
            + FROZEN_SCORE_WEIGHTS["source_diversity"]
            * min(1.0, math.log1p(source_count) / math.log1p(3.0))
        )
        if category == "AUTHENTICATION_SUCCESS" and repeat_ratio >= 2.0 and same_density >= 1.5:
            score += FROZEN_SCORE_WEIGHTS["repeated_success_context"]
        scores[index] = float(np.clip(score, 0.0, 1.0))
    return scores


def _score_with_artifact(features: np.ndarray, artifact: dict) -> Optional[np.ndarray]:
    feature_names = artifact.get("feature_names") or []
    if feature_names and list(feature_names) != FEATURE_NAMES:
        return None
    scaler = artifact.get("scaler")
    model = artifact.get("model")
    if scaler is None or model is None:
        return None
    try:
        scaled = scaler.transform(features)
        if hasattr(model, "score_samples"):
            raw = -model.score_samples(scaled)
        else:
            raw = -model.negative_outlier_factor_
        raw_array = np.asarray(raw, dtype=float)
        low = artifact.get("raw_lo")
        high = artifact.get("raw_hi")
        if low is not None and high is not None:
            return np.clip((raw_array - float(low)) / (float(high) - float(low) + 1e-9), 0.0, 1.0)
        return _normalize_scores(raw_array)
    except Exception:
        return None


def _select_flagged(scores: np.ndarray, limit: int) -> List[int]:
    if scores.size == 0:
        return []
    if float(np.ptp(scores)) < 1e-9:
        candidates = list(range(scores.size))
    else:
        threshold = float(np.quantile(scores, CHAIN_FLAG_QUANTILE))
        candidates = [index for index, score in enumerate(scores) if score >= threshold]
    if len(candidates) < CHAIN_FLAG_MIN:
        candidates = list(np.argsort(scores)[-min(max(CHAIN_FLAG_MIN, limit), scores.size):])
    rankings = sorted(
        candidates,
        key=lambda index: (float(scores[index]), index),
        reverse=True,
    )
    return rankings[:limit]


def _shared_entities(events: List[Event], left: int, right: int) -> Set[str]:
    return _event_entities(events[left]) & _event_entities(events[right])


def _chain_components(events: List[Event], times: np.ndarray, flagged: List[int]) -> List[List[int]]:
    flagged = sorted(flagged, key=lambda index: (times[index] or EPOCH, index))
    parent = {index: index for index in flagged}

    def find(value: int) -> int:
        while parent[value] != value:
            parent[value] = parent[parent[value]]
            value = parent[value]
        return value

    def union(left: int, right: int) -> None:
        left_root = find(left)
        right_root = find(right)
        if left_root != right_root:
            parent[right_root] = left_root

    max_gap = float(CHAIN_LINK_SECONDS)
    for left_position, left in enumerate(flagged):
        for right in flagged[left_position + 1:]:
            if not _shared_entities(events, left, right):
                continue
            gap = _seconds_between(times[right], times[left])
            if gap is None or gap <= max_gap:
                union(left, right)

    components: Dict[int, List[int]] = defaultdict(list)
    for index in flagged:
        components[find(index)].append(index)
    return list(components.values())


def _top_deviations(
    features: np.ndarray,
    mean: np.ndarray,
    std: np.ndarray,
    indices: List[int],
    limit: int = 3,
) -> List[str]:
    if not indices:
        return []
    centroid = features[indices].mean(axis=0)
    deviations = np.abs((centroid - mean) / (std + 1e-9))
    top = np.argsort(deviations)[-limit:][::-1]
    labels = []
    for index in top:
        name = FEATURE_NAMES[index]
        if name not in FRIENDLY_FEATURE_NAMES:
            continue
        labels.append(f"{FRIENDLY_FEATURE_NAMES[name]} ({deviations[index]:.2f}σ)")
    return labels


def _severity(chain_score: float, peak_anomaly: float) -> str:
    if (
        chain_score >= CHAIN_SEVERITY_THRESHOLDS['critical']
        and peak_anomaly >= CHAIN_SEVERITY_THRESHOLDS['critical_peak_anomaly']
    ):
        return "CRITICAL"
    if chain_score >= CHAIN_SEVERITY_THRESHOLDS['high']:
        return "HIGH"
    if chain_score >= CHAIN_SEVERITY_THRESHOLDS['medium']:
        return "MEDIUM"
    return "LOW"


def _event_risk_scores(
    context_scores: np.ndarray,
    predictions: List[dict],
    events: List[Event],
    categories: np.ndarray,
) -> np.ndarray:
    category_risks = _category_risks()
    risks = np.zeros(len(events), dtype=float)
    for index, event in enumerate(events):
        prior = category_risks.get(str(categories[index]), 0.35)
        outcome = str(predictions[index].get("outcome", "")).lower()
        if outcome == "normal" and prior < 0.2:
            prior *= NORMAL_PRIOR_MULTIPLIER
        confidence = _prediction_confidence(predictions[index], event)
        anomaly = _prediction_anomaly(predictions[index], event)
        risks[index] = np.clip(
            CHAIN_EVENT_RISK_WEIGHTS['sequence_context'] * float(context_scores[index])
            + CHAIN_EVENT_RISK_WEIGHTS['anomaly'] * anomaly
            + CHAIN_EVENT_RISK_WEIGHTS['category_prior'] * prior
            + CHAIN_EVENT_RISK_WEIGHTS['confidence_prior'] * confidence * prior,
            0.0,
            1.0,
        )
    return risks


def _dedupe_chain_findings(findings: List[dict]) -> List[dict]:
    selected: List[dict] = []
    for finding in sorted(findings, key=lambda item: item["chain_score"], reverse=True):
        finding_ids = set(finding["anomalous_event_ids"]) | set(finding["supporting_event_ids"])
        duplicate = False
        for kept in selected:
            kept_ids = set(kept["anomalous_event_ids"]) | set(kept["supporting_event_ids"])
            union = finding_ids | kept_ids
            if union and len(finding_ids & kept_ids) / len(union) >= 0.5:
                duplicate = True
                break
        if not duplicate:
            selected.append(finding)
    return selected


def _high_risk_context(categories: np.ndarray, indices: List[int]) -> Tuple[float, float]:
    if not indices:
        return 0.0, 0.0
    high_risk = [str(categories[index]) for index in indices if str(categories[index]) in HIGH_RISK_CATEGORIES]
    density = len(high_risk) / len(indices)
    if not high_risk:
        return density, 0.0
    diversity = min(
        1.0,
        math.log1p(len(set(high_risk))) / math.log1p(len(HIGH_RISK_CATEGORIES)),
    )
    return density, diversity


def _build_chain_findings(
    events: List[Event],
    predictions: List[dict],
    times: np.ndarray,
    categories: np.ndarray,
    features: np.ndarray,
    mean: np.ndarray,
    std: np.ndarray,
    risk_scores: np.ndarray,
    flagged: List[int],
    model_name: str,
    method: str,
) -> List[dict]:
    max_support = CHAIN_MAX_EVENTS
    findings: List[dict] = []
    for component in _chain_components(events, times, flagged):
        component = sorted(component, key=lambda index: (times[index] or EPOCH, index))
        if len(component) < 2:
            continue
        chain_entities: Set[str] = set()
        for index in component:
            chain_entities.update(_event_entities(events[index]))

        component_times = [times[index] for index in component if times[index] is not None]
        if len(component_times) < 2:
            continue
        window_start = min(component_times) - timedelta(seconds=float(CHAIN_LINK_SECONDS))
        window_end = max(component_times) + timedelta(seconds=float(CHAIN_LINK_SECONDS))
        component_set = set(component)
        support = [
            index
            for index, event in enumerate(events)
            if index not in component_set
            and times[index] is not None
            and window_start <= times[index] <= window_end
            and (_event_entities(event) & chain_entities)
        ]
        support = sorted(
            list(dict.fromkeys(support)),
            key=lambda index: (times[index] or EPOCH, index),
        )
        if not support:
            continue
        if len(component) + len(support) > max_support:
            support = support[: max(0, max_support - len(component))]
        all_indices = sorted(set(component + support), key=lambda index: (times[index] or EPOCH, index))
        valid_times = [times[index] for index in all_indices if times[index] is not None]
        if len(valid_times) < 2:
            continue
        duration = (max(valid_times) - min(valid_times)).total_seconds()
        if duration <= 0:
            continue

        component_risks = [float(risk_scores[index]) for index in component]
        peak_anomaly = max(_prediction_anomaly(predictions[index], events[index]) for index in component)
        high_risk_density, high_risk_diversity = _high_risk_context(categories, component)
        chain_score = min(
            1.0,
            CHAIN_SCORE_WEIGHTS['max_event_risk'] * max(component_risks)
            + CHAIN_SCORE_WEIGHTS['mean_event_risk'] * float(np.mean(component_risks))
            + CHAIN_SCORE_WEIGHTS['peak_anomaly'] * peak_anomaly
            + CHAIN_SCORE_WEIGHTS['high_risk_category_density'] * high_risk_density
            + CHAIN_SCORE_WEIGHTS['distinct_high_risk_categories'] * high_risk_diversity,
        )
        if chain_score < CHAIN_MIN_SCORE:
            continue
        top_category = Counter(categories[index] for index in component).most_common(1)[0][0]
        descriptions = {events[index].description or events[index].raw_record or "" for index in component}
        high_risk_category = top_category in HIGH_RISK_CATEGORIES
        if (
            not high_risk_category
            and len(descriptions) < REPEAT_BURST_MIN_DESCRIPTIONS
            and peak_anomaly < REPEAT_BURST_PEAK_ANOMALY
        ):
            continue
        deviations = _top_deviations(features, mean, std, component)
        source_systems = sorted({events[index].source_system or "UNKNOWN" for index in all_indices})
        ips = sorted({events[index].source_ip for index in all_indices if events[index].source_ip and not _is_internal_ip(events[index].source_ip)})
        usernames = sorted({events[index].username for index in all_indices if events[index].username})
        anomalous_ids = [events[index].id for index in component]
        supporting_ids = [events[index].id for index in support]
        event_ids = list(dict.fromkeys(anomalous_ids + supporting_ids))
        missing_timestamps = sum(1 for index in all_indices if times[index] is None)
        skew_events = sum(
            1 for index in all_indices if _event_extra(events[index]).get("clock_skew_applied")
        )
        if missing_timestamps or len(source_systems) < 2 or len(support) < 2:
            evidence_quality = "LIMITED"
        else:
            evidence_quality = "HIGH"
        timestamp_note = ""
        if missing_timestamps:
            timestamp_note += f" {missing_timestamps} linked event(s) had no usable timestamp and were excluded from duration."
        if skew_events:
            timestamp_note += f" Clock-skew adjustment was applied to {skew_events} linked event(s)."
        top_event = max(component, key=lambda index: float(risk_scores[index]))
        evidence = (events[top_event].description or events[top_event].raw_record or "")[:220]
        milestone_indices = sorted(
            sorted(component, key=lambda index: float(risk_scores[index]), reverse=True)[:3],
            key=lambda index: (times[index] or EPOCH, index),
        )
        milestones = " -> ".join(
            f"{(times[index].strftime('%H:%M:%S') if times[index] else '?')} "
            f"{((events[index].description or events[index].raw_record or '')[:80])}"
            for index in milestone_indices
        )
        deviation_text = ", ".join(deviations) if deviations else "context combination deviation"
        severity = _severity(chain_score, peak_anomaly)
        severity_explanation = (
            f"Severity {severity} follows the fixed chain threshold of {CHAIN_MIN_SCORE:.2f}; "
            f"chain score {chain_score:.3f} is an investigative indicator, not a probability."
        )
        explanation = (
            f"Temporal chain model linked {len(anomalous_ids)} anomalous event(s) and "
            f"{len(supporting_ids)} supporting event(s) across {len(source_systems)} source system(s) "
            f"over {duration:.0f}s from {min(valid_times).isoformat()} to {max(valid_times).isoformat()} UTC. "
            f"Chain risk score {chain_score:.3f}; peak event anomaly {peak_anomaly:.3f}; "
            f"high-risk category density {high_risk_density:.2f} with diversity {high_risk_diversity:.2f}. "
            f"Context deviations: {deviation_text}. Chain milestones: {milestones}. Top evidence: {evidence}."
            f"{timestamp_note} {severity_explanation} "
            f"Model output is an investigative indicator, not confirmed malicious activity."
        )
        findings.append({
            "rule_name": f"CHAIN_ML_{top_category}",
            "severity": severity,
            "explanation": explanation,
            "event_ids": event_ids,
            "anomalous_event_ids": anomalous_ids,
            "supporting_event_ids": supporting_ids,
            "ip_addresses": ips,
            "usernames": usernames,
            "alert_type": "CHAIN_ML_FINDING",
            "chain_score": round(chain_score, 4),
            "peak_anomaly": round(peak_anomaly, 4),
            "confidence": round(chain_score, 4),
            "evidence_quality": evidence_quality,
            "severity_explanation": severity_explanation,
            "event_count": len(event_ids),
            "supporting_event_count": len(supporting_ids),
            "anomalous_event_count": len(anomalous_ids),
            "source_count": len(source_systems),
            "duration_seconds": round(duration, 2),
            "missing_timestamp_count": missing_timestamps,
            "clock_skew_event_count": skew_events,
            "model": model_name,
            "method": method,
        })
    return _dedupe_chain_findings(findings)


def score_investigation(events: List[Event], predictions: List[dict]) -> List[dict]:
    if not events:
        return []
    order = sorted(
        range(len(events)),
        key=lambda index: (
            _event_time(events[index]) is None,
            _event_time(events[index]) or EPOCH,
            events[index].id,
        ),
    )
    ordered_events = [events[index] for index in order]
    ordered_predictions = [predictions[index] for index in order]
    features, times, categories, _ = _build_features(ordered_events, ordered_predictions)

    artifact = _load_artifact()
    artifact_scores = _score_with_artifact(features, artifact) if artifact else None
    if artifact_scores is not None:
        scores = artifact_scores
        method = artifact.get("method", "artifact")
        model_name = artifact.get("version", "chain-model")
        mean = np.asarray(artifact.get("mean", np.zeros(features.shape[1])), dtype=float)
        std = np.asarray(artifact.get("std", np.ones(features.shape[1])), dtype=float)
    else:
        scores = _frozen_scores(features, ordered_predictions, ordered_events, categories)
        method = FROZEN_METHOD
        model_name = MODEL_VERSION
        mean = np.zeros(features.shape[1], dtype=float)
        std = np.ones(features.shape[1], dtype=float)

    risk_scores = _event_risk_scores(scores, ordered_predictions, ordered_events, categories)
    flagged_limit = max(
        CHAIN_FLAG_MIN,
        min(len(ordered_events), int(math.ceil(len(ordered_events) * CHAIN_FLAG_MAX_RATIO))),
    )
    flagged = _select_flagged(risk_scores, flagged_limit)
    return _build_chain_findings(
        ordered_events,
        ordered_predictions,
        times,
        categories,
        features,
        mean,
        std,
        risk_scores,
        flagged,
        model_name,
        method,
    )


def status() -> dict:
    try:
        artifact = _load_artifact()
        if artifact is not None:
            return {
                "ready": True,
                "model": artifact.get("version", "chain-model"),
                "mode": "artifact",
                "threshold": CHAIN_MIN_SCORE,
                "parameter_version": ALERT_PARAMETERS_VERSION,
                "feature_version": artifact.get("feature_version", FEATURE_VERSION),
                "method": artifact.get("method", "artifact"),
                "metrics": artifact.get("metrics", {}),
                "evaluation": artifact.get(
                    "evaluation",
                    {
                        "type": "unsupervised",
                        "ground_truth": False,
                        "note": "Sequence artifact is loaded; see artifact metadata for validation scope.",
                    },
                ),
                "error": None,
            }
        validation = _load_validation()
        metrics = {
            f"public_{name}_auroc": value.get("auroc")
            for name, value in validation.items()
            if isinstance(value, dict) and "auroc" in value
        }
        return {
            "ready": True,
            "model": MODEL_VERSION,
            "mode": "frozen",
            "threshold": CHAIN_MIN_SCORE,
            "parameter_version": ALERT_PARAMETERS_VERSION,
            "feature_version": FEATURE_VERSION,
            "method": FROZEN_METHOD,
            "metrics": metrics,
            "evaluation": {
                "type": "frozen_fixed_weighted_evidence_with_public_validation",
                "ground_truth": False,
                "public_validation": validation,
                "note": (
                    "No sequence artifact is loaded, so detection uses fixed weights from the published "
                    "parameter registry. No model is fitted on investigation, demo or evaluation data. "
                    "Public HDFS/BGL chronological event-level checks have AUROC 0.80-0.90 but low AP "
                    "because positives are rare; they are not a product false-positive rate."
                ),
            },
            "error": None,
        }
    except Exception as exc:
        return {
            "ready": False,
            "model": "sequence-model-unavailable",
            "mode": "unavailable",
            "threshold": 0.0,
            "feature_version": FEATURE_VERSION,
            "method": "unavailable",
            "metrics": {},
            "evaluation": {"type": "unavailable", "ground_truth": False, "note": str(exc)},
            "error": str(exc),
        }
