"""Hybrid ML engine: classifier + anomaly detector for normalized log events."""
from __future__ import annotations

import gzip
import json
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import joblib

from app.config import settings
from app.services.detection.alert_parameters import (
    EVENT_CONFIDENCE_MIN,
    EVENT_OUTCOME_THRESHOLDS,
    EVENT_RISK_WEIGHTS,
    EVENT_SEVERITY_RULES,
)

CATEGORIES = [
    'AUTHENTICATION_SUCCESS','AUTHENTICATION_FAILURE','ACCESS_DENIED','SUSPICIOUS_REQUEST',
    'WEB_RECONNAISSANCE','APPLICATION_ERROR','CONFIGURATION_ACCESS','PRIVILEGE_RELATED',
    'NETWORK_RELATED','UNKNOWN_NEEDS_INVESTIGATION'
]

OUTCOMES = ['Normal', 'Suspicious', 'Anomalous', 'Needs Investigation']

_bundle = None
_bundle_path = None
_bundle_mtime = None


def _artifact_path() -> Path:
    configured = getattr(settings, 'ML_HYBRID_MODEL_PATH', None)
    if configured:
        return Path(configured)
    base = Path(__file__).resolve().parents[2] / 'ml' / 'artifacts'
    compressed = base / 'hybrid_model.joblib.gz'
    if compressed.exists():
        return compressed
    return base / 'hybrid_model.joblib'


def load_bundle() -> dict:
    global _bundle, _bundle_path, _bundle_mtime
    path = _artifact_path()
    if not path.exists():
        raise FileNotFoundError(f"Hybrid model artifact not found: {path}")
    mtime = path.stat().st_mtime
    if _bundle is None or _bundle_path != path or _bundle_mtime != mtime:
        if path.suffix == '.gz':
            with gzip.open(path, 'rb') as handle:
                _bundle = joblib.load(handle)
        else:
            _bundle = joblib.load(path)
        _bundle_path = path
        _bundle_mtime = mtime
    return _bundle


def status() -> Dict[str, Any]:
    try:
        b = load_bundle()
        metrics_path = _artifact_path().with_name('hybrid_metrics.json')
        metrics = json.loads(metrics_path.read_text()) if metrics_path.exists() else {}
        validation = metrics.get('validation', {}) if isinstance(metrics.get('validation'), dict) else {}
        grouped = validation.get('grouped_template_cv', {}) if isinstance(validation.get('grouped_template_cv'), dict) else {}
        return {
            'ready': True,
            'model': b.get('version', 'hybrid-model'),
            'training_samples': metrics.get('train_samples', 0) + metrics.get('test_samples', 0),
            'categories': b.get('categories', CATEGORIES),
            'metrics': {
                'accuracy': metrics.get('accuracy'),
                'macro_f1': metrics.get('macro_f1'),
                'macro_precision': metrics.get('macro_precision'),
                'macro_recall': metrics.get('macro_recall'),
                'train_samples': metrics.get('train_samples'),
                'test_samples': metrics.get('test_samples'),
                'grouped_accuracy': grouped.get('fold_accuracy_mean'),
                'grouped_accuracy_std': grouped.get('fold_accuracy_std'),
                'grouped_macro_f1': grouped.get('fold_macro_f1_mean'),
                'grouped_macro_f1_std': grouped.get('fold_macro_f1_std'),
                'grouped_weighted_f1': grouped.get('fold_weighted_f1_mean'),
                'grouped_weighted_f1_std': grouped.get('fold_weighted_f1_std'),
                'grouped_cv_folds': grouped.get('cv_folds'),
                'grouped_test_samples': grouped.get('test_samples'),
            },
            'evaluation': {
                'type': 'weak_label_random_holdout_and_grouped_template_cv',
                'ground_truth': False,
                'random_holdout': {
                    'accuracy': metrics.get('accuracy'),
                    'macro_f1': metrics.get('macro_f1'),
                    'note': 'Random 20% split: similar templates appear in train and test.',
                },
                'grouped_template_cv': {
                    'accuracy': grouped.get('fold_accuracy_mean'),
                    'accuracy_std': grouped.get('fold_accuracy_std'),
                    'macro_f1': grouped.get('fold_macro_f1_mean'),
                    'macro_f1_std': grouped.get('fold_macro_f1_std'),
                    'weighted_f1': grouped.get('fold_weighted_f1_mean'),
                    'weighted_f1_std': grouped.get('fold_weighted_f1_std'),
                    'cv_folds': grouped.get('cv_folds'),
                    'note': (
                        '5-fold grouped-by-template cross-validation, averaged across folds: harder, '
                        'more honest unseen-log estimate. Labels are weak/semi-supervised, not '
                        'analyst-confirmed ground truth.'
                    ),
                },
                'note': (
                    'The grouped-template cross-validation is the better unseen-log estimate; neither check is '
                    'an independent ground-truth measurement and this is not a production false-positive rate.'
                ),
            },
            'error': None,
        }
    except Exception as exc:
        return {
            'ready': False,
            'model': 'unavailable',
            'training_samples': 0,
            'categories': CATEGORIES,
            'metrics': {},
            'evaluation': {'type': 'unavailable', 'ground_truth': False, 'note': ''},
            'error': str(exc),
        }


def _category_risks() -> Dict[str, float]:
    path = _artifact_path().with_name('category_risk.json')
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(key): float(value) for key, value in data.items()}


def _explanation(category: str, confidence: float, anomaly_score: float, outcome: str) -> str:
    conf_pct = round(confidence * 100, 1)
    an_pct = round(anomaly_score * 100, 1)
    base = f"Predicted {category} with {conf_pct}% confidence; anomaly score {an_pct}/100."
    if outcome == 'Needs Investigation':
        return base + " Low confidence or ambiguous signals require investigator review."
    if outcome == 'Anomalous':
        return base + " Behavior deviates from learned normal patterns; this is an anomaly indicator, not confirmed attack."
    if outcome == 'Suspicious':
        return base + " Event matches suspicious patterns; verify against source evidence."
    return base + " Event appears consistent with normal/expected activity."


def predict_texts(texts: List[str]) -> List[Dict[str, Any]]:
    if not texts:
        return []
    b = load_bundle()
    clf = b['classifier']
    iso = b['anomaly_model']
    vec = clf.named_steps['tfidf']
    Xv = vec.transform(texts)
    probs = clf.predict_proba(texts)
    classes = list(clf.classes_)
    pred_idx = probs.argmax(axis=1)
    # anomaly: IsolationForest.score_samples higher=more normal; invert
    raw_anom = -iso.score_samples(Xv)
    amin = float(b.get('anomaly_min', float(raw_anom.min())))
    amax = float(b.get('anomaly_max', float(raw_anom.max())))
    denom = (amax - amin) or 1e-9
    category_risks = _category_risks()
    results = []
    for i, text in enumerate(texts):
        cat = str(classes[pred_idx[i]])
        conf = float(probs[i][pred_idx[i]])
        an = float((raw_anom[i] - amin) / denom)
        an = max(0.0, min(1.0, an))
        prior = category_risks.get(cat, 0.0)
        risk = (
            EVENT_RISK_WEIGHTS['anomaly'] * an
            + EVENT_RISK_WEIGHTS['low_confidence'] * (1.0 - conf)
            + EVENT_RISK_WEIGHTS['category_prior'] * prior
        )
        if conf < EVENT_CONFIDENCE_MIN:
            outcome = 'Needs Investigation'
        elif risk >= EVENT_OUTCOME_THRESHOLDS['anomalous']:
            outcome = 'Anomalous'
        elif risk >= EVENT_OUTCOME_THRESHOLDS['suspicious']:
            outcome = 'Suspicious'
        elif risk >= EVENT_OUTCOME_THRESHOLDS['needs_investigation']:
            outcome = 'Needs Investigation'
        else:
            outcome = 'Normal'
        severity = EVENT_SEVERITY_RULES['normal']
        if outcome == 'Anomalous':
            severity = EVENT_SEVERITY_RULES['anomalous']
        elif outcome == 'Suspicious':
            severity = (
                EVENT_SEVERITY_RULES['suspicious_high_confidence']
                if conf >= EVENT_SEVERITY_RULES['suspicious_high_confidence_min']
                else EVENT_SEVERITY_RULES['suspicious_low_confidence']
            )
        elif outcome == 'Needs Investigation':
            severity = EVENT_SEVERITY_RULES['needs_investigation']
        results.append({
            'predicted_category': cat,
            'classification_confidence': round(conf, 4),
            'anomaly_score': round(an, 4),
            'outcome': outcome,
            'severity': severity,
            'explanation': _explanation(cat, conf, an, outcome),
            'model': b.get('version','hybrid-model'),
        })
    return results


def predict_text(text: str) -> Dict[str, Any]:
    return predict_texts([text or ''])[0]
