"""Hybrid ML engine: classifier + anomaly detector for normalized log events."""
from __future__ import annotations

import gzip
import json
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import joblib

from app.config import settings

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
            },
            'error': None,
        }
    except Exception as exc:
        return {'ready': False, 'model': 'unavailable', 'training_samples': 0, 'categories': CATEGORIES, 'metrics': {}, 'error': str(exc)}


def _normalize_anomaly(raw_scores) -> List[float]:
    b = load_bundle()
    amin = float(b.get('anomaly_min', 0.0))
    amax = float(b.get('anomaly_max', 1.0))
    denom = (amax - amin) or 1e-9
    out = []
    for s in raw_scores:
        v = (float(-s) - amin) / denom if False else None
    # caller passes decision_function? We'll compute from score_samples. Easier: pass raw -score_samples.
    return out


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
    results = []
    for i, text in enumerate(texts):
        cat = str(classes[pred_idx[i]])
        conf = float(probs[i][pred_idx[i]])
        an = float((raw_anom[i] - amin) / denom)
        an = max(0.0, min(1.0, an))
        # outcome logic
        suspicious_cats = {'AUTHENTICATION_FAILURE','ACCESS_DENIED','SUSPICIOUS_REQUEST','WEB_RECONNAISSANCE','CONFIGURATION_ACCESS','PRIVILEGE_RELATED','APPLICATION_ERROR'}
        text_l = (text or '').lower()
        benign_http = (' 200 ' in text_l or 'status_code 200' in text_l) and not any(x in text_l for x in ['/etc/passwd','.env','phpmyadmin','wp-admin','../','<script>','union select','cmd=', 'powershell'])
        if conf < 0.45:
            outcome = 'Needs Investigation'
        elif an >= 0.80:
            outcome = 'Anomalous'
        elif cat in suspicious_cats and conf >= 0.55:
            outcome = 'Suspicious'
        elif an >= 0.65 and cat != 'AUTHENTICATION_SUCCESS':
            outcome = 'Suspicious'
        elif cat in suspicious_cats:
            outcome = 'Needs Investigation'
        else:
            outcome = 'Normal'
        if benign_http and outcome == 'Needs Investigation' and cat in ('WEB_RECONNAISSANCE','ACCESS_DENIED','SUSPICIOUS_REQUEST') and conf < 0.65:
            outcome = 'Normal' 
        severity = 'INFO'
        if outcome == 'Anomalous': severity = 'HIGH'
        elif outcome == 'Suspicious': severity = 'MEDIUM' if conf < 0.8 else 'HIGH'
        elif outcome == 'Needs Investigation': severity = 'LOW'
        if cat in ('PRIVILEGE_RELATED','CONFIGURATION_ACCESS') and outcome in ('Suspicious','Anomalous'):
            severity = 'CRITICAL' if conf > 0.85 else 'HIGH'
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
