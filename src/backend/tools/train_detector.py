import csv
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.request import urlopen

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, precision_recall_curve, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.ml.text_features import normalize_log_text

DATA_ROOT = BACKEND_ROOT / "data" / "training_logs"
LOGHUB2K_ROOT = DATA_ROOT / "loghub2k"
AIT_ROOT = DATA_ROOT / "ait"
SAMPLE_ROOT = BACKEND_ROOT.parent / "sample_data"
ARTIFACT_DIR = BACKEND_ROOT / "app" / "ml" / "artifacts"
LOCAL_OVERSAMPLE = 20

LOGHUB_BASE = "https://raw.githubusercontent.com/logpai/loghub-2.0/main/2k_dataset"
AIT_BASE = "https://raw.githubusercontent.com/ait-aecid/anomaly-detection-log-datasets/main"
SYSTEMS = [
    "Apache", "BGL", "HDFS", "HPC", "Hadoop", "HealthApp", "Linux",
    "Mac", "OpenSSH", "OpenStack", "Proxifier", "Spark", "Thunderbird", "Zookeeper",
]
BLOCK_ID_RE = re.compile(r"blk_-?\d+", re.IGNORECASE)


def _download(url: str, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_file() and destination.stat().st_size > 0:
        return
    with urlopen(url, timeout=60) as response:
        payload = response.read()
    destination.write_bytes(payload)


def _download_sources() -> dict:
    for system in SYSTEMS:
        _download(
            f"{LOGHUB_BASE}/{system}/{system}_2k.log_structured_corrected.csv",
            LOGHUB2K_ROOT / f"{system}.csv",
        )
    _download(f"{AIT_BASE}/hdfs_loghub/anomaly_label.csv", AIT_ROOT / "hdfs_anomaly_label.csv")
    _download("https://raw.githubusercontent.com/logpai/loghub-2.0/main/README.md", DATA_ROOT / "loghub_README.md")
    _download("https://raw.githubusercontent.com/logpai/loghub-2.0/main/LICENSE", DATA_ROOT / "loghub_LICENSE.txt")
    _download(f"{AIT_BASE}/README.md", DATA_ROOT / "ait_README.md")
    _download(f"{AIT_BASE}/LICENSE", DATA_ROOT / "ait_LICENSE")
    return {
        "loghub_2k": f"https://github.com/logpai/loghub-2.0/tree/main/2k_dataset",
        "hdfs_labels": f"{AIT_BASE}/hdfs_loghub/anomaly_label.csv",
        "ait_repository": "https://github.com/ait-aecid/anomaly-detection-log-datasets",
        "vigilance_synthetic_incidents": str(SAMPLE_ROOT),
        "systems": SYSTEMS,
    }


def _hdfs_labels() -> dict:
    labels = {}
    with (AIT_ROOT / "hdfs_anomaly_label.csv").open("r", encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.DictReader(handle):
            labels[row.get("BlockId", "")] = row.get("Label", "Normal")
    return labels


def _record_text(record: dict) -> str:
    return " ".join(f"{key} {value}" for key, value in record.items() if value not in (None, ""))


def _local_incident_rows() -> list:
    rows = []
    for scenario_dir in sorted(SAMPLE_ROOT.iterdir()):
        if not scenario_dir.is_dir():
            continue
        metadata_path = scenario_dir / "scenario_metadata.json"
        if not metadata_path.is_file():
            continue
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        scenario_id = metadata.get("scenario_id", scenario_dir.name)
        narrative = " ".join([
            str(metadata.get("description") or ""),
            str(metadata.get("attack_narrative") or ""),
            " ".join(str(item) for item in metadata.get("expected_detections") or []),
        ])
        rows.append(normalize_log_text(narrative, source_system=scenario_id, event_type="INCIDENT_NARRATIVE"))
        for file_info in metadata.get("files") or []:
            filename = file_info.get("filename")
            path = scenario_dir / filename if filename else None
            if not path or not path.is_file():
                continue
            source_system = file_info.get("source_system") or scenario_id
            if path.suffix == ".csv":
                with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
                    for record in csv.DictReader(handle):
                        rows.append(normalize_log_text(
                            _record_text(record),
                            source_system=source_system,
                            event_type=record.get("event_type") or path.name,
                            severity=record.get("severity"),
                        ))
            elif path.suffix == ".json":
                payload = json.loads(path.read_text(encoding="utf-8"))
                records = payload if isinstance(payload, list) else [payload]
                for record in records:
                    record = record if isinstance(record, dict) else {"message": record}
                    rows.append(normalize_log_text(
                        _record_text(record),
                        source_system=source_system,
                        event_type=record.get("event_type") or record.get("type") or path.name,
                        severity=record.get("severity"),
                    ))
            else:
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.strip():
                        rows.append(normalize_log_text(line, source_system=source_system, event_type=path.name))
    return rows


def _build_rows() -> tuple:
    hdfs_labels = _hdfs_labels()
    texts = []
    labels = []
    sources = {system: {"total": 0, "anomalies": 0} for system in SYSTEMS + ["vigilance_synthetic_incidents"]}

    for system in SYSTEMS:
        path = LOGHUB2K_ROOT / f"{system}.csv"
        with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            for row in csv.DictReader(handle):
                content = row.get("Content") or row.get("Content ") or ""
                if not content.strip():
                    continue
                label_text = (row.get("Label") or "").strip()
                if system in ("BGL", "Thunderbird"):
                    anomaly = label_text not in ("", "-")
                elif system == "HDFS":
                    match = BLOCK_ID_RE.search(content)
                    if not match or match.group(0) not in hdfs_labels:
                        continue
                    anomaly = hdfs_labels[match.group(0)] == "Anomaly"
                else:
                    anomaly = False
                text = normalize_log_text(
                    content,
                    source_system=system,
                    event_type=row.get("EventTemplate"),
                    severity=row.get("Level"),
                )
                texts.append(text)
                labels.append(1 if anomaly else 0)
                sources[system]["total"] += 1
                sources[system]["anomalies"] += int(anomaly)

    local_rows = _local_incident_rows()
    for text in local_rows:
        for _ in range(LOCAL_OVERSAMPLE):
            texts.append(text)
            labels.append(1)
    sources["vigilance_synthetic_incidents"] = {
        "total": len(local_rows) * LOCAL_OVERSAMPLE,
        "anomalies": len(local_rows) * LOCAL_OVERSAMPLE,
    }
    return texts, labels, sources


def _choose_threshold(y_true, probabilities) -> float:
    precision, recall, thresholds = precision_recall_curve(y_true, probabilities)
    best_index = 0
    best_score = -1.0
    for index, (p, r) in enumerate(zip(precision, recall)):
        score = (2 * p * r / (p + r)) if p + r else 0.0
        if score > best_score:
            best_score = score
            best_index = index
    if best_index >= len(thresholds):
        return 0.5
    return float(thresholds[best_index])


def main() -> None:
    sources = _download_sources()
    texts, labels, source_stats = _build_rows()
    if len(set(labels)) < 2:
        raise RuntimeError("training corpus must contain both normal and anomalous examples")

    x_train, x_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.2, random_state=42, stratify=labels
    )
    model = Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 5),
                max_features=60000,
                min_df=2,
                sublinear_tf=True,
            ),
        ),
        ("clf", LogisticRegression(max_iter=2000, class_weight="balanced", solver="liblinear")),
    ])
    model.fit(x_train, y_train)
    probabilities = model.predict_proba(x_test)[:, 1]
    threshold = min(_choose_threshold(y_test, probabilities), 0.5)
    predictions = [int(value >= threshold) for value in probabilities]
    metrics = {
        "precision": round(float(precision_score(y_test, predictions, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, predictions, zero_division=0)), 4),
        "f1": round(float(f1_score(y_test, predictions, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, probabilities)), 4),
    }
    digest = hashlib.sha256("\n".join(texts).encode("utf-8", errors="replace")).hexdigest()[:12]
    version = f"ml-anomaly-{digest}"
    metadata = {
        "model": version,
        "threshold": threshold,
        "training_samples": len(texts),
        "positive_samples": sum(labels),
        "negative_samples": len(labels) - sum(labels),
        "metrics": metrics,
        "sources": sources,
        "source_stats": source_stats,
        "labels": ["NORMAL", "ANOMALOUS"],
    }
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "metadata": metadata}, ARTIFACT_DIR / "anomaly_detector.joblib")
    (ARTIFACT_DIR / "anomaly_detector.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(json.dumps(metadata, indent=2))


if __name__ == "__main__":
    main()
