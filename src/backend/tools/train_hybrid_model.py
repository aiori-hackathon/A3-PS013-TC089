"""Train reproducible hybrid classifier + anomaly detector on processed dataset."""
from __future__ import annotations
import gzip, json, hashlib
from pathlib import Path
import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, precision_recall_fscore_support, accuracy_score
from sklearn.pipeline import Pipeline

BACKEND = Path(__file__).resolve().parents[1]
DATA = BACKEND / 'data' / 'training_logs' / 'processed' / 'hybrid_training_dataset.csv'
ART = BACKEND / 'app' / 'ml' / 'artifacts'
ART.mkdir(parents=True, exist_ok=True)

df = pd.read_csv(DATA).fillna('')
# drop tiny classes into UNKNOWN for stable stratification
counts = df['category'].value_counts()
small = counts[counts < 5].index
df.loc[df['category'].isin(small), 'category'] = 'UNKNOWN_NEEDS_INVESTIGATION'
X = df['text'].astype(str)
y = df['category'].astype(str)

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

clf = Pipeline([
    ('tfidf', TfidfVectorizer(analyzer='char_wb', ngram_range=(3,5), min_df=2, max_features=60000)),
    ('clf', LogisticRegression(max_iter=400, class_weight='balanced')),
])
clf.fit(X_train, y_train)
pred = clf.predict(X_test)
proba = clf.predict_proba(X_test)
conf = proba.max(axis=1)

labels = sorted(y.unique())
report = classification_report(y_test, pred, output_dict=True, zero_division=0)
cm = confusion_matrix(y_test, pred, labels=labels).tolist()
acc = accuracy_score(y_test, pred)
macro_p, macro_r, macro_f1, _ = precision_recall_fscore_support(y_test, pred, average='macro', zero_division=0)

# anomaly detector on vectorized text - train mostly on non-anomalous/benign categories
vec = clf.named_steps['tfidf']
Xv_train = vec.transform(X_train)
normal_mask = y_train.isin(['NETWORK_RELATED','AUTHENTICATION_SUCCESS','UNKNOWN_NEEDS_INVESTIGATION'])
Xv_norm = Xv_train[normal_mask.values]
if Xv_norm.shape[0] < 100:
    Xv_norm = Xv_train
iso = IsolationForest(n_estimators=150, contamination=0.08, random_state=42, n_jobs=-1)
iso.fit(Xv_norm.toarray() if hasattr(Xv_norm,'toarray') and Xv_norm.shape[0] < 15000 else Xv_norm)

# evaluate anomaly scores on test set (heuristic labels)
Xv_test = vec.transform(X_test)
anom_raw = -iso.score_samples(Xv_test.toarray() if hasattr(Xv_test,'toarray') and Xv_test.shape[0] < 15000 else Xv_test)
# normalize to 0-1
amin, amax = float(anom_raw.min()), float(anom_raw.max())
anom_norm = ((anom_raw - amin) / (amax - amin + 1e-9)).tolist()

metrics = {
    'accuracy': float(acc),
    'macro_precision': float(macro_p),
    'macro_recall': float(macro_r),
    'macro_f1': float(macro_f1),
    'labels': labels,
    'confusion_matrix': cm,
    'classification_report': report,
    'test_samples': int(len(y_test)),
    'train_samples': int(len(y_train)),
    'anomaly_score_min': amin,
    'anomaly_score_max': amax,
}

bundle = {
    'classifier': clf,
    'anomaly_model': iso,
    'anomaly_min': amin,
    'anomaly_max': amax,
    'categories': labels,
    'version': 'hybrid-tfidf-logreg-isoforest-v1',
}
with gzip.open(ART / 'hybrid_model.joblib.gz', 'wb', compresslevel=6) as handle:
    joblib.dump(bundle, handle)
legacy = ART / 'hybrid_model.joblib'
if legacy.exists():
    legacy.unlink()
(ART / 'hybrid_metrics.json').write_text(json.dumps(metrics, indent=2))
print(json.dumps({'accuracy':acc,'macro_f1':macro_f1,'samples':len(df),'labels':len(labels)}, indent=2))
