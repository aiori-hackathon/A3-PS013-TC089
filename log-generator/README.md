# VIGILANCE Log Generator

Standalone simulator that generates realistic security logs and pushes them into real VIGILANCE ingestion APIs.

## Run

### 1) VIGILANCE backend (existing)
```bash
cd src/backend
python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### 2) Log Generator backend
```bash
cd log-generator/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8100 --reload
```

### 3) Log Generator frontend
```bash
cd log-generator/frontend
npm install
npm run dev
```

Generator UI: `http://127.0.0.1:5174`
VIGILANCE UI: `http://127.0.0.1:5173`

## Integration contract
- Generator computes a SHA-256 for display, but VIGILANCE computes/stores the authoritative hash on receipt.
- Push endpoint: `POST /api/live/push` on VIGILANCE (new, minimal). It seals raw bytes as evidence and runs the normal parse/normalize pipeline.
- Tamper check: `POST /api/live/tamper-check` on VIGILANCE. Sends modified bytes + trusted original hash; VIGILANCE hashes received bytes and records MATCH/MISMATCH.
- No parser bypass; no fake VIGILANCE records.

## Integrity demo
1. Generate logs.
2. Push to VIGILANCE (creates evidence + events visible in Live Feed/Timeline).
3. Pick a record, tamper a field in the Tamper Lab.
4. Send modified record to `/api/live/tamper-check` with the original hash.
5. VIGILANCE shows MISMATCH because received bytes hash != trusted original hash.
