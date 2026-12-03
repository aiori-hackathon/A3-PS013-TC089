# VIGILANCE — Local Judge Demo Guide

**Total time:** 6–8 minutes  
**URL:** http://localhost:5173  
**Goal:** show ingestion → sealed evidence → normalized timeline → explainable alerts → time saved → report.

---

## 0. TL;DR click path

`Overview` → `Investigations` → **Load Scenario Dataset** (Scenario 1) → open case → `Integrity` → **Recalculate & Verify** → `Timeline` (filters) → `Analysis` → **Run Threat Analysis** → **View Related Events** → `Triage` → `Reports` → **Generate PDF Report** → open the PDF.

Optional: `Integrity` → **Tamper (demo)** → **Restore (demo)**.

---

## 1. Setup — do this 10 minutes before judges

Open two terminals.

**Terminal 1 — backend**

```bash
cd /home/rushikesh/A3-PS013-TC089/src/backend
DEMO_MODE=true python3 -m uvicorn app.main:app --port 8000
```

Wait until you see `Forensic platform initialized`.

**Terminal 2 — frontend**

```bash
cd /home/rushikesh/A3-PS013-TC089/frontend
npm run dev
```

**Browser**

1. Open http://localhost:5173
2. Go to **Settings**.
3. Confirm **Backend URL** is `http://localhost:8000/api`.
   - If it points to the Render URL, click **Reset to default**. A previously saved URL in browser storage can silently point the local UI at the deployed backend.
4. Open each page once to warm it up: Overview, Investigations, Integrity, Timeline, Analysis, Triage, Reports.

**Optional clean start** (do this before judges, never mid-demo):

```bash
cd /home/rushikesh/A3-PS013-TC089
rm -f src/backend/vigilance.db
rm -rf src/evidence_storage/* src/generated_reports/*
```

Then restart the backend. This deletes existing local cases, evidence, and reports.

**Have ready**

- Scenario 1: SSH Brute Force & Privilege Escalation
- Scenario 3: Multi-Source Syslog & Clock Skew (optional timestamp story)

---

## 2. The demo, step by step

### Step 1 — Overview (30 s)

Click **Overview**.

**Show:** Active Cases, Evidence Baselines, Parsed Events, event-volume chart, severity distribution, recent cases/evidence.

**Say:**

> “This is the investigation workspace: cases, sealed evidence, parsed events, and alert severity in one place.”

---

### Step 2 — Load an attack scenario (45 s)

Click **Investigations** → scroll to the built-in scenarios → on **Scenario 1: SSH Brute Force & Privilege Escalation** click **Load Scenario Dataset**.

Wait for the success toast. A case named `DEMO: Scenario 1: SSH Brute Force & Privilege Escalation` appears. Click it to open.

**Say:**

> “This creates a case and ingests two artifacts — an auth log CSV and a firewall JSON. Each file is hashed with SHA-256 at ingestion and then the correlation rules run.”

**If a judge asks to see manual ingestion:** go to **Log Ingestion**, select the case, drag in `src/sample_data/scenario_1/auth_log.csv`, fill **Source System** (e.g. `DC-01`), and click **Ingest & Seal Queue**. The scenario loader is simply a shortcut for the same pipeline.

---

### Step 3 — Sealed evidence + integrity (60–90 s)

In the case detail, point out the evidence list: filename, SHA-256, record counts.

Then click **Integrity** in the sidebar → select the demo case → click **Recalculate & Verify** on `auth_log.csv`.

**Show:** the result panel with **Baseline SHA-256 (Sealed at Ingestion)** and **Recalculated SHA-256 (Current Bitstream)** — identical, result **MATCH**.

**Say:**

> “The baseline hash was captured when the evidence was acquired. Verification re-hashes the stored bytes now. Identical hashes mean the artifact has not changed since seizure — bit for bit.”

**Optional 30 s — tamper proof (DEMO_MODE=true):**

1. Click **Tamper (demo)**. Verification runs automatically → red **MISMATCH**, hashes differ.
2. Click **Restore (demo)**. Verification runs automatically → **MATCH** again.

**Say:**

> “This is the failure an investigator must catch. The verification history and audit log record both the tamper and the restore, so the attempt itself is evidence.”

Only run this if the buttons are visible. If not, use the terminal fallback in Section 4.

---

### Step 4 — Normalized timeline (60 s)

Click **Timeline**. Confirm the demo case is selected.

Apply filters one at a time:

- Severity: **HIGH**, then **CRITICAL**
- Category: **AUTHENTICATION**
- IP filter: `192.168.100.5`
- Search: `sudo`

**Show:** UTC timestamps, severity badges, event category, and the timestamp status column.

**Say:**

> “Different log formats, timezones, and clocks are normalized into one UTC timeline. Original values are retained, and corrections are labelled — never silently rewritten.”

---

### Step 5 — Explainable detection (60 s)

Click **Analysis** → select the demo case → click **Run Threat Analysis**.

Expected alerts for Scenario 1:

| Rule | What it shows | Severity |
|---|---|---|
| Repeated Failed Logins | Sustained brute force from one IP | HIGH / CRITICAL |
| Successful Login After Failures | Brute force succeeded | CRITICAL |
| Multiple Accounts from One IP | Spraying across accounts | HIGH |
| Privilege Change | `sudo` root escalation | HIGH |

Click **View Related Events** on the success-after-failures or privilege-change alert.

**Show:** the rule name, explanation, and the exact linked events.

**Say:**

> “Every alert is explainable: which rule fired, what threshold was crossed, and the exact events behind it. No black box.”

---

### Step 6 — Triage time saved (45 s)

Click **Triage** → select the demo case.

**Show:** auto-estimated human effort in minutes versus measured pipeline runtime in seconds, plus the speed-up percentage and the per-stage chart. Optionally click **Save Manual Baseline** to record an estimate.

**Say:**

> “The platform estimates the manual triage effort from the log volume, source count, and timestamp complexity, then compares it with our measured pipeline time. The point is not just speed — it is repeatable, auditable speed.”

If the judge challenges the estimate: the model is a transparent heuristic; the measured pipeline time is real runtime from the run.

---

### Step 7 — One-click report (45 s)

Click **Reports** → select the demo case → format **Executive Briefing & Forensic Chronology (PDF)** → click **Generate PDF Report** → click the download link.

Open the PDF and show the chronology, alert summary, and evidence manifest with hashes.

**Say:**

> “One click produces the forensic chronology, alert findings, and the evidence manifest with SHA-256 hashes. CSV and JSON exports are available for downstream tooling.”

---

### Step 8 — Optional timestamp edge case (60 s)

Click **Investigations** → **Load Scenario Dataset** on **Scenario 3: Multi-Source Linux Syslog & Clock Skew** → open it → **Timeline**.

**Show:** `timestamp_status` values such as `INFERRED_YEAR`, `CLOCK_SKEW_ADJUSTED`, and timezone-converted events.

**Say:**

> “Real logs omit years, use local offsets, and have skewed clocks. We reconcile them into UTC and flag the uncertainty instead of hiding it.”

---

### Step 9 — Close (20 s)

> “Vigilance turns fragmented logs into a defensible, time-ordered incident record — with proof of integrity and explainable detections.”

---

## 3. What to show if time is short (3-minute version)

1. Investigations → **Load Scenario Dataset** (Scenario 1)
2. Integrity → **Recalculate & Verify** → **MATCH**
3. Timeline → filter IP `192.168.100.5` → show the attack sequence
4. Analysis → **Run Threat Analysis** → **View Related Events**
5. Triage → show seconds vs minutes
6. Reports → generate PDF

Skip Scenario 3 and tamper if time is tight.

---

## 4. Terminal fallback — tamper proof without DEMO_MODE

Use this only if the demo buttons are not available.

```bash
# 1. Find a stored evidence file
find /home/rushikesh/A3-PS013-TC089/src/evidence_storage -type f | head

# 2. Back it up
cp <path-to-evidence-file> /tmp/evidence.bak

# 3. Change one byte
printf '\n2099-01-01T00:00:00Z tamper demo\n' >> <path-to-evidence-file>
```

Now click **Integrity** → **Recalculate & Verify** → red **MISMATCH**.

```bash
# 4. Restore
cp /tmp/evidence.bak <path-to-evidence-file>
```

Verify again → **MATCH**.

**Say:** “A single appended byte breaks the hash. That is the point of sealing evidence at acquisition.”

---

## 5. If something breaks

| Symptom | Fix |
|---|---|
| Blank page or API errors | Settings → **Reset to default**; check the backend terminal for a traceback |
| Port already in use | `lsof -i :8000` or `lsof -i :5173`, stop the old process, restart |
| Scenario load fails | Start the backend from `src/backend`; confirm `SAMPLE_DATA_PATH` points to `src/sample_data` |
| First request is slow | Refresh once; the first call warms caches |
| Integrity button does nothing | Confirm the backend was started with `DEMO_MODE=true`; the tamper buttons are hidden otherwise |
| Wrong/old data | Load a fresh scenario; do not delete the DB mid-demo |

---

## 6. After the demo

- Stop both servers (`Ctrl+C`).
- If you want a clean slate next time, repeat the clean-start commands in Section 1.
- Do not commit `src/backend/vigilance.db`, `src/evidence_storage/`, or `src/generated_reports/`.
