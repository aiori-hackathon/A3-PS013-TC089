# VIGILANCE — Deployed Site Judge Demo Guide

**URL:** https://vigilance-cz0a.onrender.com  
**Total time:** 6–8 minutes (plus waiting for the free-tier cold start)  
**Goal:** the same story as the local demo, run on the live deployment.

---

## 0. TL;DR click path

`Overview` → `Investigations` → **Load Scenario Dataset** (Scenario 1) → open case → `Integrity` → **Recalculate & Verify** → `Timeline` (filters) → `Analysis` → **Run Threat Analysis** → **View Related Events** → `Triage` → `Reports` → **Generate PDF Report** → open the PDF.

---

## 1. Before the judges arrive (15 minutes)

### 1.1 Confirm the deployment is current

Run these from any terminal (the first one may take up to 60 s if the instance is asleep):

```bash
curl -s https://vigilance-cz0a.onrender.com/health
curl -s https://vigilance-cz0a.onrender.com/api/demo/scenarios
curl -s https://vigilance-cz0a.onrender.com/openapi.json | grep -o 'triage/estimate'
```

Expected:

- `/health` returns a healthy response.
- `/api/demo/scenarios` returns the three built-in scenarios.
- `triage/estimate` appears in the OpenAPI output.

If any of these fail or are missing, the site is running an old build. In the Render dashboard open the service → **Manual Deploy** → **Deploy latest commit**. Do not debug this in front of judges.

### 1.2 Pre-warm the free instance

Render free instances sleep. Open the site 5 minutes before judging, then again 1 minute before, and click through Overview → Investigations → Triage.

**Say if asked:** “It is a free-tier instance; the first hit after idle takes a few seconds to wake.”

### 1.3 Open the demo pages once

Open each page once so the API routes and browser bundle are warm:

`Overview` → `Investigations` → `Integrity` → `Timeline` → `Analysis` → `Triage` → `Reports`.

### 1.4 Know the storage rule

Render’s free filesystem is **ephemeral**. Cases, evidence, and generated reports can disappear after a restart or redeploy.

**Rule:** load a fresh scenario during the demo. Do not promise that an earlier case will still be there.

### 1.5 Decide the integrity story

- If `DEMO_MODE=true` was deployed, the **Tamper (demo)** / **Restore (demo)** buttons are visible on the Integrity page.
- If not, the buttons are hidden. The tamper endpoints return HTTP 403 when demo mode is off, or HTTP 404 if the deployed build predates the demo controls. That is the safe default.

Check quickly:

```bash
curl -s https://vigilance-cz0a.onrender.com/api/demo/status
```

- `{"demo_mode":true}` → buttons available.
- `{"demo_mode":false}` → show **MATCH** only, and explain that remote tampering is intentionally impossible.
- `{"detail":"Not Found"}` (HTTP 404) → the deployed build does not include the demo controls. Show **MATCH** only; use the local guide for the tamper proof.

### 1.6 Have a fallback ready

Keep the local instance running in another tab (see `docs/DEMO_GUIDE_LOCAL.md`). If the site is down or slower than ~60 s, switch to local without apology: “Same build — let me show it locally.”

---

## 2. The demo, step by step

### Step 1 — Overview (30 s)

Open the site and click **Overview**.

**Show:** Active Cases, Evidence Baselines, Parsed Events, event-volume chart, severity distribution.

**Say:**

> “This is the live deployment of the same build: cases, sealed evidence, parsed events, and alert severity in one workspace.”

---

### Step 2 — Load an attack scenario (60–90 s)

Click **Investigations** → scroll to the scenarios → on **Scenario 1: SSH Brute Force & Privilege Escalation** click **Load Scenario Dataset**.

The free instance has roughly 0.1 CPU, so ingestion can take 10–30 seconds. The button shows a loading state; wait for the success toast. If the case list has not refreshed, switch pages and come back.

Open the case named `DEMO: Scenario 1: SSH Brute Force & Privilege Escalation`.

**Say while waiting:**

> “The loader creates a case, streams both artifacts to disk, seals each with SHA-256, parses the records, and runs the correlation rules.”

---

### Step 3 — Sealed evidence + integrity (60–90 s)

In the case detail, show the evidence files and their SHA-256 values.

Click **Integrity** → select the demo case → click **Recalculate & Verify** on `auth_log.csv`.

**Show:** **Baseline SHA-256 (Sealed at Ingestion)** and **Recalculated SHA-256 (Current Bitstream)** — identical, result **MATCH**.

**Say:**

> “The baseline was sealed at acquisition. Verification re-hashes the stored bytes now. Identical hashes mean the artifact is unchanged since seizure.”

**If demo mode is on (optional 30 s):**

1. Click **Tamper (demo)** → automatic verification → red **MISMATCH**.
2. Click **Restore (demo)** → automatic verification → **MATCH**.

**Say:**

> “This is a controlled tamper on the stored copy. The hashes diverge immediately, and the verification history and audit log record both the tamper and the restore.”

**If demo mode is off:**

> “On the hosted instance there is no remote filesystem access, by design. That is why the deployed site can only show the MATCH path. Locally I can show the real tamper, or the controlled demo control if enabled.”

Do not claim you tampered with the deployed site if the buttons are absent.

---

### Step 4 — Normalized timeline (60 s)

Click **Timeline** → confirm the demo case is selected.

Apply filters:

- Severity: **HIGH**, then **CRITICAL**
- Category: **AUTHENTICATION**
- IP: `192.168.100.5`
- Search: `sudo`

**Show:** UTC timestamps, severity badges, categories, and the timestamp status column.

**Say:**

> “Formats, timezones, and clocks are reconciled into one UTC timeline. Original values are retained and corrections are labelled, never silently rewritten.”

On the free instance the first timeline load may take a few seconds; use the wait to explain the normalization.

---

### Step 5 — Explainable detection (60–90 s)

Click **Analysis** → select the demo case → click **Run Threat Analysis**.

On the free CPU this can take 5–20 seconds. Wait for the alerts.

Expected alerts for Scenario 1:

| Rule | What it shows | Severity |
|---|---|---|
| Repeated Failed Logins | Sustained brute force from one IP | HIGH / CRITICAL |
| Successful Login After Failures | Brute force succeeded | CRITICAL |
| Multiple Accounts from One IP | Spraying across accounts | HIGH |
| Privilege Change | `sudo` root escalation | HIGH |

Click **View Related Events** on the success-after-failures or privilege-change alert.

**Show:** rule name, explanation, and the exact linked events.

**Say:**

> “Every alert is explainable: which rule fired, what threshold was crossed, and the exact events behind it.”

---

### Step 6 — Triage time saved (45 s)

Click **Triage** → select the demo case.

**Show:** automatic human-effort estimate in minutes versus measured pipeline runtime in seconds, the speed-up percentage, and the per-stage chart.

If the auto-estimate card is missing, the deployed build is stale — switch to local or narrate the numbers from the local instance.

**Say:**

> “The estimate is derived from log volume, source count, and timestamp complexity, then compared with the measured pipeline runtime. The value is repeatable, auditable speed.”

---

### Step 7 — One-click report (45–60 s)

Click **Reports** → select the demo case → format **Executive Briefing & Forensic Chronology (PDF)** → click **Generate PDF Report** → click the download link.

Open the PDF and show the chronology, alert summary, and evidence manifest with hashes.

**Say:**

> “One click produces the chronology, findings, and the evidence manifest with SHA-256 hashes. CSV and JSON are available for tooling.”

Download the report during the session. Ephemeral storage may remove it after a restart.

---

### Step 8 — Optional timestamp edge case (60 s)

Click **Investigations** → **Load Scenario Dataset** on **Scenario 3: Multi-Source Linux Syslog & Clock Skew** → open it → **Timeline**.

**Show:** `timestamp_status` values such as `INFERRED_YEAR`, `CLOCK_SKEW_ADJUSTED`, and timezone-converted events.

**Say:**

> “Real logs omit years, use local offsets, and have skewed clocks. We reconcile them and flag the uncertainty instead of hiding it.”

Skip this on the site if the instance is slow or time is tight.

---

### Step 9 — Close (20 s)

> “Vigilance turns fragmented logs into a defensible, time-ordered incident record — with proof of integrity and explainable detections.”

---

## 3. What to show if time is short (3-minute version)

1. Investigations → **Load Scenario Dataset** (Scenario 1)
2. Integrity → **Recalculate & Verify** → **MATCH**
3. Timeline → filter IP `192.168.100.5` → narration of the sequence
4. Analysis → **Run Threat Analysis** → **View Related Events**
5. Triage → seconds vs minutes
6. Reports → generate the PDF

Skip Scenario 3 and tamper.

---

## 4. Free-tier behaviour: narrate it, don’t fight it

| Behaviour | What to do |
|---|---|
| First request after idle takes 30–60 s | Pre-warm; say “the free instance is waking up” |
| Slow ingestion/analysis on ~0.1 CPU | Keep talking through the wait; the button already shows loading |
| Request times out | Wait 5 s, retry once; cached endpoints are faster on the second hit |
| Case or report disappears after restart | Load a fresh scenario; regenerate the report; explain ephemeral storage honestly |
| Blank page after deploy | Hard-refresh once; if still blank, use the local fallback |

---

## 5. Security notes to have ready

- **No remote tampering path:** the deployed app has no endpoint that lets a remote user modify stored evidence unless `DEMO_MODE=true` is explicitly enabled.
- **Demo mode is gated:** with `DEMO_MODE` unset or false, the tamper/restore endpoints return HTTP 403 and the UI hides the buttons.
- **Audit trail:** verifications and demo actions are written to the verification history and audit log.
- **Honest limitation:** a single SHA-256 proves the stored bytes are unchanged since acquisition; it does not prove the source was trustworthy before upload. Chain of custody and acquisition controls remain outside the tool.
- **Disable demo mode after judging:** set `DEMO_MODE=false` in Render → Environment → save → redeploy.

---

## 6. If the site is not ready

1. Do not redeploy in front of judges.
2. Switch to the local instance (`docs/DEMO_GUIDE_LOCAL.md`).
3. Say: “Same build and same flow; I’m running it locally to avoid free-tier cold-start delays.”

---

## 7. After the demo

- Turn off demo mode if it was enabled: Render → Environment → `DEMO_MODE=false` → save → redeploy.
- Download any report you want to keep; hosted storage is ephemeral.
- Optionally redeploy once more so the next visitor starts from a clean instance.
