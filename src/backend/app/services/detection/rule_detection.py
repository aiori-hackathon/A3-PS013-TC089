"""Rule-based detection engine for deterministic security patterns.

Rules are window-based and entity-based: every rule measures attacker
behaviour inside a bounded time window (burst rate, distinct accounts per
window, same-credential retry before success) instead of counting totals
across the whole investigation. This keeps genuine attack patterns detected
while treating normal distributed activity (a few scattered failures from
many internal hosts) as background noise.

Every finding carries a stable ``incident_key`` so that identical incidents
(e.g. the same burst observed repeatedly) are de-duplicated before alerts
are persisted.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.models import DetectionAlert, Event, generate_uuid


# ---------------------------------------------------------------------------
# Tunables (measured against the synthetic ground-truth dataset: planted
# brute-force bursts reach 18 failures / 15 min on a single account, while
# benign internal hosts peak at 4 failures / 15 min spread over 4-5 accounts
# across ~12 hours).
# ---------------------------------------------------------------------------
SSH_BRUTE_FORCE_WINDOW = timedelta(minutes=15)
SSH_BRUTE_FORCE_BURST = 8          # max failures in any window (planted=18, benign max=4)
SUCCESS_AFTER_FAILURES_WINDOW = timedelta(minutes=15)
SUCCESS_AFTER_FAILURES_MIN = 5     # same-username failures before the success
SPRAY_WINDOW = timedelta(minutes=15)
SPRAY_MIN_ACCOUNTS = 4             # distinct usernames inside one window
SPRAY_MIN_FAILURES = 5             # total failures inside the same window
UNUSUAL_AUTH_WINDOW = timedelta(hours=1)
UNUSUAL_AUTH_THRESHOLD = 15        # auth events per hour per (username, source IP)
UNUSUAL_AUTH_INTERNAL_MULTIPLIER = 3.5  # higher threshold for internal IPs
INCIDENT_DEDUP_WINDOW = timedelta(minutes=30)

SUSPICIOUS_PATHS = {
    ".env", "/etc/passwd", "/etc/shadow", "/admin", "/wp-admin",
    "/phpmyadmin", "/admin.php", "/config.php", "/.git",
    "/backup.sql", "/dump.sql", "/wp-config.php", "/.htaccess",
    "/etc/hosts", "/etc/sudoers", "/proc/self/environ",
}
CRITICAL_PATHS = {"/etc/passwd", "/etc/shadow", "/.git", "/.env", "/etc/sudoers"}

INTERNAL_IP_PREFIXES = (
    "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
    "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.",
    "172.31.", "127.0.0.1", "::1", "fe80::", "fc00:", "fd00:",
)

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
WEB_EVENT_TYPES = {
    "http_request", "apache_access_denied", "apache_error", "apache_client_error",
    "apache_warning", "apache_missing_resource",
}
AUTH_FAILURE_TYPES = {"sshd_failed_password", "sshd_invalid_user", "auth_failure", "authentication_failure"}
AUTH_SUCCESS_TYPES = {"sshd_login_success", "session_opened", "auth_success", "authentication_success"}
CROSS_SOURCE_WINDOW = timedelta(hours=4)
CROSS_SOURCE_MIN_FAMILIES = 3
CROSS_SOURCE_MIN_SYSTEMS = 2
BENIGN_ADMIN_PATHS = {"/admin", "/admin/", "/admin/login", "/wp-admin", "/wp-admin/", "/wp-login.php"}


def _event_extra(event: Event) -> Dict[str, Any]:
    if not event.extra_fields:
        return {}
    try:
        value = json.loads(event.extra_fields)
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _event_path(event: Event) -> str:
    extra = _event_extra(event)
    return str(extra.get("path") or "")


def _event_status(event: Event) -> Optional[int]:
    extra = _event_extra(event)
    value = extra.get("status")
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _event_family(event: Event) -> Optional[str]:
    event_type = (event.event_type or "").lower()
    category = (event.event_category or "").upper()
    description = (event.description or "").lower()
    if event_type in AUTH_FAILURE_TYPES or category in {"LOGIN_FAILURE", "AUTHENTICATION_FAILURE"}:
        return "authentication_failure"
    if event_type in AUTH_SUCCESS_TYPES or category == "LOGIN_SUCCESS":
        return "authentication_success"
    if event_type in WEB_EVENT_TYPES or category in {
        "HTTP_REQUEST", "WEB_RECONNAISSANCE", "SUSPICIOUS_REQUEST", "CONFIGURATION_ACCESS", "ACCESS_DENIED",
    }:
        return "web"
    if "dns" in event_type or "dns" in description or category in {"DNS", "DNS_QUERY", "DNS_LOOKUP"}:
        return "dns"
    if category in {"NETWORK_CONNECTION", "FIREWALL", "NETWORK_RELATED"} or any(
        term in event_type for term in ("firewall", "block", "port", "connection", "netflow")
    ):
        return "network"
    if category in {"APPLICATION_ERROR", "PRIVILEGE_CHANGE", "PRIVILEGE_RELATED", "ACCOUNT_CHANGE"}:
        return "application"
    return None


# Authentication events can carry either the canonical normalizer category
# (LOGIN_FAILURE / LOGIN_SUCCESS) or the hybrid ML category (AUTHENTICATION_FAILURE /
# AUTHENTICATION_SUCCESS) because the ingestor records the ML category when its
# confidence is high. Both vocabularies are treated as equivalent so detection is
# robust regardless of which category was persisted. Raw fields are never changed.
AUTH_FAILURE_CATEGORIES = {"LOGIN_FAILURE", "AUTHENTICATION_FAILURE"}
AUTH_SUCCESS_CATEGORIES = {"LOGIN_SUCCESS", "AUTHENTICATION_SUCCESS"}
LEGACY_AUTH_FAILURE_TYPES = {"sshd_failed_password", "sshd_invalid_user"}
LEGACY_AUTH_SUCCESS_TYPES = {"sshd_login_success", "session_opened"}


def _is_internal_ip(ip: Optional[str]) -> bool:
    if not ip:
        return False
    return any(ip.startswith(prefix) for prefix in INTERNAL_IP_PREFIXES)


def _is_auth_failure(event: Event) -> bool:
    """True for a failed authentication attempt.

    Matches the canonical normalized category first, then falls back to the
    legacy SSH event_type tokens so older data keeps working. The raw event_type
    and raw_record are never modified.
    """
    if event.event_category in AUTH_FAILURE_CATEGORIES:
        return True
    return (event.event_type or "").lower() in LEGACY_AUTH_FAILURE_TYPES


def _is_auth_success(event: Event) -> bool:
    """True for a successful authentication event (canonical category or legacy token)."""
    if event.event_category in AUTH_SUCCESS_CATEGORIES:
        return True
    return (event.event_type or "").lower() in LEGACY_AUTH_SUCCESS_TYPES


def _is_auth_event(event: Event) -> bool:
    return _is_auth_failure(event) or _is_auth_success(event)


def _bounded(values: Set, limit: int) -> List:
    return sorted(str(item) for item in values if item)[:limit]


def _max_severity(severities: List[str]) -> str:
    if not severities:
        return "INFO"
    return max(severities, key=lambda s: SEVERITY_ORDER.get(s, 0))


def _event_time(event: Event) -> Optional[datetime]:
    ts = event.normalized_timestamp
    if ts is None:
        return None
    if ts.tzinfo is None:
        return ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def _sorted_times(events: Sequence[Event]) -> List[datetime]:
    return sorted(t for t in (_event_time(e) for e in events) if t is not None)


def _max_in_window(times: Sequence[datetime], window: timedelta) -> int:
    """Sliding-window count: the maximum number of timestamps inside any
    single ``window`` span. O(n) two-pointer sweep."""
    if not times:
        return 0
    best = 0
    left = 0
    for right, t_end in enumerate(times):
        while times[right] - times[left] > window:
            left += 1
        best = max(best, right - left + 1)
    return best


def _max_accounts_in_window(
    pairs: Sequence[Tuple[datetime, str]], window: timedelta
) -> Tuple[int, int]:
    """Sliding-window scan over (time, username) pairs.

    Returns (max distinct usernames in any window, max attempts in any window).
    """
    if not pairs:
        return 0, 0
    pairs = sorted(pairs)
    best_users = 0
    best_attempts = 0
    left = 0
    for right in range(len(pairs)):
        while pairs[right][0] - pairs[left][0] > window:
            left += 1
        window_users = {u for (_, u) in pairs[left:right + 1]}
        best_users = max(best_users, len(window_users))
        best_attempts = max(best_attempts, right - left + 1)
    return best_users, best_attempts


def _incident_key(rule: str, ip: Optional[str], username: Optional[str], when: Optional[datetime]) -> str:
    """Stable per-incident identity: rule + actors + half-hour bucket."""
    bucket = ""
    if when is not None:
        bucket = when.strftime("%Y%m%d%H") + ("M" if when.minute < 30 else "S")
    return f"{rule}|{ip or '-'}|{username or '-'}|{bucket}"


def _finalize_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Attach confidence, evidence quality and severity rationale to a rule finding."""
    event_ids = list(dict.fromkeys(str(item) for item in finding.get("event_ids", []) if item))
    sources = sorted({str(item) for item in finding.get("source_systems", []) if item})
    categories = sorted({str(item) for item in finding.get("categories", []) if item})
    timestamp_values: List[datetime] = []
    for value in finding.get("timestamps", []):
        if isinstance(value, datetime):
            timestamp_values.append(value)
            continue
        try:
            timestamp_values.append(datetime.fromisoformat(str(value)))
        except (TypeError, ValueError):
            continue
    duration_seconds = finding.get("duration_seconds")
    if duration_seconds is None and len(timestamp_values) >= 2:
        duration_seconds = round(
            (max(timestamp_values) - min(timestamp_values)).total_seconds(), 2
        )
    severity = finding.get("severity", "INFO")
    base_confidence = {"INFO": 0.25, "LOW": 0.45, "MEDIUM": 0.65, "HIGH": 0.80, "CRITICAL": 0.90}.get(severity, 0.50)
    confidence = base_confidence
    if len(event_ids) >= 4:
        confidence += 0.05
    if len(sources) >= 2:
        confidence += 0.05
    if len(categories) >= 2:
        confidence += 0.05
    finding["event_ids"] = event_ids
    finding["anomalous_event_ids"] = []
    finding["supporting_event_ids"] = event_ids
    finding["event_count"] = len(event_ids)
    finding["supporting_event_count"] = len(event_ids)
    finding["source_count"] = len(sources)
    finding["source_systems"] = sources
    finding["categories"] = categories
    finding["duration_seconds"] = round(float(duration_seconds or 0.0), 2)
    finding["timestamps"] = [value.isoformat() for value in timestamp_values]
    finding["confidence"] = round(min(confidence, 0.99), 4)
    if len(event_ids) >= 4 and len(sources) >= 2 and len(categories) >= 2 and finding["duration_seconds"] > 0:
        finding["evidence_quality"] = "HIGH"
    elif len(event_ids) >= 3 and (len(sources) >= 2 or len(categories) >= 2):
        finding["evidence_quality"] = "MODERATE"
    else:
        finding["evidence_quality"] = "LIMITED"
    finding["severity_explanation"] = (
        f"Severity {severity} follows the {finding.get('rule_name', 'rule')} detection condition; "
        f"evidence covers {len(event_ids)} event(s), {len(sources)} source system(s), "
        f"{len(categories)} event category/categories over {finding['duration_seconds']:.0f}s. "
        "Rule output is an investigative indicator, not confirmed malicious activity."
    )
    return finding


def _dedupe_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Merge findings that describe the same incident.

    Keeps the highest-severity copy, unions event IDs, IPs, and usernames so
    no evidence is lost, and records how many raw hits were merged.
    """
    merged: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    for finding in findings:
        key = finding.get("incident_key") or finding["rule_name"]
        if key not in merged:
            merged[key] = finding
            order.append(key)
            continue
        existing = merged[key]
        if SEVERITY_ORDER.get(finding["severity"], 0) > SEVERITY_ORDER.get(existing["severity"], 0):
            existing["severity"] = finding["severity"]
        existing_events = set(existing["event_ids"])
        for eid in finding["event_ids"]:
            if eid not in existing_events:
                existing_events.add(eid)
                existing["event_ids"].append(eid)
        existing["ip_addresses"] = sorted(set(existing["ip_addresses"]) | set(finding["ip_addresses"]))
        existing["usernames"] = sorted(set(existing["usernames"]) | set(finding["usernames"]))
        existing["source_systems"] = sorted(
            set(existing.get("source_systems", [])) | set(finding.get("source_systems", []))
        )
        existing["categories"] = sorted(
            set(existing.get("categories", [])) | set(finding.get("categories", []))
        )
        existing["timestamps"] = sorted(
            set(existing.get("timestamps", [])) | set(finding.get("timestamps", []))
        )
        existing["merged_hits"] = existing.get("merged_hits", 1) + 1
    result = []
    for key in order:
        finding = merged[key]
        if finding.get("merged_hits", 1) > 1:
            finding["explanation"] += (
                f" (merged {finding['merged_hits']} repeated detections of the same incident "
                f"within the de-duplication window)"
            )
        result.append(_finalize_finding(finding))
    return result


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def detect_ssh_brute_force(events: List[Event]) -> List[Dict[str, Any]]:
    """Repeated SSH failures from one IP bursting inside a short window.

    Measures the burst rate (max failures in any 15-minute sliding window)
    rather than the total over the investigation, so a host with a few
    scattered failures across a whole day is not flagged.
    """
    findings: List[Dict[str, Any]] = []
    failures = [
        e for e in events
        if _is_auth_failure(e) and e.source_ip
    ]
    by_ip: Dict[str, List[Event]] = defaultdict(list)
    for e in failures:
        by_ip[e.source_ip].append(e)

    for ip, ip_events in by_ip.items():
        pairs = sorted(
            (t, e.username) for e in ip_events
            if (t := _event_time(e)) is not None
        )
        times = [t for t, _ in pairs]
        burst = _max_in_window(times, SSH_BRUTE_FORCE_WINDOW)
        if burst < SSH_BRUTE_FORCE_BURST:
            continue

        # Anchor the finding on the densest window so the reported evidence
        # is the actual burst, not unrelated earlier failures.
        anchor_index = 0
        for i in range(len(times)):
            window_events = [t for t in times[i:] if t - times[i] <= SSH_BRUTE_FORCE_WINDOW]
            if len(window_events) == burst:
                anchor_index = i
                break
        anchor_time = times[anchor_index]
        window_end = anchor_time + SSH_BRUTE_FORCE_WINDOW
        in_window = [
            e for e in ip_events
            if (t := _event_time(e)) is not None and anchor_time <= t <= window_end
        ]
        usernames = {e.username for e in in_window if e.username}
        internal = _is_internal_ip(ip)
        findings.append({
            "rule_name": "SSH_BRUTE_FORCE",
            "severity": "HIGH" if not internal else "MEDIUM",
            "explanation": (
                f"{burst} failed SSH authentications from {ip} inside "
                f"{int(SSH_BRUTE_FORCE_WINDOW.total_seconds() / 60)} minutes"
                + (f" targeting {len(usernames)} account(s)" if usernames else "")
                + ("." if not internal else ". Source IP is internal; review for authorised testing or a misconfigured service.")
            ),
            "event_ids": [e.id for e in in_window],
            "ip_addresses": [ip],
            "usernames": sorted(usernames),
            "alert_type": "RULE_SSH_BRUTE_FORCE",
            "incident_key": _incident_key("SSH_BRUTE_FORCE", ip, None, anchor_time),
            "source_systems": sorted({e.source_system for e in in_window if e.source_system}),
            "categories": sorted({e.event_category for e in in_window if e.event_category}),
            "timestamps": sorted(t for e in in_window if (t := _event_time(e)) is not None),
        })
    return [_finalize_finding(finding) for finding in findings]


def detect_success_after_failures(events: List[Event]) -> List[Dict[str, Any]]:
    """Successful login that immediately follows repeated failures for the
    SAME username from the SAME source IP.

    Requiring the failures to target the account that then succeeded is what
    distinguishes a compromised credential from unrelated background failures
    on the same host. Findings are keyed by (IP, username, half-hour bucket)
    so one incident never produces multiple copies.
    """
    findings: List[Dict[str, Any]] = []
    ssh_events = [
        e for e in events
        if _is_auth_event(e) and e.source_ip
    ]
    by_ip: Dict[str, List[Event]] = defaultdict(list)
    for e in ssh_events:
        by_ip[e.source_ip].append(e)

    for ip, ip_events in by_ip.items():
        failures = sorted(
            (t, e.username) for e in ip_events
            if not _is_auth_success(e) and (t := _event_time(e)) is not None
        )
        successes = [
            (t, e) for e in ip_events
            if _is_auth_success(e) and (t := _event_time(e)) is not None
        ]
        successes.sort(key=lambda pair: pair[0])

        for success_time, success_event in successes:
            target_user = success_event.username
            prior = [
                (t, u) for t, u in failures
                if u == target_user and success_time - SUCCESS_AFTER_FAILURES_WINDOW <= t < success_time
            ]
            if len(prior) < SUCCESS_AFTER_FAILURES_MIN:
                continue
            internal = _is_internal_ip(ip)
            severity = "MEDIUM" if internal else "CRITICAL"
            caveat = (
                " Source IP is internal: consistent with a user retrying a forgotten password; "
                "corroborate with the account owner before treating as compromise."
                if internal else ""
            )
            related = [success_event]
            # Map (time, username) back to events for evidence
            fail_lookup: Dict[Tuple[datetime, Optional[str]], List[Event]] = defaultdict(list)
            for e in ip_events:
                if not _is_auth_success(e):
                    t = _event_time(e)
                    if t is not None:
                        fail_lookup[(t, e.username)].append(e)
            for t, u in prior:
                related.extend(fail_lookup.get((t, u), []))
            related_ids = []
            seen_ids: Set[str] = set()
            for e in sorted(related, key=lambda ev: (_event_time(ev) or success_time, ev.id)):
                if e.id not in seen_ids:
                    seen_ids.add(e.id)
                    related_ids.append(e.id)
            findings.append({
                "rule_name": "SSH_SUCCESS_AFTER_FAILURES",
                "severity": severity,
                "explanation": (
                    f"Successful SSH login for '{target_user}' from {ip} after "
                    f"{len(prior)} failed attempts against the same account within "
                    f"{int(SUCCESS_AFTER_FAILURES_WINDOW.total_seconds() / 60)} minutes."
                    + caveat
                ),
                "event_ids": related_ids,
                "ip_addresses": [ip],
                "usernames": sorted({u for _, u in prior} | {target_user} if target_user else {u for _, u in prior}),
                "alert_type": "RULE_SSH_SUCCESS_AFTER_FAILURES",
                "incident_key": _incident_key("SSH_SUCCESS_AFTER_FAILURES", ip, target_user, success_time),
                "source_systems": sorted({e.source_system for e in related if e.source_system}),
                "categories": sorted({e.event_category for e in related if e.event_category}),
                "timestamps": sorted(t for e in related if (t := _event_time(e)) is not None),
            })
    return [_finalize_finding(finding) for finding in findings]


def detect_multi_account_targeting(events: List[Event]) -> List[Dict[str, Any]]:
    """Password-spray signature: many distinct usernames attempted by one IP
    inside a single short window.

    Counting distinct usernames across the whole investigation would flag any
    busy internal host; the spray signature requires both account diversity
    and repeated attempts concentrated in time.
    """
    findings: List[Dict[str, Any]] = []
    failures = [
        e for e in events
        if _is_auth_failure(e) and e.source_ip and e.username
    ]
    by_ip: Dict[str, List[Event]] = defaultdict(list)
    for e in failures:
        by_ip[e.source_ip].append(e)

    for ip, ip_events in by_ip.items():
        pairs = sorted(
            (t, e.username) for e in ip_events
            if (t := _event_time(e)) is not None
        )
        max_users, max_attempts = _max_accounts_in_window(pairs, SPRAY_WINDOW)
        if max_users < SPRAY_MIN_ACCOUNTS or max_attempts < SPRAY_MIN_FAILURES:
            continue

        # Anchor on the densest window for evidence.
        anchor = 0
        for i in range(len(pairs)):
            w_end = pairs[i][0] + SPRAY_WINDOW
            w_pairs = [(t, u) for t, u in pairs[i:] if t <= w_end]
            w_users = {u for _, u in w_pairs}
            if len(w_users) == max_users and len(w_pairs) >= max_attempts:
                anchor = i
                break
        anchor_time = pairs[anchor][0]
        window_end = anchor_time + SPRAY_WINDOW
        in_window = [
            e for e in ip_events
            if (t := _event_time(e)) is not None and anchor_time <= t <= window_end
        ]
        usernames = {e.username for e in in_window if e.username}
        internal = _is_internal_ip(ip)
        findings.append({
            "rule_name": "MULTI_ACCOUNT_TARGETING",
            "severity": "HIGH" if not internal else "MEDIUM",
            "explanation": (
                f"Password-spray pattern from {ip}: {len(usernames)} distinct accounts "
                f"attempted with {len(in_window)} failures inside "
                f"{int(SPRAY_WINDOW.total_seconds() / 60)} minutes"
                + ("." if not internal else ". Source IP is internal; verify against Change-management or scan schedules.")
            ),
            "event_ids": [e.id for e in in_window],
            "ip_addresses": [ip],
            "usernames": sorted(usernames),
            "alert_type": "RULE_MULTI_ACCOUNT_TARGETING",
            "incident_key": _incident_key("MULTI_ACCOUNT_TARGETING", ip, None, anchor_time),
            "source_systems": sorted({e.source_system for e in in_window if e.source_system}),
            "categories": sorted({e.event_category for e in in_window if e.event_category}),
            "timestamps": sorted(t for e in in_window if (t := _event_time(e)) is not None),
        })
    return [_finalize_finding(finding) for finding in findings]


def detect_suspicious_web_paths(events: List[Event]) -> List[Dict[str, Any]]:
    """Sensitive path requests, grouped per source IP and corroborated by context.

    A lone 404 or a small set of ordinary admin-page hits is treated as benign
    background. Findings need critical-path access, repeated sensitive paths,
    denied/error responses, or multiple corroborating missing-resource records.
    """
    findings: List[Dict[str, Any]] = []
    web_events = [e for e in events if e.event_type in WEB_EVENT_TYPES and e.source_ip]
    if not web_events:
        return findings

    by_ip: Dict[str, List[Tuple[Event, List[str]]]] = defaultdict(list)
    for event in web_events:
        haystack = f"{_event_path(event)} {event.description or ''}".lower()
        matched = sorted(path for path in SUSPICIOUS_PATHS if path in haystack)
        if matched:
            by_ip[event.source_ip].append((event, matched))

    for ip, hits in by_ip.items():
        primary = [
            (event, matched) for event, matched in hits
            if event.event_type != "apache_missing_resource" and _event_status(event) != 404
        ]
        missing = [
            (event, matched) for event, matched in hits
            if event.event_type == "apache_missing_resource" or _event_status(event) == 404
        ]
        if not primary:
            all_paths: Set[str] = set()
            for _, matched in missing:
                all_paths.update(matched)
            critical_only = sorted(all_paths & CRITICAL_PATHS)
            if len(missing) < 3 or len(all_paths) < 2:
                continue
            if not critical_only and len(missing) < 4:
                continue
        else:
            all_paths = set()
            for _, matched in primary + missing:
                all_paths.update(matched)
            critical_only = sorted(all_paths & CRITICAL_PATHS)
            statuses = {_event_status(event) for event, _ in primary if _event_status(event) is not None}
            admin_only = bool(all_paths) and all(path in BENIGN_ADMIN_PATHS for path in all_paths)
            if admin_only and not critical_only and 401 not in statuses and len(all_paths) < 3 and len(primary) < 3:
                continue
            if not critical_only and len(primary) < 2 and len(all_paths) < 3:
                continue

        events_sorted = sorted(
            primary + missing,
            key=lambda pair: (pair[0] and _event_time(pair[0])) or datetime.min.replace(tzinfo=timezone.utc),
        )
        sorted_events = [event for event, _ in events_sorted]
        critical = sorted(all_paths & CRITICAL_PATHS)
        statuses = {_event_status(event) for event in sorted_events if _event_status(event) is not None}
        first = _event_time(sorted_events[0])
        last = _event_time(sorted_events[-1])
        span = (last - first).total_seconds() if first and last else 0.0
        severity = "HIGH" if critical or any(status >= 500 for status in statuses) else "MEDIUM"
        evidence_note = (
            f"{len(primary)} corroborated sensitive-path event(s)"
            + (f" and {len(missing)} missing-resource event(s)" if missing else "")
        )
        admin_note = " Paths are ordinary admin pages; verify authorised access." if all(
            path in BENIGN_ADMIN_PATHS for path in all_paths
        ) else ""
        findings.append({
            "rule_name": "SUSPICIOUS_WEB_PATH",
            "severity": severity,
            "explanation": (
                f"{evidence_note} from {ip} to sensitive paths "
                f"({', '.join(sorted(all_paths))}) over {span / 60:.0f} minutes. "
                + ("Includes high-value system files." if critical else "")
                + admin_note + " Verify whether these requests were authorised."
            ).strip(),
            "event_ids": list(dict.fromkeys(event.id for event in sorted_events)),
            "ip_addresses": [ip],
            "usernames": sorted({event.username for event in sorted_events if event.username}),
            "alert_type": "RULE_SUSPICIOUS_WEB_PATH",
            "incident_key": _incident_key("SUSPICIOUS_WEB_PATH", ip, None, first),
            "source_systems": sorted({event.source_system for event in sorted_events if event.source_system}),
            "categories": sorted({event.event_category for event in sorted_events if event.event_category}),
            "timestamps": sorted(t for event in sorted_events if (t := _event_time(event)) is not None),
        })
    return [_finalize_finding(finding) for finding in findings]


def detect_unusual_auth_patterns(events: List[Event]) -> List[Dict[str, Any]]:
    """Abnormal authentication volume concentrated on one (username, IP) pair
    inside a single hour.

    Grouping per source IP as well as per username prevents normal activity
    from one account spread across many internal hosts from being read as an
    attack on the account. Internal IPs use a higher threshold multiplier
    to avoid flagging legitimate service accounts.
    """
    findings: List[Dict[str, Any]] = []
    auth_events = [
        e for e in events
        if _is_auth_event(e) and e.username and e.source_ip
    ]
    pair_bucket: Dict[Tuple[str, str, str], List[Event]] = defaultdict(list)
    for e in auth_events:
        t = _event_time(e)
        if t is None:
            continue
        bucket = t.replace(minute=0, second=0, microsecond=0)
        pair_bucket[(e.username, e.source_ip, bucket.isoformat())].append(e)

    seen_pairs: Set[Tuple[str, str]] = set()
    for (username, ip, bucket_iso), bucket_events in sorted(
        pair_bucket.items(), key=lambda item: -len(item[1])
    ):
        threshold = UNUSUAL_AUTH_THRESHOLD
        if _is_internal_ip(ip):
            threshold = int(UNUSUAL_AUTH_THRESHOLD * UNUSUAL_AUTH_INTERNAL_MULTIPLIER)
        else:
            threshold = UNUSUAL_AUTH_THRESHOLD
        if len(bucket_events) < threshold:
            continue
        dedup_pair = (username, ip)
        if dedup_pair in seen_pairs:
            continue  # one finding per username/IP pair per run
        seen_pairs.add(dedup_pair)
        internal = _is_internal_ip(ip)
        failures = sum(1 for e in bucket_events if e.event_type != "sshd_login_success")
        findings.append({
            "rule_name": "UNUSUAL_AUTH_VOLUME",
            "severity": "HIGH" if not internal else "MEDIUM",
            "explanation": (
                f"{len(bucket_events)} authentication events for '{username}' from {ip} "
                f"within one hour ({failures} failed). "
                + ("Source IP is internal; check for scripted jobs or a stuck credential." if internal else "")
            ).strip(),
            "event_ids": [e.id for e in bucket_events],
            "ip_addresses": [ip],
            "usernames": [username],
            "alert_type": "RULE_UNUSUAL_AUTH_PATTERN",
            "incident_key": _incident_key(
                "UNUSUAL_AUTH_VOLUME", ip, username,
                datetime.fromisoformat(bucket_iso),
            ),
            "source_systems": sorted({e.source_system for e in bucket_events if e.source_system}),
            "categories": sorted({e.event_category for e in bucket_events if e.event_category}),
            "timestamps": sorted(t for e in bucket_events if (t := _event_time(e)) is not None),
        })
    return [_finalize_finding(finding) for finding in findings]


def detect_cross_server_activity(events: List[Event]) -> List[Dict[str, Any]]:
    """External IP triggering security-relevant events across multiple systems
    within a bounded window (possible lateral movement)."""
    findings: List[Dict[str, Any]] = []
    security_events = [
        e for e in events
        if e.event_category in (
            "LOGIN_FAILURE", "AUTHENTICATION_FAILURE", "PRIVILEGE_RELATED", "PRIVILEGE_CHANGE",
            "SUSPICIOUS_REQUEST", "WEB_RECONNAISSANCE", "CONFIGURATION_ACCESS", "ACCESS_DENIED",
        )
        and e.source_ip and e.source_system
        and not _is_internal_ip(e.source_ip)
    ]
    by_ip: Dict[str, List[Event]] = defaultdict(list)
    for e in security_events:
        by_ip[e.source_ip].append(e)

    for ip, ip_events in by_ip.items():
        pairs = sorted(
            (t, e.source_system) for e in ip_events
            if (t := _event_time(e)) is not None
        )
        systems_in_window: Dict[int, Set[str]] = {}
        best: Tuple[int, int, int] = (0, 0, 0)  # systems, count, anchor
        for i in range(len(pairs)):
            w_end = pairs[i][0] + timedelta(hours=4)
            w = [(t, s) for t, s in pairs[i:] if t <= w_end]
            n_systems = len({s for _, s in w})
            if n_systems > best[0]:
                best = (n_systems, len(w), i)
        n_systems, _, anchor = best
        if n_systems < 3:
            continue
        anchor_time = pairs[anchor][0]
        window_end = anchor_time + timedelta(hours=4)
        in_window = [
            e for e in ip_events
            if (t := _event_time(e)) is not None and anchor_time <= t <= window_end
        ]
        systems = sorted({e.source_system for e in in_window if e.source_system})
        findings.append({
            "rule_name": "CROSS_SERVER_ACTIVITY",
            "severity": "HIGH",
            "explanation": (
                f"External IP {ip} triggered security events across {len(systems)} "
                f"systems ({', '.join(systems)}) within a 4-hour window. Possible lateral movement."
            ),
            "event_ids": [e.id for e in in_window],
            "ip_addresses": [ip],
            "usernames": sorted({e.username for e in in_window if e.username}),
            "alert_type": "RULE_CROSS_SERVER_ACTIVITY",
            "incident_key": _incident_key("CROSS_SERVER_ACTIVITY", ip, None, anchor_time),
            "source_systems": systems,
            "categories": sorted({e.event_category for e in in_window if e.event_category}),
            "timestamps": sorted(t for e in in_window if (t := _event_time(e)) is not None),
        })
    return [_finalize_finding(finding) for finding in findings]


def detect_auth_web_combinations(events: List[Event]) -> List[Dict[str, Any]]:
    """Same external IP performing SSH failures AND sensitive web requests
    inside a bounded window (credential testing followed by web exploitation)."""
    findings: List[Dict[str, Any]] = []
    auth_failures = [
        e for e in events
        if _is_auth_failure(e) and e.source_ip
        and not _is_internal_ip(e.source_ip)
    ]
    web_recon = [
        e for e in events
        if e.event_category in ("WEB_RECONNAISSANCE", "SUSPICIOUS_REQUEST", "CONFIGURATION_ACCESS")
        and e.source_ip and not _is_internal_ip(e.source_ip)
    ]
    if not auth_failures or not web_recon:
        return findings

    window = timedelta(hours=2)
    auth_by_ip: Dict[str, List[Event]] = defaultdict(list)
    web_by_ip: Dict[str, List[Event]] = defaultdict(list)
    for e in auth_failures:
        auth_by_ip[e.source_ip].append(e)
    for e in web_recon:
        web_by_ip[e.source_ip].append(e)

    for ip in set(auth_by_ip) & set(web_by_ip):
        auth_pairs = [(t, e) for e in auth_by_ip[ip] if (t := _event_time(e)) is not None]
        web_pairs = [(t, e) for e in web_by_ip[ip] if (t := _event_time(e)) is not None]
        if not auth_pairs or not web_pairs:
            continue
        overlaps = [
            (abs((auth_time - web_time).total_seconds()), min(auth_time, web_time))
            for auth_time, _ in auth_pairs
            for web_time, _ in web_pairs
        ]
        overlaps = [item for item in overlaps if item[0] <= window.total_seconds()]
        if not overlaps:
            continue
        anchor_time = min(overlaps)[1]
        window_start = anchor_time - window
        window_end = anchor_time + window
        auth_in = [e for t, e in auth_pairs if window_start <= t <= window_end]
        web_in = [e for t, e in web_pairs if window_start <= t <= window_end]
        related = auth_in + web_in
        findings.append({
            "rule_name": "AUTH_WEB_COMBINATION",
            "severity": "HIGH",
            "explanation": (
                f"External IP {ip} performed both SSH authentication failures "
                f"({len(auth_in)} events) and suspicious web requests ({len(web_in)} events) "
                f"within {int(window.total_seconds() / 3600)} hours of the closest matched pair. "
                "Credential testing followed by web exploitation is one possible explanation; "
                "verify against authorised testing activity."
            ),
            "event_ids": list(dict.fromkeys(e.id for e in related)),
            "ip_addresses": [ip],
            "usernames": sorted({e.username for e in related if e.username}),
            "alert_type": "RULE_AUTH_WEB_COMBINATION",
            "incident_key": _incident_key("AUTH_WEB_COMBINATION", ip, None, anchor_time),
            "source_systems": sorted({e.source_system for e in related if e.source_system}),
            "categories": sorted({e.event_category for e in related if e.event_category}),
            "timestamps": sorted(t for t, _ in auth_pairs + web_pairs if window_start <= t <= window_end),
        })
    return [_finalize_finding(finding) for finding in findings]


def detect_cross_source_correlation(events: List[Event]) -> List[Dict[str, Any]]:
    """Correlate auth, web, network/DNS and application evidence by source IP.

    Requires multiple distinct event families and source systems inside one
    bounded window, so a single log source or ordinary admin-page access is not
    enough to create a cross-source alert.
    """
    findings: List[Dict[str, Any]] = []
    candidates: Dict[str, List[Tuple[datetime, Event, str]]] = defaultdict(list)
    for event in events:
        if not event.source_ip or _is_internal_ip(event.source_ip):
            continue
        family = _event_family(event)
        time = _event_time(event)
        if family and time:
            candidates[event.source_ip].append((time, event, family))

    for ip, pairs in candidates.items():
        pairs.sort(key=lambda item: item[0])
        best: Optional[Tuple[int, int, int, datetime]] = None
        for index in range(len(pairs)):
            end = pairs[index][0] + CROSS_SOURCE_WINDOW
            window_pairs = [item for item in pairs[index:] if item[0] <= end]
            families = {item[2] for item in window_pairs}
            systems = {item[1].source_system for item in window_pairs if item[1].source_system}
            score = (len(families), len(systems), len(window_pairs), pairs[index][0])
            if best is None or score[:3] > best[:3]:
                best = score
        if best is None or best[0] < CROSS_SOURCE_MIN_FAMILIES or best[1] < CROSS_SOURCE_MIN_SYSTEMS:
            continue

        anchor_time = best[3]
        window_end = anchor_time + CROSS_SOURCE_WINDOW
        in_window = [item for item in pairs if anchor_time <= item[0] <= window_end]
        families = sorted({item[2] for item in in_window})
        systems = sorted({item[1].source_system for item in in_window if item[1].source_system})
        related = [item[1] for item in in_window]
        if len(families) < CROSS_SOURCE_MIN_FAMILIES or len(systems) < CROSS_SOURCE_MIN_SYSTEMS:
            continue
        web_paths = {path for path in (_event_path(event) for event in related) if path}
        admin_only = bool(web_paths) and all(path in BENIGN_ADMIN_PATHS for path in web_paths)
        substantive_families = set(families) - {"web", "authentication_success"}
        if admin_only and not substantive_families:
            continue
        severity = "HIGH" if len(families) >= 4 or "authentication_failure" in families else "MEDIUM"
        findings.append({
            "rule_name": "CROSS_SOURCE_CORRELATION",
            "severity": severity,
            "explanation": (
                f"External IP {ip} produced correlated {', '.join(families)} activity across "
                f"{len(systems)} source system(s) within {int(CROSS_SOURCE_WINDOW.total_seconds() / 3600)} hours. "
                "This is a multi-source correlation indicator, not confirmed intrusion."
            ),
            "event_ids": list(dict.fromkeys(event.id for event in related)),
            "ip_addresses": [ip],
            "usernames": sorted({event.username for event in related if event.username}),
            "alert_type": "RULE_CROSS_SOURCE_CORRELATION",
            "incident_key": _incident_key("CROSS_SOURCE_CORRELATION", ip, None, anchor_time),
            "source_systems": systems,
            "categories": sorted({event.event_category for event in related if event.event_category}),
            "timestamps": sorted(item[0] for item in in_window),
        })
    return [_finalize_finding(finding) for finding in findings]


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def run_rule_detection(
    investigation_id: str,
    db: Session,
    force_rescore: bool = False,
) -> List[DetectionAlert]:
    """Run all rule-based detection rules and persist de-duplicated alerts."""
    db.query(DetectionAlert).filter(
        DetectionAlert.investigation_id == investigation_id,
        DetectionAlert.alert_type.like("RULE_%")
    ).delete(synchronize_session=False)
    db.commit()

    events = db.execute(
        select(Event).where(Event.investigation_id == investigation_id)
    ).scalars().all()
    if not events:
        return []

    findings: List[Dict[str, Any]] = []
    for detector in (
        detect_ssh_brute_force,
        detect_success_after_failures,
        detect_multi_account_targeting,
        detect_suspicious_web_paths,
        detect_unusual_auth_patterns,
        detect_cross_server_activity,
        detect_auth_web_combinations,
        detect_cross_source_correlation,
    ):
        findings.extend(detector(events))
    findings = _dedupe_findings(findings)

    alerts: List[DetectionAlert] = []
    for finding in findings:
        event_ids = list(dict.fromkeys(str(item) for item in finding["event_ids"] if item))
        details = {
            "anomalous_event_ids": [],
            "supporting_event_ids": event_ids,
            "event_count": finding.get("event_count", len(event_ids)),
            "supporting_event_count": finding.get("supporting_event_count", len(event_ids)),
            "source_count": finding.get("source_count", 0),
            "source_systems": finding.get("source_systems", []),
            "categories": finding.get("categories", []),
            "duration_seconds": finding.get("duration_seconds", 0.0),
            "confidence": finding.get("confidence"),
            "evidence_quality": finding.get("evidence_quality"),
            "severity_explanation": finding.get("severity_explanation"),
            "rule_name": finding.get("rule_name"),
            "incident_key": finding.get("incident_key"),
            "merged_hits": finding.get("merged_hits", 1),
        }
        alert = DetectionAlert(
            id=generate_uuid(),
            investigation_id=investigation_id,
            rule_name=finding["rule_name"],
            severity=finding["severity"],
            explanation=finding["explanation"],
            event_ids=json.dumps(event_ids[:20000]),
            ip_addresses=json.dumps(_bounded(set(finding["ip_addresses"]), 200)),
            usernames=json.dumps(_bounded(set(finding["usernames"]), 200)),
            created_at=datetime.utcnow(),
            alert_type=finding["alert_type"],
            details_json=json.dumps(details, default=str),
        )
        alerts.append(alert)

    if alerts:
        db.add_all(alerts)
        db.commit()
        for alert in alerts:
            db.refresh(alert)
    return alerts


def get_rule_alerts(investigation_id: str, db: Session) -> List[DetectionAlert]:
    return (
        db.query(DetectionAlert)
        .filter(
            DetectionAlert.investigation_id == investigation_id,
            DetectionAlert.alert_type.like("RULE_%"),
        )
        .order_by(DetectionAlert.created_at.desc())
        .all()
    )


def run_all_detection(
    investigation_id: str,
    db: Session,
    force_rescore: bool = False,
) -> List[DetectionAlert]:
    from app.services.detection.ml_detection import run_ml_detection
    rule_alerts = run_rule_detection(investigation_id, db, force_rescore)
    ml_alerts = run_ml_detection(investigation_id, db, force_rescore)
    return list(rule_alerts) + list(ml_alerts)
