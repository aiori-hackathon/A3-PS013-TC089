from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List
from ..generators.base import iso_z, stable_id, utc_now


@dataclass
class Scenario:
    id: str
    name: str
    description: str
    severity: str
    default_format: str
    default_rate: float
    default_volume: int


SCENARIOS: List[Scenario] = [
    Scenario("normal_activity", "Normal User Activity", "Benign routine login/service activity.", "low", "syslog", 2.0, 20),
    Scenario("failed_logins", "Failed Login Attempts", "Repeated authentication failures from one source.", "medium", "syslog", 2.0, 20),
    Scenario("brute_force", "Brute Force Attack", "High-volume login guessing against one account.", "high", "auth", 5.0, 40),
    Scenario("malware_alert", "Malware Detection Alert", "Endpoint malware/EDR alerts.", "high", "jsonl", 1.5, 15),
    Scenario("suspicious_ip", "Suspicious IP Access", "Access attempts from a suspicious external IP.", "medium", "firewall", 2.0, 20),
    Scenario("privilege_escalation", "Privilege Escalation Attempt", "Unauthorized sudo/admin escalation attempts.", "critical", "linux_audit", 1.0, 12),
    Scenario("firewall_block", "Firewall Block Event", "Firewall denies suspicious inbound traffic.", "medium", "firewall", 2.0, 25),
    Scenario("mixed_realistic", "Mixed Realistic Traffic", "Mostly benign traffic with a small attack slice.", "medium", "jsonl", 3.0, 60),
]

# map UI format names to generator keys
FORMAT_ALIASES = {
    "linux_audit": "syslog",
    "windows_event_log": "windows_xml",
    "windows_xml": "windows_xml",
    "windows_json": "windows_json",
    "csv": "csv",
    "json": "json",
    "jsonl": "jsonl",
    "syslog": "syslog",
    "auth": "auth",
    "apache": "apache",
    "firewall": "firewall",
    "cef": "cef",
    "logfmt": "logfmt",
}


def _ts(base: datetime, i: int, rate: float) -> datetime:
    step = 1.0 / max(rate, 0.2)
    return base + timedelta(seconds=i * step)


def _common(ts: datetime, host: str, app: str, user: str, src_ip: str, severity: str, action: str, status: str, message: str, event_type: str, attack: bool=False, **extra: Any) -> Dict[str, Any]:
    return {
        "event_id": stable_id(),
        "timestamp": iso_z(ts),
        "timestamp_text": ts.strftime("%b %d %H:%M:%S"),
        "apache_ts": ts.strftime("%d/%b/%Y:%H:%M:%S +0000"),
        "host": host,
        "app": app,
        "user": user,
        "src_ip": src_ip,
        "severity": severity,
        "action": action,
        "status": status,
        "message": message,
        "event_type": event_type,
        "attack": attack,
        **extra,
    }


def build_scenario(scenario_id: str, *, volume: int, rate: float, fmt: str, start: datetime | None = None) -> Dict[str, Any]:
    base = start or utc_now()
    events: List[Dict[str, Any]] = []
    fmt_key = FORMAT_ALIASES.get(fmt, fmt)

    if scenario_id == "normal_activity":
        users = ["alice", "bob", "carol", "dave"]
        for i in range(volume):
            u = users[i % len(users)]
            events.append(_common(_ts(base,i,rate), "app-01", "sshd", u, f"10.0.0.{10+i%20}", "info", "login_success", "success", f"Accepted password for {u} from 10.0.0.{10+i%20}", "auth_success", windows_event_id=4624, logon_type=2))

    elif scenario_id == "failed_logins":
        for i in range(volume):
            events.append(_common(_ts(base,i,rate), "app-01", "sshd", "admin", "203.0.113.45", "medium", "login_failed", "failure", "Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2", "auth_failure", attack=True, windows_event_id=4625, status_code="0xC000006D", logon_type=3))

    elif scenario_id == "brute_force":
        for i in range(volume):
            status = "failure" if i < max(1, volume-2) else "success"
            action = "login_failed" if status == "failure" else "login_success"
            sev = "high" if status == "failure" else "critical"
            msg = f"Failed password for root from 198.51.100.77 port {40000+i} ssh2" if status=="failure" else "Accepted password for root from 198.51.100.77 port 40199 ssh2"
            events.append(_common(_ts(base,i,rate), "edge-ssh-01", "sshd", "root", "198.51.100.77", sev, action, status, msg, "auth_failure" if status=="failure" else "auth_success", attack=True, windows_event_id=4625 if status=="failure" else 4624, status_code="0xC000006D" if status=="failure" else "0x0", logon_type=3))

    elif scenario_id == "malware_alert":
        families = ["Trojan.GenericKD", "Ransom.Locky", "Beacon.CobaltStrike"]
        for i in range(volume):
            fam = families[i % len(families)]
            events.append(_common(_ts(base,i,rate), "endpoint-0"+str((i%3)+1), "edr-agent", "SYSTEM", f"10.10.5.{20+i%5}", "high", "malware_detected", "alert", f"Malware detected: {fam} sha256=deadbeef{i:02d}", "malware_alert", attack=True))

    elif scenario_id == "suspicious_ip":
        for i in range(volume):
            events.append(_common(_ts(base,i,rate), "fw-01", "firewall", "unknown", "203.0.113.66", "medium", "DENY", "blocked", f"Suspicious inbound connection attempt to management port from 203.0.113.66", "network_deny", attack=True, dst_ip="10.0.0.10", dst_port=3389, src_port=50000+i, proto="TCP"))

    elif scenario_id == "privilege_escalation":
        for i in range(volume):
            events.append(_common(_ts(base,i,rate), "linux-prod-01", "sudo", "www-data", "10.0.3.15", "critical", "privilege_escalation", "failure", "sudo: www-data : user NOT in sudoers ; COMMAND=/bin/cat /etc/shadow", "privilege_escalation", attack=True))

    elif scenario_id == "firewall_block":
        for i in range(volume):
            events.append(_common(_ts(base,i,rate), "fw-edge-01", "firewall", "-", "45.155.204.12", "medium", "DENY", "blocked", f"Blocked inbound scan to port {22 + (i%5)}", "network_deny", attack=True, dst_ip="10.0.0.20", dst_port=22+(i%5), src_port=30000+i, proto="TCP"))

    elif scenario_id == "mixed_realistic":
        # 75% normal, 25% suspicious
        for i in range(volume):
            if i % 4 == 0:
                events.append(_common(_ts(base,i,rate), "fw-edge-01", "firewall", "-", "198.51.100.200", "medium", "DENY", "blocked", "Blocked suspicious inbound connection", "network_deny", attack=True, dst_ip="10.0.0.20", dst_port=445, src_port=51000+i, proto="TCP"))
            elif i % 7 == 0:
                events.append(_common(_ts(base,i,rate), "app-01", "sshd", "admin", "203.0.113.45", "high", "login_failed", "failure", "Failed password for admin from 203.0.113.45", "auth_failure", attack=True, windows_event_id=4625))
            else:
                u = ["alice","bob","svc-backup"][i%3]
                events.append(_common(_ts(base,i,rate), "app-01", "sshd", u, f"10.0.0.{20+i%30}", "info", "login_success", "success", f"Accepted password for {u}", "auth_success", windows_event_id=4624, logon_type=2))
    else:
        for i in range(volume):
            events.append(_common(_ts(base,i,rate), "host-01", "app", "user", "127.0.0.1", "low", "event", "ok", "generic event", "generic"))

    # format-specific adjustments
    if fmt_key == "apache":
        for i, ev in enumerate(events):
            ev.setdefault("method", "GET")
            ev.setdefault("path", "/login" if ev.get("attack") else "/index.html")
            ev.setdefault("proto", "HTTP/1.1")
            ev.setdefault("http_status", 401 if ev.get("attack") else 200)
            ev.setdefault("bytes", 256)
            ev.setdefault("user", "-")
    if fmt_key == "csv":
        pass
    if fmt_key in ("windows_xml","windows_json"):
        for ev in events:
            ev.setdefault("windows_event_id", 4625 if ev.get("status") == "failure" else 4624)

    return {
        "scenario_id": scenario_id,
        "format": fmt_key,
        "rate_per_second": rate,
        "volume": volume,
        "events": events,
    }
