from __future__ import annotations
from typing import Any, Dict
import json
from .base import BaseGenerator


class SyslogGenerator(BaseGenerator):
    format_name = "syslog"
    extension = ".log"

    def render(self, ev: Dict[str, Any]) -> str:
        # RFC3164-like, easy for VIGILANCE syslog parser
        ts = ev.get("timestamp_text", "Jan  1 00:00:00")
        host = ev.get("host", "host-01")
        app = ev.get("app", "sshd")
        pid = ev.get("pid", 1000)
        msg = ev.get("message", "event")
        return f"{ts} {host} {app}[{pid}]: {msg}"


class JsonGenerator(BaseGenerator):
    format_name = "json"
    extension = ".json"

    def render(self, ev: Dict[str, Any]) -> str:
        obj = {
            "timestamp": ev.get("timestamp"),
            "host": ev.get("host"),
            "source": ev.get("source_name", ev.get("app")),
            "event_type": ev.get("event_type"),
            "severity": ev.get("severity"),
            "user": ev.get("user"),
            "src_ip": ev.get("src_ip"),
            "action": ev.get("action"),
            "status": ev.get("status"),
            "message": ev.get("message"),
            "event_id": ev.get("event_id"),
        }
        return json.dumps({k: v for k, v in obj.items() if v is not None}, ensure_ascii=False)


class JsonlGenerator(JsonGenerator):
    format_name = "jsonl"
    extension = ".jsonl"


class CsvGenerator(BaseGenerator):
    format_name = "csv"
    extension = ".csv"
    header = "timestamp,host,source,severity,user,src_ip,action,status,message,event_id"

    def render(self, ev: Dict[str, Any]) -> str:
        def esc(v: Any) -> str:
            s = "" if v is None else str(v)
            if any(c in s for c in [',', '"', '\n']):
                return '"' + s.replace('"', '""') + '"'
            return s
        cols = [ev.get("timestamp"), ev.get("host"), ev.get("app"), ev.get("severity"), ev.get("user"), ev.get("src_ip"), ev.get("action"), ev.get("status"), ev.get("message"), ev.get("event_id")]
        return ",".join(esc(c) for c in cols)


class WindowsXmlGenerator(BaseGenerator):
    format_name = "windows_event_xml"
    extension = ".xml"

    def render(self, ev: Dict[str, Any]) -> str:
        # single Event; VIGILANCE parser reads EventData/Data Name attr
        event_id = ev.get("windows_event_id", 4625)
        return f"""<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Security-Auditing'/>
    <EventID>{event_id}</EventID>
    <TimeCreated SystemTime='{ev.get("timestamp")}'/>
    <Computer>{ev.get('host','WIN-DC-01')}</Computer>
    <Channel>Security</Channel>
  </System>
  <EventData>
    <Data Name='TargetUserName'>{ev.get('user','unknown')}</Data>
    <Data Name='IpAddress'>{ev.get('src_ip','')}</Data>
    <Data Name='WorkstationName'>{ev.get('host','WIN-DC-01')}</Data>
    <Data Name='LogonType'>{ev.get('logon_type',3)}</Data>
    <Data Name='Status'>{ev.get('status_code','0x0')}</Data>
    <Data Name='SubjectUserName'>-</Data>
  </EventData>
  <RenderingInfo><Message>{ev.get('message','')}</Message></RenderingInfo>
</Event>"""


class WindowsJsonGenerator(BaseGenerator):
    format_name = "windows_event_json"
    extension = ".json"

    def render(self, ev: Dict[str, Any]) -> str:
        obj = {
            "Event": {
                "System": {
                    "Provider": {"Name": "Microsoft-Windows-Security-Auditing"},
                    "EventID": ev.get("windows_event_id", 4625),
                    "TimeCreated": {"SystemTime": ev.get("timestamp")},
                    "Computer": ev.get("host", "WIN-DC-01"),
                    "Channel": "Security",
                },
                "EventData": {
                    "TargetUserName": ev.get("user"),
                    "IpAddress": ev.get("src_ip"),
                    "LogonType": ev.get("logon_type", 3),
                    "Status": ev.get("status_code", "0x0"),
                    "WorkstationName": ev.get("host", "WIN-DC-01"),
                },
                "RenderingInfo": {"Message": ev.get("message", "")},
            }
        }
        return json.dumps(obj, ensure_ascii=False)


class CefGenerator(BaseGenerator):
    format_name = "cef"
    extension = ".log"

    def render(self, ev: Dict[str, Any]) -> str:
        # CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
        sev_map = {"critical": 10, "high": 8, "medium": 5, "low": 2, "info": 1}
        sev = sev_map.get(str(ev.get("severity","low")).lower(), 3)
        ext = f"src={ev.get('src_ip','')} suser={ev.get('user','')} outcome={ev.get('status','')} msg={ev.get('message','')}"
        sig = ev.get("event_type", "auth")
        name = ev.get("action", "event")
        return f"CEF:0|VigilanceDemo|Generator|1.0|{sig}|{name}|{sev}|{ext}"


class ApacheGenerator(BaseGenerator):
    format_name = "apache"
    extension = ".log"

    def render(self, ev: Dict[str, Any]) -> str:
        # Common Log Format-ish; VIGILANCE apache parser expects CLF
        host = ev.get("src_ip", "127.0.0.1")
        user = ev.get("user", "-")
        ts = ev.get("apache_ts", "10/Oct/2000:13:55:36 -0700")
        method = ev.get("method", "GET")
        path = ev.get("path", "/")
        proto = ev.get("proto", "HTTP/1.1")
        status = ev.get("http_status", 200)
        size = ev.get("bytes", 123)
        return f'{host} - {user} [{ts}] "{method} {path} {proto}" {status} {size}'


class FirewallGenerator(BaseGenerator):
    format_name = "firewall"
    extension = ".log"

    def render(self, ev: Dict[str, Any]) -> str:
        ts = ev.get("timestamp_text", "Jan  1 00:00:00")
        host = ev.get("host", "fw-01")
        action = str(ev.get("action", "DENY")).upper()
        proto = ev.get("proto", "TCP")
        src = ev.get("src_ip", "0.0.0.0")
        sport = ev.get("src_port", 12345)
        dst = ev.get("dst_ip", "10.0.0.5")
        dport = ev.get("dst_port", 443)
        msg = ev.get("message", "firewall event")
        return f"{ts} {host} firewall: action={action} proto={proto} src={src} sport={sport} dst={dst} dport={dport} msg={msg}"


class AuthGenerator(SyslogGenerator):
    format_name = "auth"
    extension = ".log"


class LogfmtGenerator(BaseGenerator):
    format_name = "logfmt"
    extension = ".log"

    def render(self, ev: Dict[str, Any]) -> str:
        parts = {
            "ts": ev.get("timestamp"),
            "host": ev.get("host"),
            "app": ev.get("app"),
            "level": ev.get("severity"),
            "user": ev.get("user"),
            "src_ip": ev.get("src_ip"),
            "action": ev.get("action"),
            "status": ev.get("status"),
            "msg": ev.get("message"),
            "event_id": ev.get("event_id"),
        }
        return " ".join(f"{k}={json.dumps(v)}" for k, v in parts.items() if v is not None)


GENERATORS = {
    "syslog": SyslogGenerator,
    "json": JsonGenerator,
    "jsonl": JsonlGenerator,
    "csv": CsvGenerator,
    "windows_xml": WindowsXmlGenerator,
    "windows_json": WindowsJsonGenerator,
    "cef": CefGenerator,
    "apache": ApacheGenerator,
    "firewall": FirewallGenerator,
    "auth": AuthGenerator,
    "logfmt": LogfmtGenerator,
}


VIGILANCE_FORMAT_HINTS = {
    "syslog": "syslog",
    "auth": "syslog",
    "firewall": "syslog",
    "linux_audit": "syslog",
    "json": "json",
    "jsonl": "json",
    "csv": "csv",
    "windows_xml": "windows_event",
    "windows_json": "windows_event",
    "apache": "apache",
    "cef": "generic",
    "logfmt": "generic",
}


def vigilance_format_hint(format_key: str) -> str:
    return VIGILANCE_FORMAT_HINTS.get(format_key, format_key)


def csv_header_for(format_key: str):
    return CsvGenerator.header if format_key == "csv" else None
