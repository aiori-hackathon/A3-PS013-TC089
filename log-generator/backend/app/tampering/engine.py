from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Dict, List
import copy
import json
import re
from ..generators.base import sha256_text


@dataclass
class TamperResult:
    original_raw: str
    modified_raw: str
    original_hash: str
    modified_hash: str
    tamper_type: str
    field_changed: str
    before: Any
    after: Any

    def to_dict(self) -> Dict[str, Any]:
        return {
            "original_raw": self.original_raw,
            "modified_raw": self.modified_raw,
            "original_hash": self.original_hash,
            "modified_hash": self.modified_hash,
            "tamper_type": self.tamper_type,
            "field_changed": self.field_changed,
            "before": self.before,
            "after": self.after,
            "changed": self.original_hash != self.modified_hash,
        }


def _json_tamper(raw: str, tamper_type: str) -> TamperResult:
    obj = json.loads(raw)
    before = None
    after = None
    field = tamper_type

    def set_field(o, key, value):
        nonlocal before
        if key in o:
            before = o[key]
            o[key] = value
            return True
        # nested common paths
        for v in o.values():
            if isinstance(v, dict) and key in v:
                before = v[key]
                v[key] = value
                return True
            if isinstance(v, dict):
                for vv in v.values():
                    if isinstance(vv, dict) and key in vv:
                        before = vv[key]
                        vv[key] = value
                        return True
        return False

    if tamper_type == "timestamp":
        # try common keys
        for k in ["timestamp", "SystemTime", "time"]:
            if set_field(obj, k, "2099-01-01T00:00:00Z" if not isinstance(before, str) else before.replace(before[:19], "2099-01-01T00:00:00")):
                after = "2099-01-01T00:00:00Z"
                field = k
                break
        if after is None:
            # Event.System.TimeCreated.SystemTime
            try:
                before = obj["Event"]["System"]["TimeCreated"]["SystemTime"]
                obj["Event"]["System"]["TimeCreated"]["SystemTime"] = "2099-01-01T00:00:00Z"
                after = obj["Event"]["System"]["TimeCreated"]["SystemTime"]
                field = "Event.System.TimeCreated.SystemTime"
            except Exception:
                obj["timestamp"] = "2099-01-01T00:00:00Z"; after = obj["timestamp"]; field="timestamp"
    elif tamper_type == "username":
        for k in ["user", "username", "TargetUserName", "suser"]:
            if set_field(obj, k, "compromised_admin"):
                after = "compromised_admin"; field=k; break
        if after is None:
            try:
                before = obj["Event"]["EventData"]["TargetUserName"]
                obj["Event"]["EventData"]["TargetUserName"] = "compromised_admin"
                after = obj["Event"]["EventData"]["TargetUserName"]; field="Event.EventData.TargetUserName"
            except Exception:
                obj["user"]="compromised_admin"; after=obj["user"]; field="user"
    elif tamper_type == "ip":
        for k in ["src_ip", "ip", "IpAddress", "src"]:
            if set_field(obj, k, "10.66.66.66"):
                after = "10.66.66.66"; field=k; break
        if after is None:
            try:
                before = obj["Event"]["EventData"]["IpAddress"]
                obj["Event"]["EventData"]["IpAddress"] = "10.66.66.66"
                after = "10.66.66.66"; field="Event.EventData.IpAddress"
            except Exception:
                obj["src_ip"]="10.66.66.66"; after=obj["src_ip"]; field="src_ip"
    elif tamper_type == "severity":
        for k in ["severity", "level"]:
            if set_field(obj, k, "low"):
                after="low"; field=k; break
        if after is None:
            obj["severity"]="low"; after="low"; field="severity"
    elif tamper_type == "message":
        for k in ["message", "msg", "Message"]:
            if set_field(obj, k, "[TAMPERED] message altered"):
                after="[TAMPERED] message altered"; field=k; break
        if after is None:
            obj["message"] = "[TAMPERED] message altered"; after=obj["message"]; field="message"
    elif tamper_type == "remove_line":
        # represent deletion by emptying payload (caller may handle as delete action)
        modified = ""  # special case
        return TamperResult(raw, modified, sha256_text(raw), sha256_text(modified), tamper_type, "record", raw, modified)
    else:
        raise ValueError(f"Unsupported tamper type: {tamper_type}")

    modified = json.dumps(obj, ensure_ascii=False)
    return TamperResult(raw, modified, sha256_text(raw), sha256_text(modified), tamper_type, field, before, after)


def _xml_tamper(raw: str, tamper_type: str) -> TamperResult:
    modified = raw
    before = after = None
    field = tamper_type
    if tamper_type == "timestamp":
        m = re.search(r"SystemTime='([^']+)'", modified)
        before = m.group(1) if m else None
        after = "2099-01-01T00:00:00Z"
        modified = re.sub(r"SystemTime='[^']+'", f"SystemTime='{after}'", modified, count=1)
        field = "TimeCreated.SystemTime"
    elif tamper_type == "username":
        m = re.search(r"<Data Name='TargetUserName'>([^<]*)</Data>", modified)
        before = m.group(1) if m else None
        after = "compromised_admin"
        modified = re.sub(r"<Data Name='TargetUserName'>[^<]*</Data>", f"<Data Name='TargetUserName'>{after}</Data>", modified, count=1)
        field = "TargetUserName"
    elif tamper_type == "ip":
        m = re.search(r"<Data Name='IpAddress'>([^<]*)</Data>", modified)
        before = m.group(1) if m else None
        after = "10.66.66.66"
        modified = re.sub(r"<Data Name='IpAddress'>[^<]*</Data>", f"<Data Name='IpAddress'>{after}</Data>", modified, count=1)
        field = "IpAddress"
    elif tamper_type == "message":
        m = re.search(r"<Message>([^<]*)</Message>", modified)
        before = m.group(1) if m else None
        after = "[TAMPERED] message altered"
        if "<Message>" in modified:
            modified = re.sub(r"<Message>[^<]*</Message>", f"<Message>{after}</Message>", modified, count=1)
        else:
            modified = modified.replace("</EventData>", f"</EventData><RenderingInfo><Message>{after}</Message></RenderingInfo>", 1)
        field = "Message"
    elif tamper_type == "severity":
        # Windows XML has no simple severity field; alter EventID as visible tamper
        m = re.search(r"<EventID>(\d+)</EventID>", modified)
        before = m.group(1) if m else None
        after = "9999"
        modified = re.sub(r"<EventID>\d+</EventID>", f"<EventID>{after}</EventID>", modified, count=1)
        field = "EventID"
    elif tamper_type == "remove_line":
        modified = ""
        return TamperResult(raw, modified, sha256_text(raw), sha256_text(modified), tamper_type, "record", raw, modified)
    else:
        raise ValueError(f"Unsupported tamper type: {tamper_type}")
    return TamperResult(raw, modified, sha256_text(raw), sha256_text(modified), tamper_type, field, before, after)


def _text_tamper(raw: str, tamper_type: str) -> TamperResult:
    modified = raw
    before = after = None
    field = tamper_type
    ip_re = r"\b\d{1,3}(?:\.\d{1,3}){3}\b"
    ts_re = r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\b"
    if tamper_type == "timestamp":
        m = re.search(ts_re, raw)
        if m:
            before = m.group(0); after = "2099-01-01T00:00:00Z"
            modified = raw.replace(before, after, 1)
        else:
            # syslog month-day-time
            m = re.search(r"\b([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\b", raw)
            before = m.group(1) if m else raw[:15]
            after = "Jan  1 00:00:00"
            modified = raw.replace(before, after, 1)
        field = "timestamp"
    elif tamper_type == "ip":
        m = re.search(ip_re, raw)
        before = m.group(0) if m else None
        after = "10.66.66.66"
        modified = re.sub(ip_re, after, raw, count=1) if m else raw + " src=10.66.66.66"
        field = "ip"
    elif tamper_type == "username":
        m = re.search(r"\bfor (?:invalid user )?([A-Za-z0-9._-]+)\b", raw)
        if m:
            before = m.group(1); after = "compromised_admin"
            modified = raw.replace(f"for {before}", f"for {after}", 1).replace(f"for invalid user {before}", f"for invalid user {after}", 1)
        else:
            m = re.search(r"user=([A-Za-z0-9._-]+)", raw)
            before = m.group(1) if m else None; after = "compromised_admin"
            modified = re.sub(r"user=[A-Za-z0-9._-]+", f"user={after}", raw, count=1) if m else raw + " user=compromised_admin"
        field = "username"
    elif tamper_type == "severity":
        before_m = re.search(r"\b(critical|high|medium|low|info)\b", raw, re.I)
        before = before_m.group(1) if before_m else None
        after = "low"
        modified = re.sub(r"\b(critical|high|medium|low|info)\b", "low", raw, count=1, flags=re.I) if before_m else raw + " severity=low"
        field = "severity"
    elif tamper_type == "message":
        before = raw
        after = raw + " [TAMPERED]"
        modified = after
        field = "message"
    elif tamper_type == "remove_line":
        modified = ""
        return TamperResult(raw, modified, sha256_text(raw), sha256_text(modified), tamper_type, "record", raw, modified)
    else:
        raise ValueError(f"Unsupported tamper type: {tamper_type}")
    return TamperResult(raw, modified, sha256_text(raw), sha256_text(modified), tamper_type, field, before, after)


def tamper_record(raw: str, tamper_type: str, fmt: str = "") -> TamperResult:
    s = raw.strip()
    if s.startswith("{") or s.startswith("["):
        try:
            return _json_tamper(s, tamper_type)
        except Exception:
            pass
    if s.startswith("<"):
        return _xml_tamper(s, tamper_type)
    return _text_tamper(raw.rstrip("\n"), tamper_type)
