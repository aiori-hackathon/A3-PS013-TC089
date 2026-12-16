"""Forensic parser for Windows Event Logs (EVTX exports, XML, JSON, ECS).

Windows event records reach an analyst in several shapes:

* Native EVTX exports rendered as XML (``<Event><System>...</System>
  <EventData>...</EventData></Event>``).
* JSON renderings of the same payload (``{"EventID": 4625, "EventData": {...}}``).
* Elastic Common Schema renderings (``{"winlog": {"event_id": ...}, ...}``).

The parser normalises all three into one ParsedRecord shape, resolving the
Security event IDs that carry forensic meaning into the application's event
categories.
"""

import json
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, Iterator, List, Optional, TextIO, Tuple

from app.services.normalization.event_normalizer import categorize_event, normalize_severity
from app.services.parsing.base_parser import BaseParser, ParsedRecord

# Windows Security event ID -> (event_type, event_category)
SECURITY_EVENT_MAP: Dict[int, Tuple[str, str]] = {
    4624: ("windows_logon_success", "LOGIN_SUCCESS"),
    4625: ("windows_logon_failure", "LOGIN_FAILURE"),
    4634: ("windows_logoff", "LOGIN_SUCCESS"),
    4647: ("windows_user_initiated_logoff", "LOGIN_SUCCESS"),
    4648: ("windows_explicit_credentials_logon", "LOGIN_SUCCESS"),
    4658: ("windows_logon_type_mismatch", "LOGIN_FAILURE"),
    4672: ("windows_special_privileges_assigned", "PRIVILEGE_CHANGE"),
    4720: ("windows_user_account_created", "ACCOUNT_CHANGE"),
    4722: ("windows_user_account_enabled", "ACCOUNT_CHANGE"),
    4724: ("windows_account_password_reset", "ACCOUNT_CHANGE"),
    4725: ("windows_user_account_deleted", "ACCOUNT_CHANGE"),
    4726: ("windows_user_account_deleted", "ACCOUNT_CHANGE"),
    4728: ("windows_group_membership_added", "ACCOUNT_CHANGE"),
    4732: ("windows_group_membership_added", "ACCOUNT_CHANGE"),
    4738: ("windows_account_changed", "ACCOUNT_CHANGE"),
    4740: ("windows_account_locked_out", "ACCOUNT_CHANGE"),
    4767: ("windows_security_object_modified", "ACCOUNT_CHANGE"),
    4771: ("windows_authentication_pre_credential_failed", "LOGIN_FAILURE"),
    4776: ("windows_credential_validation_failed", "LOGIN_FAILURE"),
    4798: ("windows_group_membership_enumerated", "ACCOUNT_CHANGE"),
    4799: ("windows_group_membership_enumerated", "ACCOUNT_CHANGE"),
    1102: ("windows_audit_log_cleared", "SYSTEM_EVENT"),
}

# Non-security channels that still carry forensic value.
OTHER_EVENT_MAP: Dict[int, Tuple[str, str]] = {
    7034: ("windows_service_crashed", "APPLICATION_ERROR"),
    7036: ("windows_service_state_changed", "SYSTEM_EVENT"),
    7045: ("windows_service_installed", "SYSTEM_EVENT"),
    6005: ("windows_event_log_started", "SYSTEM_EVENT"),
    6006: ("windows_event_log_stopped", "SYSTEM_EVENT"),
    6009: ("windows_boot", "SYSTEM_EVENT"),
    6013: ("windows_uptime", "SYSTEM_EVENT"),
    104: ("windows_event_log_cleared", "SYSTEM_EVENT"),
}

# Windows Level -> severity.
LEVEL_SEVERITY: Dict[int, str] = {
    0: "INFO",
    1: "INFO",
    2: "INFO",
    3: "LOW",
    4: "MEDIUM",
    5: "HIGH",
    6: "HIGH",
    7: "HIGH",
    8: "MEDIUM",
    9: "HIGH",
}

USERNAME_KEYS = (
    "targetusername", "username", "accountname", "subjectusername",
    "user", "account", "samaccountname", "sourcetargetusername",
    "targetdomainname_user", "principal",
)

SOURCE_IP_KEYS = (
    "ipaddress", "sourceip", "src_ip", "clientip", "clientaddress",
    "sourceipaddress", "ip", "calleripaddress", "srcip", "sourceaddress",
)

DEST_IP_KEYS = (
    "destip", "destinationip", "dst_ip", "ipaddressdestination", "targetip",
    "destinationaddress",
)

TIMESTAMP_KEYS = (
    "systemtime", "timecreated", "time_created", "timestamp", "@timestamp",
    "timegenerated", "eventtime", "utctime", "eventcreated",
)

COMPUTER_KEYS = (
    "computer", "computername", "computer_name", "hostname", "host", "device",
)

PROVIDER_KEYS = ("providername", "provider", "provider_name", "source", "channel")

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _strip_namespace(tag: str) -> str:
    """Remove an XML namespace prefix from a tag name."""
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _norm_key(key: str) -> str:
    return str(key).strip().lower().replace("-", "_").replace(" ", "_")


def _first(data: Dict[str, Any], keys: Tuple[str, ...]) -> Optional[Any]:
    """Return the first non-empty value matching any key (case-insensitive)."""
    normalized = {_norm_key(k): v for k, v in data.items() if k is not None}
    for key in keys:
        candidate = normalized.get(_norm_key(key))
        if candidate not in (None, "", "-", "null"):
            return candidate
    return None


def _as_int(value: Any) -> Optional[int]:
    try:
        return int(str(value).strip(), 0) if isinstance(value, str) else int(value)
    except (TypeError, ValueError):
        return None


class WindowsEventParser(BaseParser):
    """Parses Windows Event Log XML, JSON, and ECS renderings."""

    def _classify_event_id(self, event_id: Optional[int], channel: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
        """Map a Windows event ID onto an application event type/category."""
        if event_id is None:
            return None, None
        if event_id in SECURITY_EVENT_MAP:
            return SECURITY_EVENT_MAP[event_id]
        if event_id in OTHER_EVENT_MAP:
            return OTHER_EVENT_MAP[event_id]
        if channel and "security" in str(channel).lower():
            return f"windows_event_{event_id}", "SYSTEM_EVENT"
        return f"windows_event_{event_id}", None

    def _build_record(
        self,
        raw_record: str,
        default_source: Optional[str],
        system: Dict[str, Any],
        event_data: Dict[str, Any],
        description_hint: Optional[str] = None,
    ) -> ParsedRecord:
        """Assemble a ParsedRecord from the System and EventData sections."""
        merged: Dict[str, Any] = {}
        merged.update(system)
        merged.update(event_data)

        event_id = _as_int(_first(merged, ("eventid", "event_id", "id")))
        channel = _first(merged, ("channel",))
        provider = _first(merged, PROVIDER_KEYS)
        computer = _first(merged, COMPUTER_KEYS)

        timestamp = _first(merged, TIMESTAMP_KEYS)
        if isinstance(timestamp, dict):
            timestamp = _first(timestamp, ("systemtime", "utctime", "timestamp", "@timestamp"))

        username = _first(merged, USERNAME_KEYS)
        source_ip = _first(merged, SOURCE_IP_KEYS)
        dest_ip = _first(merged, DEST_IP_KEYS)

        # Fall back to scanning EventData values for an IP address.
        if not source_ip:
            for value in event_data.values():
                if isinstance(value, str):
                    match = IPV4_RE.search(value)
                    if match:
                        source_ip = match.group(0)
                        break

        level = _as_int(_first(merged, ("level", "severity", "leveldisplayname")))

        event_type, category = self._classify_event_id(event_id, channel)
        if event_type is None:
            event_type = "windows_event"

        description = description_hint
        if not description:
            description = _first(merged, ("message", "description", "eventmessage"))
        if not description:
            parts = []
            if event_id is not None:
                parts.append(f"EventID {event_id}")
            if provider:
                parts.append(f"provider={provider}")
            if computer:
                parts.append(f"computer={computer}")
            description = ", ".join(parts) if parts else raw_record[:500]

        if category is None:
            category = categorize_event(
                description=description,
                event_type=event_type,
                raw_record=raw_record,
            )

        severity = LEVEL_SEVERITY.get(level) if level is not None else None
        if severity is None:
            severity = normalize_severity(None, event_category=category)

        extra: Dict[str, Any] = {
            "log_format": "windows_event",
            "windows_event_id": event_id,
            "windows_channel": channel,
            "windows_provider": provider,
            "windows_computer": computer,
            "windows_level": level,
            "windows_event_record_id": _first(merged, ("eventrecordid", "record_id")),
        }
        for key, value in event_data.items():
            if key not in extra and value is not None:
                extra[str(key)] = value

        record = ParsedRecord(
            original_timestamp=str(timestamp) if timestamp is not None else None,
            source_system=computer or provider or default_source or "Windows",
            event_type=event_type,
            event_category=category,
            username=str(username) if username is not None else None,
            source_ip=str(source_ip) if source_ip is not None else None,
            dest_ip=str(dest_ip) if dest_ip is not None else None,
            severity=severity,
            description=description,
            raw_record=raw_record,
            extra_fields=extra,
        )
        record.evaluate_status()
        return record

    def _parse_xml(self, content: str, default_source: Optional[str]) -> Optional[ParsedRecord]:
        """Parse a single Windows Event XML document."""
        try:
            root = ET.fromstring(content.strip())
        except ET.ParseError:
            return None

        if _strip_namespace(root.tag).lower() != "event":
            return None

        system: Dict[str, Any] = {}
        event_data: Dict[str, Any] = {}
        user_data: Dict[str, Any] = {}

        for child in root:
            section = _strip_namespace(child.tag).lower()
            if section == "system":
                for field in child:
                    tag = _strip_namespace(field.tag)
                    if tag.lower() == "timecreated":
                        system["systemtime"] = field.attrib.get("SystemTime")
                    elif tag.lower() == "provider":
                        system["provider"] = field.attrib.get("Name")
                    elif tag.lower() == "channel":
                        system["channel"] = (field.text or "").strip()
                    elif tag.lower() == "computer":
                        system["computer"] = (field.text or "").strip()
                    elif tag.lower() == "security":
                        system["userid"] = field.attrib.get("UserID")
                    else:
                        system[tag] = (field.text or "").strip() or field.attrib.get("Name")
            elif section == "eventdata":
                for field in child:
                    if _strip_namespace(field.tag).lower() == "data":
                        name = field.attrib.get("Name")
                        value = (field.text or "").strip()
                        if name:
                            event_data[name] = value
                        else:
                            event_data[f"data_{len(event_data)}"] = value
                    else:
                        event_data[_strip_namespace(field.tag)] = (field.text or "").strip()
            elif section == "userdata":
                for field in child:
                    user_data[_strip_namespace(field.tag)] = (field.text or "").strip()
            elif section == "rendereddescription":
                pass

        if user_data:
            for key, value in user_data.items():
                event_data.setdefault(key, value)

        return self._build_record(content.strip(), default_source, system, event_data)

    def _parse_json_payload(self, payload: Dict[str, Any], default_source: Optional[str]) -> Optional[ParsedRecord]:
        """Parse a JSON rendering of a Windows event."""
        if not isinstance(payload, dict):
            return None

        event_payload = payload.get("Event")
        if isinstance(event_payload, dict):
            payload = {**payload, **event_payload}

        system: Dict[str, Any] = {}
        event_data: Dict[str, Any] = {}

        # Elastic Common Schema nesting.
        winlog = payload.get("winlog")
        if isinstance(winlog, dict):
            payload = {**payload, **winlog}
            nested_data = winlog.get("event_data")
            if isinstance(nested_data, dict):
                event_data.update(nested_data)

        for key, value in payload.items():
            if key in ("winlog", "event_data", "EventData", "eventdata"):
                continue
            norm = _norm_key(key)
            if norm in ("eventid", "event_id"):
                system["event_id"] = value
            elif norm in ("providername", "provider_name"):
                system["provider"] = value
            elif norm in ("computername", "computer_name"):
                system["computer"] = value
            elif norm in ("channel",):
                system["channel"] = value
            elif norm in ("level",):
                system["level"] = value
            elif norm in ("eventrecordid", "record_id"):
                system["event_record_id"] = value
            elif norm in ("timecreated",):
                system["timecreated"] = value
            elif norm in ("@timestamp", "timestamp", "utctime"):
                system["timestamp"] = value

        raw_data = payload.get("EventData") or payload.get("event_data") or payload.get("eventdata")
        if isinstance(raw_data, dict):
            event_data.update(raw_data)
        elif isinstance(raw_data, list):
            for index, item in enumerate(raw_data):
                if isinstance(item, dict):
                    name = item.get("@Name") or item.get("Name") or f"data_{index}"
                    event_data[str(name)] = item.get("#text", item.get("Value"))
                else:
                    event_data[f"data_{index}"] = item

        # Some renderings place the EventData fields at the top level.
        for key, value in payload.items():
            if key in ("winlog", "EventData", "event_data", "eventdata"):
                continue
            if isinstance(value, dict):
                continue
            if _norm_key(key) in ("targetusername", "username", "accountname", "ipaddress", "sourceip", "subjectusername"):
                event_data.setdefault(key, value)

        if not system and not event_data:
            return None

        return self._build_record(
            json.dumps(payload, default=str),
            default_source,
            system,
            event_data,
        )

    def parse_line(self, line: str, default_source: Optional[str] = None) -> ParsedRecord:
        """Parse one Windows event rendering (XML or JSON)."""
        clean_line = line.strip()
        if not clean_line:
            return ParsedRecord(raw_record=line, parsing_status="FAILED")

        if clean_line.startswith("<"):
            record = self._parse_xml(clean_line, default_source)
            if record is not None:
                return record
            return ParsedRecord(
                raw_record=clean_line,
                description=clean_line[:500],
                parsing_status="FAILED",
                extra_fields={"log_format": "windows_event", "error": "XML_PARSE_ERROR"},
            )

        try:
            payload = json.loads(clean_line)
        except Exception:
            return ParsedRecord(
                raw_record=clean_line,
                description=clean_line[:500],
                parsing_status="FAILED",
                extra_fields={"log_format": "windows_event", "error": "JSON_PARSE_ERROR"},
            )

        record = self._parse_json_payload(payload, default_source)
        if record is None:
            return ParsedRecord(
                raw_record=clean_line,
                description=clean_line[:500],
                parsing_status="FAILED",
                extra_fields={"log_format": "windows_event", "error": "UNRECOGNISED_PAYLOAD"},
            )
        return record

    def parse_stream(
        self,
        stream: TextIO,
        default_source: Optional[str] = "Windows",
    ) -> Iterator[ParsedRecord]:
        """Parse Windows events from a stream, buffering multi-line XML events."""
        buffer: List[str] = []
        in_xml = False

        for line in stream:
            line_str = line.rstrip("\r\n")
            stripped = line_str.strip()

            if in_xml:
                buffer.append(line_str)
                if "</Event>" in stripped:
                    in_xml = False
                    content = "\n".join(buffer)
                    buffer = []
                    record = self._parse_xml(content, default_source)
                    if record is not None:
                        yield record
                    else:
                        yield ParsedRecord(
                            raw_record=content[:2000],
                            description=content[:500],
                            parsing_status="FAILED",
                            extra_fields={"log_format": "windows_event", "error": "XML_PARSE_ERROR"},
                        )
                continue

            if not stripped:
                continue

            if stripped.startswith("<Event"):
                if "</Event>" in stripped:
                    record = self._parse_xml(stripped, default_source)
                    if record is not None:
                        yield record
                    else:
                        yield ParsedRecord(
                            raw_record=stripped[:2000],
                            description=stripped[:500],
                            parsing_status="FAILED",
                            extra_fields={"log_format": "windows_event", "error": "XML_PARSE_ERROR"},
                        )
                else:
                    in_xml = True
                    buffer = [line_str]
                continue

            yield self.parse_line(stripped, default_source=default_source)

        if buffer:
            content = "\n".join(buffer)
            record = self._parse_xml(content, default_source)
            if record is not None:
                yield record
            else:
                yield ParsedRecord(
                    raw_record=content[:2000],
                    description=content[:500],
                    parsing_status="FAILED",
                    extra_fields={"log_format": "windows_event", "error": "XML_PARSE_ERROR"},
                )

    def parse(self, content: str, default_source: Optional[str] = "Windows") -> List[ParsedRecord]:
        """Parse full Windows event text into a ParsedRecord list."""
        if not content or not content.strip():
            return []
        return list(self.parse_stream(content.splitlines(True), default_source=default_source))
