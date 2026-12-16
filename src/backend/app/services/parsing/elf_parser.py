"""Forensic parser for ELF / W3C Extended Log Format (IIS, NCSA extended).

The W3C Extended Log Format is directive-driven: comment lines beginning with
'#' declare the format version, the ordered field list, and optional software
or date metadata. Data lines are whitespace-delimited positional fields whose
meaning is defined entirely by the preceding '#Fields:' directive.

Because field order is attacker-influencable only through the directive
itself, the parser resolves each field name against a W3C/CGI/NCSA semantic
map rather than assuming fixed positions.
"""

import re
import shlex
from typing import Any, Dict, Iterator, List, Optional, TextIO, Tuple

from app.services.normalization.event_normalizer import categorize_event, normalize_severity
from app.services.parsing.base_parser import BaseParser, ParsedRecord

DIRECTIVE_PREFIX = "#"

# W3C/CGI/NCSA field name -> canonical semantic field.
W3C_FIELD_MAP: Dict[str, str] = {
    "date": "date",
    "time": "time",
    "s-ip": "dest_ip",
    "c-ip": "source_ip",
    "cs-ip": "client_ip",
    "s-port": "server_port",
    "c-port": "client_port",
    "cs-username": "username",
    "cs-method": "method",
    "cs-uri-stem": "uri_stem",
    "cs-uri-query": "uri_query",
    "cs-protocol": "protocol",
    "cs(User-Agent)": "user_agent",
    "cs(Referer)": "referer",
    "cs(Host)": "host",
    "cs(Cookie)": "cookie",
    "sc-status": "status",
    "sc-substatus": "substatus",
    "sc-win32-status": "win32_status",
    "sc-bytes": "bytes",
    "sc-content-length": "content_length",
    "sc-compression": "compression",
    "sc-connector": "connector",
    "sc-request-id": "request_id",
    "slocal": "local_time",
    "s-sitename": "site_name",
    "s-computername": "computer_name",
    "x-forwarded-for": "source_ip",
}

# Canonical field -> extra_fields key emitted on the ParsedRecord.
CANONICAL_TO_EXTRA: Dict[str, str] = {
    "method": "method",
    "uri_stem": "path",
    "uri_query": "query",
    "protocol": "protocol",
    "status": "status",
    "substatus": "substatus",
    "win32_status": "win32_status",
    "bytes": "bytes",
    "content_length": "content_length",
    "compression": "compression",
    "connector": "connector",
    "request_id": "request_id",
    "server_port": "server_port",
    "client_port": "client_port",
    "user_agent": "user_agent",
    "referer": "referer",
    "host": "host",
    "cookie": "cookie",
    "site_name": "site_name",
    "computer_name": "computer_name",
    "local_time": "local_time",
}

DIRECTIVE_REGEX = re.compile(r"^#(?P<key>[A-Za-z]+)\s*:\s*(?P<value>.*)$")
IPV4_REGEX = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


class ELFParser(BaseParser):
    """Parses W3C / NCSA Extended Log Format streams with '#Fields:' directives."""

    def __init__(self, field_map: Optional[Dict[str, str]] = None):
        self.field_map = dict(W3C_FIELD_MAP)
        if field_map:
            self.field_map.update(field_map)

    def _parse_directive(self, line: str) -> Optional[Tuple[str, str]]:
        """Return (key, value) for a directive line, or None for data lines."""
        match = DIRECTIVE_REGEX.match(line.strip())
        if not match:
            return None
        return match.group("key").lower(), match.group("value").strip()

    def _split_data_line(self, line: str) -> List[str]:
        """Split a data line into values, honouring double-quoted fields."""
        try:
            tokens = shlex.split(line, posix=True)
            return tokens
        except ValueError:
            return line.split()

    def _resolve_timestamp(self, fields: Dict[str, Any]) -> Optional[str]:
        """Combine W3C date/time pairs into a single parseable timestamp."""
        date_value = fields.get("date")
        time_value = fields.get("time")

        if date_value and time_value:
            combined = f"{date_value} {time_value}"
            # W3C dates are YYYY-MM-DD; ISO-style combination parses cleanly.
            if re.match(r"^\d{4}-\d{2}-\d{2}$", str(date_value)):
                return combined
            return combined

        if date_value:
            return str(date_value)
        return None

    def _build_record(
        self,
        raw_line: str,
        default_source: Optional[str],
        fields: Dict[str, Any],
        directives: Dict[str, str],
    ) -> ParsedRecord:
        timestamp = self._resolve_timestamp(fields)
        source_ip = fields.get("source_ip") or fields.get("client_ip")
        dest_ip = fields.get("dest_ip")
        username = fields.get("username")

        status = fields.get("status")
        status_code: Optional[int] = None
        if status is not None:
            try:
                status_code = int(str(status).strip())
            except (TypeError, ValueError):
                status_code = None

        method = fields.get("method")
        uri_stem = fields.get("uri_stem")
        description_parts = []
        if method:
            description_parts.append(str(method))
        if uri_stem:
            description_parts.append(str(uri_stem))
        if status_code is not None:
            description_parts.append(str(status_code))
        description = " ".join(description_parts) if description_parts else raw_line

        extra: Dict[str, Any] = {
            "log_format": "elf",
            "elf_version": directives.get("version"),
            "elf_software": directives.get("software"),
        }
        for canonical, extra_key in CANONICAL_TO_EXTRA.items():
            if fields.get(canonical) is not None:
                value = fields.get(canonical)
                # Status and byte counts are numeric in the W3C spec.
                if extra_key in ("status", "substatus", "win32_status", "bytes",
                                 "content_length", "server_port", "client_port"):
                    try:
                        value = int(str(value).strip())
                    except (TypeError, ValueError):
                        pass
                extra[extra_key] = value

        category = categorize_event(
            description=description,
            event_type=method or "http_request",
            raw_record=raw_line,
        )
        if method and category == "UNCATEGORIZED":
            category = "HTTP_REQUEST"

        severity = "INFO"
        if status_code is not None:
            if status_code >= 500:
                severity = "HIGH"
            elif status_code in (401, 403):
                severity = "MEDIUM"
            elif status_code >= 400:
                severity = "LOW"

        record = ParsedRecord(
            original_timestamp=timestamp,
            source_system=fields.get("computer_name") or default_source or "IIS",
            event_type=method or "http_request",
            event_category=category,
            username=username,
            source_ip=str(source_ip) if source_ip else None,
            dest_ip=str(dest_ip) if dest_ip else None,
            severity=severity,
            description=description,
            raw_record=raw_line,
            extra_fields=extra,
        )
        record.evaluate_status()
        return record

    def parse_line(
        self,
        line: str,
        default_source: Optional[str] = None,
        directives: Optional[Dict[str, str]] = None,
        field_names: Optional[List[str]] = None,
    ) -> ParsedRecord:
        """Parse one ELF data line using the supplied directive state."""
        clean_line = line.strip()
        if not clean_line:
            return ParsedRecord(raw_record=line, parsing_status="FAILED")

        active_directives = dict(directives or {})
        active_fields = list(field_names or [])

        directive = self._parse_directive(clean_line)
        if directive is not None:
            key, value = directive
            active_directives[key] = value
            if key == "fields":
                active_fields = [f.strip() for f in value.split() if f.strip()]
            # Directives carry metadata, not events.
            return ParsedRecord(raw_record=line, parsing_status="SKIPPED")

        if not active_fields:
            return ParsedRecord(
                raw_record=line,
                description=clean_line,
                parsing_status="PARTIAL",
                extra_fields={"log_format": "elf", "error": "NO_FIELDS_DIRECTIVE"},
            )

        values = self._split_data_line(clean_line)
        if len(values) < len(active_fields):
            return ParsedRecord(
                raw_record=line,
                description=clean_line,
                parsing_status="PARTIAL",
                extra_fields={
                    "log_format": "elf",
                    "error": "FIELD_COUNT_MISMATCH",
                    "expected": len(active_fields),
                    "received": len(values),
                },
            )

        fields: Dict[str, Any] = {}
        for name, value in zip(active_fields, values):
            canonical = self.field_map.get(name, self.field_map.get(name.lower(), name.lower()))
            if value == "-":
                continue
            fields[canonical] = value

        return self._build_record(clean_line, default_source, fields, active_directives)

    def parse_stream(
        self,
        stream: TextIO,
        default_source: Optional[str] = "IIS",
    ) -> Iterator[ParsedRecord]:
        """Parse an ELF stream, tracking '#Fields:' directives as they appear."""
        directives: Dict[str, str] = {}
        field_names: List[str] = []

        for line in stream:
            line_str = line.strip()
            if not line_str:
                continue

            directive = self._parse_directive(line_str)
            if directive is not None:
                key, value = directive
                directives[key] = value
                if key == "fields":
                    field_names = [f.strip() for f in value.split() if f.strip()]
                continue

            yield self.parse_line(
                line_str,
                default_source=default_source,
                directives=directives,
                field_names=field_names,
            )

    def parse(self, content: str, default_source: Optional[str] = "IIS") -> List[ParsedRecord]:
        """Parse full ELF text into ParsedRecord list."""
        if not content or not content.strip():
            return []
        return list(self.parse_stream(content.splitlines(True), default_source=default_source))
