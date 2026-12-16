"""Forensic parser for GELF (Graylog Extended Log Format).

GELF is a JSON envelope used by Graylog and compatible collectors:

* ``version`` is currently ``"1.1"``.
* ``short_message`` carries the headline; ``full_message`` is optional.
* ``timestamp`` is a Unix epoch value (seconds, optionally fractional).
* ``level`` is the syslog severity scale (0 emerg .. 7 debug).
* ``host`` identifies the originating device.
* Additional context is carried in underscore-prefixed fields
  (``_src_ip``, ``_user``, ``_event_type`` ...).

GELF over UDP may be chunked: each chunk repeats the original payload with a
``CHUNK`` field of the form ``<chunk-id>/<chunk-count>`` and a
``previous-chunk`` field naming the id it follows. The parser reassembles
chunks before parsing so a chunked message is reported as one event.
"""

import json
from typing import Any, Dict, Iterator, List, Optional, TextIO, Tuple

from app.services.normalization.event_normalizer import categorize_event
from app.services.parsing.base_parser import BaseParser, ParsedRecord

# GELF level -> severity (syslog scale: 0 emerg, 1 alert, 2 crit, 3 error,
# 4 warning, 5 notice, 6 info, 7 debug).
GELF_LEVEL_SEVERITY: Dict[int, str] = {
    0: "CRITICAL",
    1: "CRITICAL",
    2: "CRITICAL",
    3: "HIGH",
    4: "MEDIUM",
    5: "INFO",
    6: "INFO",
    7: "DEBUG",
}

GELF_LEVEL_NAME: Dict[int, str] = {
    0: "emerg",
    1: "alert",
    2: "crit",
    3: "err",
    4: "warning",
    5: "notice",
    6: "info",
    7: "debug",
}

ADDITIONAL_FIELD_PREFIX = "_"

SOURCE_IP_KEYS = ("src_ip", "source_ip", "client_ip", "remote_addr", "ip")
DEST_IP_KEYS = ("dest_ip", "destination_ip", "dst_ip")
USERNAME_KEYS = ("user", "username", "user_name", "account", "actor")
EVENT_TYPE_KEYS = ("event_type", "event", "action", "type", "operation")


def _norm_key(key: str) -> str:
    return str(key).strip().lower().replace("-", "_").replace(" ", "_")


def _strip_underscore(key: str) -> str:
    """GELF additional fields are underscore-prefixed (_src_ip -> src_ip)."""
    normalized = _norm_key(key)
    return normalized[1:] if normalized.startswith("_") else normalized


def _first(data: Dict[str, Any], keys: Tuple[str, ...]) -> Optional[Any]:
    normalized = {_norm_key(k): v for k, v in data.items() if k is not None}
    for key in keys:
        candidate = normalized.get(_norm_key(key))
        if candidate not in (None, "", "-", "null"):
            return candidate
    return None


def _first_additional(additional: Dict[str, Any], keys: Tuple[str, ...]) -> Optional[Any]:
    """Look up a key in GELF additional fields, ignoring the underscore prefix."""
    normalized = {_strip_underscore(k): v for k, v in additional.items() if k is not None}
    for key in keys:
        candidate = normalized.get(_norm_key(key))
        if candidate not in (None, "", "-", "null"):
            return candidate
    return None


def is_gelf_payload(payload: Any) -> bool:
    """Return True when a decoded JSON payload looks like a GELF envelope."""
    if not isinstance(payload, dict):
        return False
    if str(payload.get("version", "")).strip() in ("1.0", "1.1"):
        return "short_message" in payload or "full_message" in payload
    return "short_message" in payload and (
        "host" in payload or "timestamp" in payload or "level" in payload
    )


class GELFParser(BaseParser):
    """Parses GELF envelopes, reassembling chunked UDP messages."""

    def __init__(self, reassemble_chunks: bool = True):
        self.reassemble_chunks = reassemble_chunks

    def _build_record(self, payload: Dict[str, Any], default_source: Optional[str]) -> ParsedRecord:
        """Assemble a ParsedRecord from a complete GELF envelope."""
        additional = {
            key: value
            for key, value in payload.items()
            if key.startswith(ADDITIONAL_FIELD_PREFIX)
        }

        source_ip = _first_additional(additional, SOURCE_IP_KEYS) or _first(payload, SOURCE_IP_KEYS)
        dest_ip = _first_additional(additional, DEST_IP_KEYS) or _first(payload, DEST_IP_KEYS)
        username = _first_additional(additional, USERNAME_KEYS) or _first(payload, USERNAME_KEYS)
        event_type = _first_additional(additional, EVENT_TYPE_KEYS) or _first(payload, EVENT_TYPE_KEYS)

        timestamp = payload.get("timestamp")
        if timestamp is None:
            timestamp = payload.get("@timestamp")

        level = payload.get("level")
        severity = "INFO"
        level_name = None
        try:
            level_int = int(level)
            severity = GELF_LEVEL_SEVERITY.get(level_int, "INFO")
            level_name = GELF_LEVEL_NAME.get(level_int)
        except (TypeError, ValueError):
            severity = "INFO"

        host = payload.get("host") or payload.get("source") or default_source or "Graylog"
        short_message = payload.get("short_message")
        full_message = payload.get("full_message")
        description = full_message or short_message or "GELF event"

        category = categorize_event(
            description=str(description),
            event_type=str(event_type) if event_type else "gelf_event",
            raw_record=json.dumps(payload, default=str),
        )
        if category == "UNCATEGORIZED":
            category = "SYSTEM_EVENT"

        extra: Dict[str, Any] = {
            "log_format": "gelf",
            "gelf_version": payload.get("version"),
            "gelf_level": level,
            "gelf_level_name": level_name,
            "gelf_host": payload.get("host"),
            "gelf_short_message": short_message,
        }
        for key, value in additional.items():
            extra[key] = value

        record = ParsedRecord(
            original_timestamp=str(timestamp) if timestamp is not None else None,
            source_system=str(host),
            event_type=str(event_type) if event_type else "gelf_event",
            event_category=category,
            username=str(username) if username is not None else None,
            source_ip=str(source_ip) if source_ip is not None else None,
            dest_ip=str(dest_ip) if dest_ip is not None else None,
            severity=severity,
            description=str(description),
            raw_record=json.dumps(payload, default=str),
            extra_fields=extra,
        )
        record.evaluate_status()
        return record

    def _reassemble_chunks(self, payloads: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Rebuild complete GELF messages from CHUNK-tagged payloads.

        GELF chunking gives each fragment a ``CHUNK`` value of
        ``<chunk-id>/<chunk-count>`` and a ``previous-chunk`` field naming the
        chunk it follows. Fragments are linked by that predecessor pointer, so
        a chain is walked from its head to its tail rather than relying on
        arrival order. Message fields are concatenated across the chain.
        """
        if not self.reassemble_chunks:
            return payloads

        chunks: List[Dict[str, Any]] = []
        passthrough: List[Dict[str, Any]] = []

        for payload in payloads:
            chunk_field = payload.get("CHUNK")
            if not chunk_field or not isinstance(chunk_field, str) or "/" not in chunk_field:
                passthrough.append(payload)
                continue

            chunk_id, _, total_str = chunk_field.partition("/")
            try:
                total = int(total_str)
                index = int(chunk_id)
            except ValueError:
                passthrough.append(payload)
                continue

            if total <= 1:
                passthrough.append(payload)
                continue

            chunks.append({
                "chunk_id": chunk_id,
                "index": index,
                "total": total,
                "previous": payload.get("previous-chunk"),
                "payload": payload,
            })

        if not chunks:
            return passthrough

        by_id: Dict[str, Dict[str, Any]] = {}
        for chunk in chunks:
            by_id.setdefault(str(chunk["chunk_id"]), chunk)

        # A chunk whose predecessor is not part of this capture starts a chain.
        heads = [
            chunk for chunk in chunks
            if str(chunk["previous"] or "") not in by_id
            or by_id.get(str(chunk["previous"] or ""), {}).get("index", -1) >= chunk["index"]
        ]

        completed: List[Dict[str, Any]] = []
        merged_ids: set = set()

        for head in heads:
            chain: List[Dict[str, Any]] = []
            current: Optional[Dict[str, Any]] = head
            while current is not None and current["chunk_id"] not in merged_ids:
                chain.append(current)
                merged_ids.add(current["chunk_id"])
                next_id = None
                for candidate in chunks:
                    if candidate["chunk_id"] in merged_ids:
                        continue
                    if str(candidate["previous"] or "") == str(current["chunk_id"]):
                        next_id = candidate
                        break
                current = next_id

            if len(chain) >= chain[0]["total"]:
                completed.append(self._merge_chain(chain))
                merged_ids.update(c["chunk_id"] for c in chain)
            else:
                # Incomplete chain: release it so it can be regrouped or reported.
                merged_ids.difference_update(c["chunk_id"] for c in chain)

        # Fallback for captures where the predecessor pointer is unusable:
        # group fragments that share a total count and a predecessor id.
        unmerged = [c for c in chunks if c["chunk_id"] not in merged_ids]
        groups: Dict[Tuple[int, str], List[Dict[str, Any]]] = {}
        for chunk in unmerged:
            groups.setdefault((chunk["total"], str(chunk["previous"] or "")), []).append(chunk)

        for (_total, _previous), members in groups.items():
            if len(members) >= members[0]["total"]:
                completed.append(self._merge_chain(members))
                merged_ids.update(c["chunk_id"] for c in members)

        # Anything still unmerged is reported individually so that no evidence
        # is silently discarded.
        leftovers = [c["payload"] for c in chunks if c["chunk_id"] not in merged_ids]
        return completed + leftovers + passthrough

    def _merge_chain(self, chain: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Merge an ordered chunk chain into a single GELF envelope."""
        chain.sort(key=lambda c: c["index"])
        merged: Dict[str, Any] = {}
        messages: List[str] = []
        full_messages: List[str] = []

        for chunk in chain:
            payload = chunk["payload"]
            for field, value in payload.items():
                if field in ("CHUNK", "previous-chunk"):
                    continue
                if field == "short_message" and isinstance(value, str):
                    messages.append(value)
                    continue
                if field == "full_message" and isinstance(value, str):
                    full_messages.append(value)
                    continue
                if isinstance(value, dict) and isinstance(merged.get(field), dict):
                    merged[field] = {**merged[field], **value}
                elif field not in merged:
                    merged[field] = value

        if messages:
            merged["short_message"] = "".join(messages)
        if full_messages:
            merged["full_message"] = "".join(full_messages)
        return merged

    def parse_line(self, line: str, default_source: Optional[str] = None) -> ParsedRecord:
        """Parse one GELF JSON envelope."""
        clean_line = line.strip()
        if not clean_line:
            return ParsedRecord(raw_record=line, parsing_status="FAILED")

        try:
            payload = json.loads(clean_line)
        except Exception:
            return ParsedRecord(
                raw_record=clean_line,
                description=clean_line[:500],
                parsing_status="FAILED",
                extra_fields={"log_format": "gelf", "error": "JSON_PARSE_ERROR"},
            )

        if not is_gelf_payload(payload):
            return ParsedRecord(
                raw_record=clean_line,
                description=clean_line[:500],
                parsing_status="FAILED",
                extra_fields={"log_format": "gelf", "error": "NOT_A_GELF_PAYLOAD"},
            )

        return self._build_record(payload, default_source)

    def parse_stream(
        self,
        stream: TextIO,
        default_source: Optional[str] = "Graylog",
    ) -> Iterator[ParsedRecord]:
        """Parse GELF envelopes, reassembling chunked messages when possible."""
        pending: List[Dict[str, Any]] = []

        for line in stream:
            line_str = line.strip()
            if not line_str:
                continue
            try:
                payload = json.loads(line_str)
            except Exception:
                yield ParsedRecord(
                    raw_record=line_str[:2000],
                    description=line_str[:500],
                    parsing_status="FAILED",
                    extra_fields={"log_format": "gelf", "error": "JSON_PARSE_ERROR"},
                )
                continue

            if not is_gelf_payload(payload):
                yield ParsedRecord(
                    raw_record=line_str[:2000],
                    description=line_str[:500],
                    parsing_status="FAILED",
                    extra_fields={"log_format": "gelf", "error": "NOT_A_GELF_PAYLOAD"},
                )
                continue

            pending.append(payload)

        for payload in self._reassemble_chunks(pending):
            yield self._build_record(payload, default_source)

    def parse(self, content: str, default_source: Optional[str] = "Graylog") -> List[ParsedRecord]:
        """Parse full GELF text into a ParsedRecord list."""
        if not content or not content.strip():
            return []
        return list(self.parse_stream(content.splitlines(True), default_source=default_source))
