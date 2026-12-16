from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List
import hashlib
import json
import random
import uuid


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_z(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def stable_id(prefix: str = "evt") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


@dataclass
class GeneratedRecord:
    raw: str
    format: str
    source: str
    event_id: str
    timestamp: str
    scenario: str
    severity: str
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def sha256(self) -> str:
        return sha256_text(self.raw)


class BaseGenerator:
    format_name = "generic"
    extension = ".log"

    def __init__(self, seed: int | None = None):
        self.rng = random.Random(seed)

    def render(self, event: Dict[str, Any]) -> str:
        raise NotImplementedError

    def generate(self, events: List[Dict[str, Any]], source: str, scenario: str) -> List[GeneratedRecord]:
        out: List[GeneratedRecord] = []
        for ev in events:
            raw = self.render(ev)
            out.append(GeneratedRecord(
                raw=raw,
                format=self.format_name,
                source=source,
                event_id=str(ev.get("event_id") or stable_id()),
                timestamp=str(ev.get("timestamp") or ""),
                scenario=scenario,
                severity=str(ev.get("severity", "low")),
                metadata={"template": ev.get("template"), "attack": ev.get("attack", False)},
            ))
        return out
