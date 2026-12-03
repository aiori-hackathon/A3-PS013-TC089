import re


IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F:]+\b")
BLOCK_RE = re.compile(r"\bblk_-?\d+\b", re.IGNORECASE)
HEX_RE = re.compile(r"\b0x[0-9a-f]+\b|\b[0-9a-f]{12,}\b", re.IGNORECASE)
NUM_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
WS_RE = re.compile(r"\s+")


def _token(prefix: str, value: object) -> str:
    text = WS_RE.sub("_", str(value or "").strip().lower())
    text = re.sub(r"[^a-z0-9_]+", "_", text).strip("_")
    return f"{prefix}_{text}" if text else ""


def normalize_log_text(
    text: str,
    source_system: object = None,
    event_type: object = None,
    event_category: object = None,
    severity: object = None,
) -> str:
    raw = WS_RE.sub(" ", str(text or "")).strip()
    raw = IPV4_RE.sub(" ipaddr ", raw)
    raw = IPV6_RE.sub(" ipaddr ", raw)
    raw = BLOCK_RE.sub(" blockid ", raw)
    raw = HEX_RE.sub(" hexval ", raw)
    raw = NUM_RE.sub(" num ", raw)
    raw = raw.lower()
    prefix = [
        _token("source", source_system),
        _token("type", event_type),
        _token("category", event_category),
        _token("severity", severity),
    ]
    return " ".join([item for item in prefix if item] + [raw]).strip()
