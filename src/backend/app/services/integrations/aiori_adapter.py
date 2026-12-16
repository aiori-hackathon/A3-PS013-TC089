"""Bridge between AIORI-IMN measurements and VIGILANCE network events.

AIORI-IMN is an Internet measurement platform (anchors, ping/DNS/traceroute
telemetry). VIGILANCE consumes a measurement snapshot, seals it as evidence, and
normalizes each observation into a NETWORK_RELATED event so it can be correlated
with authentication, firewall and application logs.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.config import settings
from app.models.models import AuditLog, Event, EvidenceFile, Investigation, generate_uuid
from app.services.cache import invalidate_cache
from app.services.normalization.timestamp_normalizer import normalize_timestamp
from app.services.security.signing import assess_source_attestation, build_manifest, sign_payload

SOURCE_NAME = "AIORI-IMN"
MAX_MEASUREMENTS = int(getattr(settings, "AIORI_MAX_MEASUREMENTS", 5000))


def status() -> Dict[str, Any]:
    url = getattr(settings, "AIORI_MEASUREMENTS_URL", "")
    return {
        "source": SOURCE_NAME,
        "configured": bool(url),
        "measurements_url": url or None,
        "token_configured": bool(getattr(settings, "AIORI_API_TOKEN", "")),
        "max_measurements_per_import": MAX_MEASUREMENTS,
        "mapping": {
            "event_type": "AIORI_MEASUREMENT",
            "event_category": "NETWORK_RELATED",
            "raw_payload": "preserved as JSON evidence and in each event's extra_fields",
        },
        "note": (
            "AIORI-IMN measures Internet performance. VIGILANCE correlates those observations "
            "with host and application logs; it does not treat a high RTT as proof of compromise."
        ),
    }


def _pick(payload: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in payload and payload[key] not in (None, ""):
            return payload[key]
    return None


def _target_ip(target: Optional[str]) -> Optional[str]:
    if not target:
        return None
    try:
        ipaddress.ip_address(str(target).strip())
        return str(target).strip()
    except ValueError:
        return None


def normalize_measurement(measurement: Dict[str, Any]) -> Dict[str, Any]:
    timestamp = _pick(measurement, "timestamp", "time", "ts", "measured_at")
    normalized = normalize_timestamp(timestamp)
    target = _pick(measurement, "target", "host", "domain", "destination", "url")
    anchor = _pick(measurement, "anchor", "node", "probe", "vantage_point", "source")
    metric = _pick(measurement, "metric", "measurement", "type") or "network_measurement"
    value = _pick(measurement, "value", "rtt_ms", "rtt", "latency_ms", "latency")
    status_value = _pick(measurement, "status", "result", "success")
    asn = _pick(measurement, "asn", "target_asn", "prefix")

    parts = [f"AIORI measurement {metric}"]
    if target:
        parts.append(f"target={target}")
    if anchor:
        parts.append(f"anchor={anchor}")
    if value is not None:
        parts.append(f"value={value}")
    if status_value is not None:
        parts.append(f"status={status_value}")
    if asn:
        parts.append(f"asn={asn}")
    description = "; ".join(parts)

    failed = str(status_value).lower() in {"fail", "failed", "timeout", "unreachable", "error", "false", "0"}
    return {
        "source_system": SOURCE_NAME,
        "original_timestamp": str(timestamp) if timestamp is not None else None,
        "normalized_timestamp": normalized.get("normalized_utc"),
        "timestamp_status": normalized.get("status", "UNCERTAIN"),
        "event_type": "AIORI_MEASUREMENT",
        "event_category": "NETWORK_RELATED",
        "source_ip": _target_ip(target),
        "dest_ip": None,
        "severity": "LOW" if failed else "INFO",
        "description": description,
        "raw_record": json.dumps(measurement, sort_keys=True, default=str),
        "parsing_status": "OK",
        "extra_fields": json.dumps(
            {
                "aiori_source": SOURCE_NAME,
                "metric": metric,
                "value": value,
                "target": target,
                "anchor": anchor,
                "asn": asn,
                "status": status_value,
                "timestamp_assumptions": normalized.get("assumptions"),
            },
            sort_keys=True,
            default=str,
        ),
    }


def import_measurements(
    db: Session,
    investigation_id: str,
    measurements: List[Dict[str, Any]],
    *,
    actor: str = "INVESTIGATOR",
    source_signature: Optional[str] = None,
    collector_id: Optional[str] = None,
) -> Dict[str, Any]:
    investigation = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not investigation:
        raise ValueError(f"Investigation '{investigation_id}' was not found.")
    if not measurements:
        raise ValueError("At least one AIORI measurement is required.")
    if len(measurements) > MAX_MEASUREMENTS:
        raise ValueError(f"At most {MAX_MEASUREMENTS} measurements may be imported per request.")
    invalid = [index for index, item in enumerate(measurements) if not isinstance(item, dict)]
    if invalid:
        raise ValueError(f"Measurements at indexes {invalid[:10]} are not JSON objects.")

    snapshot = {
        "source": SOURCE_NAME,
        "imported_at": datetime.utcnow().isoformat(),
        "measurement_count": len(measurements),
        "measurements": measurements,
    }
    snapshot_bytes = json.dumps(snapshot, sort_keys=True, default=str).encode("utf-8")
    sha256_hash = hashlib.sha256(snapshot_bytes).hexdigest()

    investigation_storage = Path(settings.EVIDENCE_STORAGE_PATH) / investigation_id
    investigation_storage.mkdir(parents=True, exist_ok=True)
    stored_filename = f"{generate_uuid()}.json"
    stored_path = investigation_storage / stored_filename
    stored_path.write_bytes(snapshot_bytes)

    evidence_id = generate_uuid()
    uploaded_at = datetime.utcnow()
    manifest = build_manifest(
        evidence_id=evidence_id,
        investigation_id=investigation_id,
        original_filename=f"aiori_measurements_{uploaded_at.strftime('%Y%m%dT%H%M%SZ')}.json",
        stored_filename=stored_filename,
        file_size=len(snapshot_bytes),
        sha256_hash=sha256_hash,
        source_system=SOURCE_NAME,
        source_category="Internet Measurement",
        uploaded_at=uploaded_at.isoformat(),
        collector_id=collector_id,
    )
    manifest_signature = sign_payload(manifest)
    source_trust = assess_source_attestation(manifest, source_signature)

    evidence = EvidenceFile(
        id=evidence_id,
        investigation_id=investigation_id,
        original_filename=manifest["original_filename"],
        stored_filename=stored_filename,
        file_size=len(snapshot_bytes),
        sha256_hash=sha256_hash,
        upload_timestamp=uploaded_at,
        source_system=SOURCE_NAME,
        source_category="Internet Measurement",
        file_format="json",
        processing_status="COMPLETED",
        timezone_hint="UTC",
        manifest_version=manifest["manifest_version"],
        manifest_json=json.dumps(manifest, sort_keys=True),
        manifest_signature=manifest_signature,
        source_trust=source_trust,
    )
    db.add(evidence)

    created = 0
    for measurement in measurements:
        normalized = normalize_measurement(measurement)
        db.add(
            Event(
                id=generate_uuid(),
                investigation_id=investigation_id,
                evidence_id=evidence_id,
                **normalized,
            )
        )
        created += 1

    db.add(
        AuditLog(
            investigation_id=investigation_id,
            evidence_id=evidence_id,
            action="AIORI_IMPORT",
            actor=actor,
            timestamp=datetime.utcnow(),
            details=json.dumps(
                {
                    "source": SOURCE_NAME,
                    "measurements_received": len(measurements),
                    "events_created": created,
                    "sha256": sha256_hash,
                    "manifest_signature": manifest_signature,
                    "source_trust": source_trust,
                    "collector_id": collector_id,
                },
                sort_keys=True,
            ),
        )
    )
    db.commit()
    invalidate_cache()

    return {
        "investigation_id": investigation_id,
        "evidence_id": evidence_id,
        "source": SOURCE_NAME,
        "measurements_received": len(measurements),
        "events_created": created,
        "sha256": sha256_hash,
        "manifest_signature": manifest_signature,
        "source_trust": source_trust,
        "status": "IMPORTED",
    }


def fetch_remote_measurements(limit: Optional[int] = None) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    url = getattr(settings, "AIORI_MEASUREMENTS_URL", "")
    if not url:
        raise ValueError("AIORI_MEASUREMENTS_URL is not configured.")
    if limit:
        separator = "&" if "?" in url else "?"
        url = f"{url}{separator}limit={max(1, min(int(limit), MAX_MEASUREMENTS))}"

    headers = {"Accept": "application/json", "User-Agent": "VIGILANCE-AIORI-Bridge/1.0"}
    token = getattr(settings, "AIORI_API_TOKEN", "")
    if token:
        headers["Authorization"] = f"Bearer {token}"
        headers["X-API-Key"] = token

    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(
            request, timeout=float(getattr(settings, "AIORI_TIMEOUT_SECONDS", 12))
        ) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise ValueError(f"AIORI measurement fetch failed: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"AIORI measurement response was not JSON: {exc}") from exc

    if isinstance(payload, list):
        measurements = payload
    elif isinstance(payload, dict):
        measurements = (
            payload.get("measurements")
            or payload.get("results")
            or payload.get("data")
            or []
        )
    else:
        measurements = []
    if not isinstance(measurements, list):
        raise ValueError("AIORI response did not contain a measurement list.")

    return measurements[:MAX_MEASUREMENTS], {
        "source_url": url,
        "measurements_received": len(measurements),
    }
