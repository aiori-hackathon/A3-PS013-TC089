"""Evidence manifest signing and offline verification helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Any, Dict, Optional

from app.config import BACKEND_DIR, settings

MANIFEST_VERSION = "evidence-manifest-v1"
SIGNATURE_ALGORITHM = "HMAC-SHA256"


def _default_key_path() -> Path:
    configured = getattr(settings, "EVIDENCE_SIGNING_KEY_PATH", "")
    if configured:
        return Path(configured)
    return BACKEND_DIR / ".secrets" / "evidence_signing.key"


def signing_key() -> bytes:
    """Load the server signing key, creating a local 32-byte key on first use."""
    configured = getattr(settings, "EVIDENCE_SIGNING_KEY", "")
    if configured:
        return configured.encode("utf-8")
    path = _default_key_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        value = path.read_text(encoding="utf-8").strip()
        if value:
            return value.encode("utf-8")
    value = secrets.token_hex(32)
    path.write_text(value, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return value.encode("utf-8")


def canonical_bytes(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def sign_payload(payload: Dict[str, Any], key: Optional[bytes] = None) -> str:
    return hmac.new(key or signing_key(), canonical_bytes(payload), hashlib.sha256).hexdigest()


def verify_payload(payload: Dict[str, Any], signature: str, key: Optional[bytes] = None) -> bool:
    if not signature:
        return False
    expected = sign_payload(payload, key=key)
    return hmac.compare_digest(expected, signature.strip().lower())


def build_manifest(
    *,
    evidence_id: str,
    investigation_id: str,
    original_filename: str,
    stored_filename: str,
    file_size: int,
    sha256_hash: str,
    source_system: Optional[str] = None,
    source_category: Optional[str] = None,
    uploaded_at: Optional[str] = None,
    collector_id: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "manifest_version": MANIFEST_VERSION,
        "evidence_id": evidence_id,
        "investigation_id": investigation_id,
        "original_filename": original_filename,
        "stored_filename": stored_filename,
        "file_size": int(file_size),
        "sha256": sha256_hash.lower(),
        "source_system": source_system,
        "source_category": source_category,
        "uploaded_at": uploaded_at,
        "collector_id": collector_id,
        "signature_algorithm": SIGNATURE_ALGORITHM,
    }


def assess_source_attestation(manifest: Dict[str, Any], source_signature: Optional[str]) -> str:
    """Classify whether the collector's source attestation is verifiable.

    The server cannot prove that an upstream source log was truthful before it was
    received. This check proves only whether the submitting collector signed the
    exact manifest bytes with the shared source-attestation key.
    """
    if not source_signature:
        return "NOT_PROVIDED"
    source_key = getattr(settings, "SOURCE_ATTESTATION_KEY", "")
    if not source_key:
        return "SOURCE_KEY_NOT_CONFIGURED"
    return (
        "VERIFIED_SOURCE"
        if verify_payload(manifest, source_signature, key=source_key.encode("utf-8"))
        else "SIGNATURE_MISMATCH"
    )


def manifest_response(manifest: Dict[str, Any], signature: str, source_trust: str) -> Dict[str, Any]:
    return {
        **manifest,
        "server_signature": signature,
        "source_trust": source_trust,
        "server_signature_valid": verify_payload(manifest, signature),
    }
