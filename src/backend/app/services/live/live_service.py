"""Multi-source live tail and replay ingestion with sealed batch evidence."""

import json
import logging
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from sqlalchemy.orm import Session

from app.config import settings
from app.database import SessionLocal
from app.models.models import AuditLog, LiveSource
from app.services.cache import invalidate_cache
from app.services.hashing.hasher import calculate_sha256_bytes
from app.services.ingestion.ingestor import IngestionService, detect_file_format_bytes


logger = logging.getLogger(__name__)


class LiveIngestionWorker:
    """Background poller that seals and ingests incremental log batches."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.running = False

    @staticmethod
    def source_root() -> Path:
        return Path(settings.LIVE_SOURCE_ROOT).resolve()

    @classmethod
    def validate_source_path(cls, source_path: str) -> Path:
        candidate = Path(source_path).expanduser()
        if not candidate.is_absolute():
            candidate = cls.source_root() / candidate
        resolved = candidate.resolve()
        root = cls.source_root()
        if resolved != root and root not in resolved.parents:
            raise ValueError(f"Source path must stay inside {root}")
        if not resolved.is_file():
            raise ValueError(f"Source file does not exist: {resolved}")
        return resolved

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run,
            name="vigilance-live-ingestion",
            daemon=True,
        )
        self._thread.start()
        self.running = True

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
        self.running = False

    def status(self) -> Dict[str, object]:
        return {
            "running": bool(self._thread and self._thread.is_alive()),
            "poll_seconds": settings.LIVE_POLL_SECONDS,
            "source_root": str(self.source_root()),
        }

    def _run(self) -> None:
        while not self._stop.is_set():
            db = SessionLocal()
            try:
                sources = (
                    db.query(LiveSource)
                    .filter(LiveSource.status == "ACTIVE")
                    .order_by(LiveSource.created_at.asc())
                    .all()
                )
                interval = settings.LIVE_POLL_SECONDS
                for source in sources:
                    try:
                        self._poll_source(db, source)
                        source.last_error = None
                    except Exception as exc:
                        db.rollback()
                        source.status = "ERROR"
                        source.last_error = str(exc)[:1000]
                        logger.exception("Live source %s failed", source.id)
                    interval = min(interval, float(source.poll_seconds or interval))
                    db.commit()
                self._stop.wait(max(0.5, interval))
            except Exception:
                db.rollback()
                logger.exception("Live ingestion worker tick failed")
                self._stop.wait(max(0.5, settings.LIVE_POLL_SECONDS))
            finally:
                db.close()

    def _read_lines(self, source: LiveSource) -> List[str]:
        path = self.validate_source_path(source.source_path)
        if path.suffix.lower() == ".json":
            payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            items = payload if isinstance(payload, list) else [payload]
            return [json.dumps(item, separators=(",", ":")) for item in items if isinstance(item, dict)]

        with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            return [line.rstrip("\r\n") for line in handle if line.strip()]

    @staticmethod
    def _csv_header(path: Path) -> Optional[str]:
        with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            for line in handle:
                candidate = line.rstrip("\r\n")
                if candidate.strip():
                    return candidate
        return None

    def _poll_source(self, db: Session, source: LiveSource) -> None:
        if source.mode == "PUSH":
            # PUSH sources receive records via the API; the worker does not poll files.
            return
        if source.mode == "REPLAY":
            lines = self._read_lines(source)
            start = int(source.replay_index or 0)
            selected = lines[start : start + int(source.batch_lines)]
            next_cursor = start + len(selected)
        else:
            path = self.validate_source_path(source.source_path)
            size = path.stat().st_size
            offset = int(source.offset or 0)
            if size < offset:
                offset = 0
            if offset >= size:
                source.last_seen_at = None
                return

            batch_limit = max(1, int(source.batch_lines))
            max_bytes = max(1, int(settings.LIVE_MAX_BYTES_PER_TICK))
            selected: List[str] = []
            consumed = 0
            with path.open("rb") as handle:
                handle.seek(offset)
                while len(selected) < batch_limit and consumed < max_bytes:
                    raw_line = handle.readline()
                    if not raw_line:
                        break
                    consumed += len(raw_line)
                    decoded = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                    if decoded.strip():
                        selected.append(decoded)
            next_cursor = offset + consumed

        if not selected:
            if source.mode == "TAIL":
                source.offset = next_cursor
            return

        self._seal_and_ingest(db, source, selected)

        if source.mode == "REPLAY":
            source.replay_index = next_cursor
            if source.replay_index >= len(lines):
                source.replay_index = 0
        else:
            source.offset = next_cursor
        source.last_seen_at = source.last_seen_at or datetime.utcnow()

    def _seal_and_ingest(self, db: Session, source: LiveSource, lines: List[str]) -> None:
        hint = (source.format_hint or "").lower().lstrip(".")
        is_csv = hint == "csv" or (not hint and Path(source.source_path).suffix.lower() == ".csv")
        sealed_lines = list(lines)
        if is_csv:
            header = self._csv_header(self.validate_source_path(source.source_path))
            if header is not None and (not sealed_lines or sealed_lines[0] != header):
                sealed_lines.insert(0, header)

        content = ("\n".join(sealed_lines) + "\n").encode("utf-8")
        sha256 = calculate_sha256_bytes(content)
        detected_format = hint
        if not detected_format:
            detected_format = detect_file_format_bytes(content[:4096], filename=source.name)
        if not detected_format:
            detected_format = "syslog"
        if detected_format.startswith("."):
            detected_format = detected_format[1:]

        batch_number = int(source.batches_sealed or 0) + 1
        batch_dir = (
            Path(settings.EVIDENCE_STORAGE_PATH)
            / source.investigation_id
            / "live"
            / source.id
        )
        batch_dir.mkdir(parents=True, exist_ok=True)
        stored = batch_dir / f"batch_{batch_number:06d}.log"
        stored.write_bytes(content)
        os.chmod(stored, 0o444)

        timezone_hint = source.timezone_hint
        reference_year = source.reference_year
        clock_skew_seconds = int(source.clock_skew_seconds or 0)

        service = IngestionService(db)
        evidence, job = service.register_stored_file(
            investigation_id=source.investigation_id,
            stored_filename=str(stored.relative_to(Path(settings.EVIDENCE_STORAGE_PATH) / source.investigation_id)),
            original_filename=f"{source.name}-batch-{batch_number:06d}.log",
            file_size=len(content),
            sha256_hash=sha256,
            detected_format=detected_format,
            source_system=source.name,
            source_category="Live Source",
            timezone_hint=timezone_hint,
            reference_year=reference_year,
            clock_skew_seconds=clock_skew_seconds,
            actor="LIVE_INGEST",
        )
        db.add(
            AuditLog(
                investigation_id=source.investigation_id,
                evidence_id=evidence.id,
                action="LIVE_BATCH_SEALED",
                actor="LIVE_INGEST",
                details=json.dumps(
                    {
                        "source_id": source.id,
                        "source_name": source.name,
                        "mode": source.mode,
                        "batch": batch_number,
                        "lines": len(sealed_lines),
                        "sha256": sha256,
                        "bytes": len(content),
                        "timezone_hint": timezone_hint,
                        "reference_year": reference_year,
                        "clock_skew_seconds": clock_skew_seconds,
                    },
                    default=str,
                ),
            )
        )
        db.commit()

        service.process_evidence(
            evidence_id=evidence.id,
            job_id=job.id,
            source_system=source.name,
            timezone_hint=timezone_hint,
            reference_year=reference_year,
            clock_skew_seconds=clock_skew_seconds,
        )
        db.refresh(job)
        source.batches_sealed = batch_number
        source.events_ingested = int(source.events_ingested or 0) + int(job.parsed_ok or 0)
        invalidate_cache()


live_worker = LiveIngestionWorker()
