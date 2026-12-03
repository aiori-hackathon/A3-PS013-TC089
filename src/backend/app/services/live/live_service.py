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
from app.services.detection.ml_detection import run_ml_detection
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

    def _poll_source(self, db: Session, source: LiveSource) -> None:
        lines = self._read_lines(source)
        if source.mode == "REPLAY":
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
            with path.open("rb") as handle:
                handle.seek(offset)
                raw = handle.read(int(settings.LIVE_MAX_BYTES_PER_TICK))
                offset = handle.tell()
            selected = [line.decode("utf-8", errors="replace").rstrip("\r\n") for line in raw.splitlines() if line.strip()]
            selected = selected[: int(source.batch_lines)]
            consumed_bytes = sum(len(line.encode("utf-8")) + 1 for line in selected)
            next_cursor = max(int(source.offset or 0), offset - (len(raw) - consumed_bytes))

        if not selected:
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
        content = ("\n".join(lines) + "\n").encode("utf-8")
        sha256 = calculate_sha256_bytes(content)
        detected_format = (source.format_hint or "").lower()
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
                        "lines": len(lines),
                        "sha256": sha256,
                        "bytes": len(content),
                    }
                ),
            )
        )
        db.commit()

        service.process_evidence(
            evidence_id=evidence.id,
            job_id=job.id,
            source_system=source.name,
        )
        db.refresh(job)
        source.batches_sealed = batch_number
        source.events_ingested = int(source.events_ingested or 0) + int(job.parsed_ok or 0)

        if settings.LIVE_AUTO_ANALYZE:
            run_ml_detection(source.investigation_id, db)
        invalidate_cache()


live_worker = LiveIngestionWorker()
