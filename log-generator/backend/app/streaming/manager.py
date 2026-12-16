from __future__ import annotations
import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import httpx

from ..generators.base import GeneratedRecord


@dataclass
class StreamJob:
    id: str
    status: str = "running"  # running|paused|stopped|completed|error
    scenario: str = ""
    source: str = ""
    format: str = ""
    rate_per_second: float = 1.0
    total: int = 0
    sent: int = 0
    last_hash: Optional[str] = None
    last_error: Optional[str] = None
    evidence_ids: List[str] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class StreamManager:
    def __init__(self):
        self.jobs: Dict[str, StreamJob] = {}
        self.tasks: Dict[str, asyncio.Task] = {}
        self.pause_events: Dict[str, asyncio.Event] = {}
        self.stop_flags: Dict[str, bool] = {}
        self._lock = asyncio.Lock()

    def list(self) -> List[StreamJob]:
        return list(self.jobs.values())

    def get(self, job_id: str) -> Optional[StreamJob]:
        return self.jobs.get(job_id)

    async def start(
        self,
        job: StreamJob,
        records: List[GeneratedRecord],
        push_url: str,
        investigation_id: str,
        batch_size: int = 5,
        format_hint: Optional[str] = None,
        csv_header: Optional[str] = None,
        timezone_hint: Optional[str] = None,
        reference_year: Optional[int] = None,
        clock_skew_seconds: int = 0,
    ) -> StreamJob:
        async with self._lock:
            self.jobs[job.id] = job
            self.pause_events[job.id] = asyncio.Event()
            self.pause_events[job.id].set()  # running
            self.stop_flags[job.id] = False
        task = asyncio.create_task(
            self._run(
                job,
                records,
                push_url,
                investigation_id,
                batch_size,
                format_hint=format_hint,
                csv_header=csv_header,
                timezone_hint=timezone_hint,
                reference_year=reference_year,
                clock_skew_seconds=clock_skew_seconds,
            )
        )
        self.tasks[job.id] = task
        return job

    async def pause(self, job_id: str):
        job = self.jobs[job_id]
        job.status = "paused"
        self.pause_events[job_id].clear()

    async def resume(self, job_id: str):
        job = self.jobs[job_id]
        job.status = "running"
        self.pause_events[job_id].set()

    async def stop(self, job_id: str):
        self.stop_flags[job_id] = True
        self.pause_events[job_id].set()
        job = self.jobs.get(job_id)
        if job and job.status not in ("completed", "error"):
            job.status = "stopped"

    async def _run(
        self,
        job: StreamJob,
        records: List[GeneratedRecord],
        push_url: str,
        investigation_id: str,
        batch_size: int,
        format_hint: Optional[str] = None,
        csv_header: Optional[str] = None,
        timezone_hint: Optional[str] = None,
        reference_year: Optional[int] = None,
        clock_skew_seconds: int = 0,
    ):
        delay = 1.0 / max(job.rate_per_second, 0.1)
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                i = 0
                while i < len(records):
                    if self.stop_flags.get(job.id):
                        if job.status != "stopped":
                            job.status = "stopped"
                        return
                    await self.pause_events[job.id].wait()
                    if self.stop_flags.get(job.id):
                        job.status = "stopped"
                        return
                    chunk = records[i:i+batch_size]
                    payload = {
                        "investigation_id": investigation_id,
                        "source_name": job.source,
                        "source_path": f"stream://{job.source}",
                        "mode": "PUSH",
                        "format_hint": format_hint or job.format,
                        "csv_header": csv_header,
                        "records": [{"raw": r.raw, "event_id": r.event_id, "source": r.source, "format": r.format, "metadata": r.metadata} for r in chunk],
                        "timezone_hint": timezone_hint,
                        "reference_year": reference_year,
                        "clock_skew_seconds": clock_skew_seconds,
                    }
                    resp = await client.post(push_url, json=payload)
                    resp.raise_for_status()
                    data = resp.json()
                    job.sent += len(chunk)
                    job.last_hash = data.get("sha256")
                    if data.get("evidence_id"):
                        job.evidence_ids.append(data["evidence_id"])
                    i += len(chunk)
                    await asyncio.sleep(delay * len(chunk))
            job.status = "completed"
        except Exception as e:
            job.status = "error"
            job.last_error = str(e)


stream_manager = StreamManager()
