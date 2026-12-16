from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
import json
import uuid

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..config.settings import GENERATED_DIR, ORIGINALS_DIR, TAMPERED_DIR, VIGILANCE_API_BASE, VIGILANCE_WEB_BASE
from ..generators.base import GeneratedRecord, sha256_text, stable_id
from ..generators.formats import CsvGenerator, GENERATORS, csv_header_for, vigilance_format_hint
from ..scenarios.definitions import SCENARIOS, build_scenario, FORMAT_ALIASES
from ..streaming.manager import StreamJob, stream_manager
from ..tampering.engine import tamper_record

router = APIRouter()


class GenerateRequest(BaseModel):
    scenario: str = "normal_activity"
    format: str = "syslog"
    volume: int = Field(20, ge=1, le=5000)
    rate_per_second: float = Field(2.0, ge=0.1, le=200)
    source_name: str = "demo-source"
    start_time: Optional[str] = None


class GenerateResponse(BaseModel):
    batch_id: str
    scenario: str
    format: str
    source_name: str
    count: int
    records: List[Dict[str, Any]]
    file_name: str
    file_path: str


class ExportRequest(GenerateRequest):
    pass


class PushRequest(BaseModel):
    investigation_id: str
    source_name: str = "demo-source"
    format: str = "syslog"
    records: List[Dict[str, Any]]
    timezone_hint: Optional[str] = Field(None, max_length=50)
    reference_year: Optional[int] = Field(None, ge=1970, le=9999)
    clock_skew_seconds: int = Field(0, ge=-86400, le=86400)


class TamperRequest(BaseModel):
    raw: str
    tamper_type: str
    format: str = "syslog"


class TamperPushRequest(BaseModel):
    investigation_id: str
    source_name: str = "tamper-lab"
    format: str = "syslog"
    original_raw: str
    modified_raw: str
    expected_original_hash: str
    metadata: Dict[str, Any] = Field(default_factory=dict)
    timezone_hint: Optional[str] = Field(None, max_length=50)
    reference_year: Optional[int] = Field(None, ge=1970, le=9999)
    clock_skew_seconds: int = Field(0, ge=-86400, le=86400)


class ScenarioStartRequest(GenerateRequest):
    investigation_id: str
    batch_size: int = Field(5, ge=1, le=200)
    timezone_hint: Optional[str] = Field(None, max_length=50)
    reference_year: Optional[int] = Field(None, ge=1970, le=9999)
    clock_skew_seconds: int = Field(0, ge=-86400, le=86400)


def _gen(req: GenerateRequest) -> tuple[str, str, List[GeneratedRecord], str]:
    fmt_key = FORMAT_ALIASES.get(req.format, req.format)
    if fmt_key not in GENERATORS:
        raise HTTPException(status_code=400, detail=f"Unsupported format '{req.format}'")
    scenario = build_scenario(req.scenario, volume=req.volume, rate=req.rate_per_second, fmt=fmt_key)
    gen = GENERATORS[fmt_key]()
    records = gen.generate(scenario["events"], source=req.source_name, scenario=req.scenario)
    batch_id = stable_id("batch")
    file_name = f"{req.scenario}_{fmt_key}_{batch_id}{gen.extension}"
    return batch_id, fmt_key, records, file_name


def _write_file(file_name: str, fmt_key: str, records: List[GeneratedRecord], folder: Path) -> Path:
    path = folder / file_name
    if fmt_key == "csv":
        content = CsvGenerator.header + "\n" + "\n".join(r.raw for r in records) + "\n"
    elif fmt_key == "json":
        content = "[\n" + ",\n".join(r.raw for r in records) + "\n]\n"
    elif fmt_key == "windows_event_xml":
        body = "\n".join(r.raw for r in records)
        content = "<Events>\n" + body + "\n</Events>\n"
    else:
        content = "\n".join(r.raw for r in records) + "\n"
    path.write_text(content, encoding="utf-8")
    return path


def _record_dict(r: GeneratedRecord) -> Dict[str, Any]:
    return {
        "event_id": r.event_id,
        "raw": r.raw,
        "format": r.format,
        "source": r.source,
        "timestamp": r.timestamp,
        "scenario": r.scenario,
        "severity": r.severity,
        "sha256": r.sha256,
        "metadata": r.metadata,
    }


@router.get("/health")
def health():
    return {"status": "ok", "service": "vigilance-log-generator"}


@router.get("/config")
def config():
    return {
        "vigilance_api_base": VIGILANCE_API_BASE,
        "vigilance_web_base": VIGILANCE_WEB_BASE,
        "supported_formats": list(GENERATORS.keys()),
    }


@router.get("/investigations")
async def vigilance_investigations():
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.get(f"{VIGILANCE_API_BASE}/investigations")
        if resp.status_code >= 400:
            raise HTTPException(status_code=502, detail={"vigilance_status": resp.status_code, "vigilance_body": resp.text})
        return resp.json()


@router.get("/scenarios")
def list_scenarios():
    return [s.__dict__ for s in SCENARIOS]


@router.get("/formats")
def list_formats():
    return {
        "formats": [
            {"id": k, "label": k.replace('_', ' ').title()} for k in GENERATORS.keys()
        ]
    }


@router.post("/generate", response_model=GenerateResponse)
def generate_logs(req: GenerateRequest):
    batch_id, fmt_key, records, file_name = _gen(req)
    path = _write_file(file_name, fmt_key, records, GENERATED_DIR)
    # also save original copy for tamper reference
    _write_file(file_name, fmt_key, records, ORIGINALS_DIR)
    return GenerateResponse(
        batch_id=batch_id,
        scenario=req.scenario,
        format=fmt_key,
        source_name=req.source_name,
        count=len(records),
        records=[_record_dict(r) for r in records],
        file_name=file_name,
        file_path=str(path),
    )


@router.post("/export")
def export_logs(req: ExportRequest):
    batch_id, fmt_key, records, file_name = _gen(req)
    path = _write_file(file_name, fmt_key, records, GENERATED_DIR)
    _write_file(file_name, fmt_key, records, ORIGINALS_DIR)
    return {"batch_id": batch_id, "file_name": file_name, "file_path": str(path), "count": len(records), "format": fmt_key}


@router.post("/push/vigilance")
async def push_to_vigilance(req: PushRequest):
    # accept either prebuilt record dicts or raw strings
    records = []
    for r in req.records:
        raw = r.get("raw") if isinstance(r, dict) else str(r)
        if raw and str(raw).strip():
            records.append({
                "raw": raw,
                "event_id": r.get("event_id") if isinstance(r, dict) else None,
                "source": r.get("source", req.source_name) if isinstance(r, dict) else req.source_name,
                "format": r.get("format", req.format) if isinstance(r, dict) else req.format,
                "metadata": r.get("metadata", {}) if isinstance(r, dict) else {},
            })
    if not records:
        raise HTTPException(status_code=400, detail="No records to push")
    fmt_key = FORMAT_ALIASES.get(req.format, req.format)
    payload = {
        "investigation_id": req.investigation_id,
        "source_name": req.source_name,
        "source_path": f"stream://{req.source_name}",
        "mode": "PUSH",
        "format_hint": vigilance_format_hint(fmt_key),
        "csv_header": csv_header_for(fmt_key),
        "records": records,
        "timezone_hint": req.timezone_hint,
        "reference_year": req.reference_year,
        "clock_skew_seconds": req.clock_skew_seconds,
    }
    async with httpx.AsyncClient(timeout=60.0) as client:
        resp = await client.post(f"{VIGILANCE_API_BASE}/live/push", json=payload)
        if resp.status_code >= 400:
            raise HTTPException(status_code=502, detail={"vigilance_status": resp.status_code, "vigilance_body": resp.text})
        return resp.json()


@router.post("/tamper")
def tamper(req: TamperRequest):
    try:
        result = tamper_record(req.raw, req.tamper_type, req.format)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
    # store tampered file
    name = f"tampered_{stable_id()}.log"
    (TAMPERED_DIR / name).write_text(result.modified_raw + ("\n" if result.modified_raw else ""), encoding="utf-8")
    return result.to_dict() | {"tampered_file": str(TAMPERED_DIR / name)}


@router.post("/tamper/push")
async def tamper_push(req: TamperPushRequest):
    payload = {
        "investigation_id": req.investigation_id,
        "source_name": req.source_name,
        "original_raw": req.original_raw,
        "modified_raw": req.modified_raw,
        "expected_original_hash": req.expected_original_hash,
        "format_hint": vigilance_format_hint(FORMAT_ALIASES.get(req.format, req.format)),
        "csv_header": csv_header_for(FORMAT_ALIASES.get(req.format, req.format)),
        "metadata": req.metadata,
        "timezone_hint": req.timezone_hint,
        "reference_year": req.reference_year,
        "clock_skew_seconds": req.clock_skew_seconds,
    }
    async with httpx.AsyncClient(timeout=60.0) as client:
        resp = await client.post(f"{VIGILANCE_API_BASE}/live/tamper-check", json=payload)
        if resp.status_code >= 400:
            raise HTTPException(status_code=502, detail={"vigilance_status": resp.status_code, "vigilance_body": resp.text})
        return resp.json()


@router.post("/scenario/start")
async def scenario_start(req: ScenarioStartRequest):
    batch_id, fmt_key, records, file_name = _gen(req)
    _write_file(file_name, fmt_key, records, GENERATED_DIR)
    _write_file(file_name, fmt_key, records, ORIGINALS_DIR)
    job = StreamJob(
        id=stable_id("stream"),
        scenario=req.scenario,
        source=req.source_name,
        format=fmt_key,
        rate_per_second=req.rate_per_second,
        total=len(records),
    )
    await stream_manager.start(
        job,
        records,
        f"{VIGILANCE_API_BASE}/live/push",
        req.investigation_id,
        batch_size=req.batch_size,
        format_hint=vigilance_format_hint(fmt_key),
        csv_header=csv_header_for(fmt_key),
        timezone_hint=req.timezone_hint,
        reference_year=req.reference_year,
        clock_skew_seconds=req.clock_skew_seconds,
    )
    return {"job": job.__dict__, "batch_id": batch_id, "file_name": file_name, "count": len(records)}


@router.post("/scenario/pause/{job_id}")
async def scenario_pause(job_id: str):
    job = stream_manager.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    await stream_manager.pause(job_id)
    return {"job": job.__dict__}


@router.post("/scenario/resume/{job_id}")
async def scenario_resume(job_id: str):
    job = stream_manager.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    await stream_manager.resume(job_id)
    return {"job": job.__dict__}


@router.post("/scenario/stop/{job_id}")
async def scenario_stop(job_id: str):
    job = stream_manager.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    await stream_manager.stop(job_id)
    return {"job": job.__dict__}


@router.get("/scenario/jobs")
def scenario_jobs():
    return {"jobs": [j.__dict__ for j in stream_manager.list()]}


@router.get("/scenario/jobs/{job_id}")
def scenario_job(job_id: str):
    job = stream_manager.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    return {"job": job.__dict__}
