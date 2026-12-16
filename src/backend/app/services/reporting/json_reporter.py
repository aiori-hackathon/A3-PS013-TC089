"""Forensic JSON report generator.

Emits the same shared forensic report data model used by the PDF renderer so
JSON, PDF, and CSV outputs stay consistent for one investigation snapshot.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy.orm import Session

from app.config import settings
from app.models.models import InvestigationReport, generate_uuid
from app.services.reporting.forensic_report import REPORT_VERSION, build_report_data


def generate_json_report(
    investigation_id: str,
    db: Session,
    report_type: str = "full",
    include_raw_events: bool = False,
    max_events: Optional[int] = None,
    max_alerts: Optional[int] = None,
) -> InvestigationReport:
    data = build_report_data(
        investigation_id,
        db,
        report_type=report_type,
        include_raw_events=include_raw_events,
        max_events=max_events,
        max_alerts=max_alerts,
    )
    data["report_metadata"]["report_format"] = "JSON"
    data["report_metadata"]["report_version"] = REPORT_VERSION
    data["report_metadata"]["generated_at"] = datetime.now(timezone.utc).isoformat()

    reports_dir = Path(settings.REPORTS_PATH)
    reports_dir.mkdir(parents=True, exist_ok=True)

    inv = data["investigation"]
    timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    report_filename = f"report_{inv['id'][:8]}_{timestamp_str}_{report_type}.json"
    report_path = reports_dir / report_filename

    json_str = json.dumps(data, indent=2, default=str)
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(json_str)

    report_record = InvestigationReport(
        id=generate_uuid(),
        investigation_id=investigation_id,
        format="json",
        file_path=str(report_path.resolve()),
        generated_at=datetime.now(timezone.utc),
        file_size=len(json_str.encode("utf-8")),
    )
    db.add(report_record)
    db.commit()
    db.refresh(report_record)
    return report_record