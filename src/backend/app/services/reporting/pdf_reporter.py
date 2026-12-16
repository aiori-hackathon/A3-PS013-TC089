"""Professional forensic PDF report generator using ReportLab.

Renders the shared forensic report data model (app.services.reporting.
forensic_report.build_report_data) into a multi-section incident-response
deliverable with a cover page, table of contents, headers/footers, page
numbers, repeating table headers, severity indicators, distribution charts,
and appendices.
"""

import hashlib
import html
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    HRFlowable,
    KeepTogether,
    LongTable,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents
from sqlalchemy.orm import Session

from app.config import settings
from app.models.models import InvestigationReport, generate_uuid
from app.services.reporting.forensic_report import REPORT_VERSION, build_report_data

DARK = HexColor("#0f172a")
SLATE = HexColor("#1e293b")
TEXT = HexColor("#334155")
MUTED = HexColor("#64748b")
BORDER = HexColor("#cbd5e1")
LIGHT = HexColor("#f8fafc")
ACCENT = HexColor("#38bdf8")
RED = HexColor("#dc2626")
ORANGE = HexColor("#ea580c")
AMBER = HexColor("#ca8a04")
BLUE = HexColor("#2563eb")
GREEN = HexColor("#16a34a")

SEVERITY_COLORS = {
    "CRITICAL": RED,
    "HIGH": ORANGE,
    "MEDIUM": AMBER,
    "LOW": BLUE,
    "INFO": MUTED,
}

TIMELINE_ROW_LIMIT = 100
MAX_SHOWN_EVENT_IDS = 3

BRAND = "VIGILANCE"
TAGLINE = "DIGITAL FORENSICS PLATFORM"
CLASSIFICATION = "CONFIDENTIAL"

STYLES: Dict[str, ParagraphStyle] = {
    "cover_brand": ParagraphStyle(
        "cover_brand", fontName="Helvetica-Bold", fontSize=32, leading=38,
        textColor=ACCENT, alignment=1,
    ),
    "cover_tagline": ParagraphStyle(
        "cover_tagline", fontName="Helvetica", fontSize=10, leading=14,
        textColor=MUTED, alignment=1,
    ),
    "cover_title": ParagraphStyle(
        "cover_title", fontName="Helvetica-Bold", fontSize=20, leading=26,
        textColor=DARK, alignment=1,
    ),
    "cover_subtitle": ParagraphStyle(
        "cover_subtitle", fontName="Helvetica", fontSize=12, leading=16,
        textColor=TEXT, alignment=1,
    ),
    "cover_notice": ParagraphStyle(
        "cover_notice", fontName="Helvetica-Oblique", fontSize=8.5, leading=12,
        textColor=MUTED, alignment=1,
    ),
    "toc_title": ParagraphStyle(
        "toc_title", fontName="Helvetica-Bold", fontSize=16, leading=20,
        textColor=DARK, spaceAfter=10,
    ),
    "toc1": ParagraphStyle(
        "toc1", fontName="Helvetica-Bold", fontSize=10, leading=15,
        textColor=DARK,
    ),
    "toc2": ParagraphStyle(
        "toc2", fontName="Helvetica", fontSize=9, leading=13,
        textColor=TEXT, leftIndent=18,
    ),
    "h1": ParagraphStyle(
        "TOCH1", fontName="Helvetica-Bold", fontSize=13, leading=17,
        textColor=DARK, spaceBefore=16, spaceAfter=7,
    ),
    "h2": ParagraphStyle(
        "TOCH2", fontName="Helvetica-Bold", fontSize=10.5, leading=14,
        textColor=SLATE, spaceBefore=10, spaceAfter=5,
    ),
    "body": ParagraphStyle(
        "body", fontName="Helvetica", fontSize=8.5, leading=12,
        textColor=TEXT, spaceAfter=5,
    ),
    "body_small": ParagraphStyle(
        "body_small", fontName="Helvetica", fontSize=7.5, leading=10.5,
        textColor=MUTED, spaceAfter=4,
    ),
    "bullet": ParagraphStyle(
        "bullet", fontName="Helvetica", fontSize=8.5, leading=12,
        textColor=TEXT, leftIndent=14, bulletIndent=4, spaceAfter=3,
    ),
    "warning": ParagraphStyle(
        "warning", fontName="Helvetica-Bold", fontSize=8.5, leading=12,
        textColor=RED, spaceAfter=5,
    ),
    "table_header": ParagraphStyle(
        "table_header", fontName="Helvetica-Bold", fontSize=7, leading=9,
        textColor=colors.white,
    ),
    "table_cell": ParagraphStyle(
        "table_cell", fontName="Helvetica", fontSize=7, leading=9.5,
        textColor=SLATE,
    ),
    "table_cell_small": ParagraphStyle(
        "table_cell_small", fontName="Helvetica", fontSize=6.2, leading=8.4,
        textColor=SLATE,
    ),
    "code": ParagraphStyle(
        "code", fontName="Courier", fontSize=6, leading=8,
        textColor=DARK,
    ),
    "kv_label": ParagraphStyle(
        "kv_label", fontName="Helvetica-Bold", fontSize=7.5, leading=10,
        textColor=SLATE,
    ),
    "kv_value": ParagraphStyle(
        "kv_value", fontName="Helvetica", fontSize=7.5, leading=10,
        textColor=TEXT,
    ),
}


def _esc(value: Any) -> str:
    if value is None:
        return ""
    return html.escape(str(value))


def _hex(color: Any) -> str:
    return "#" + str(color.hexval())[2:]


def _fmt_ts(value: Optional[str]) -> str:
    if not value:
        return "—"
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (TypeError, ValueError):
        return str(value)


def _fmt_size(value: Any) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return "—"


def _short_id(value: Optional[str], length: int = 8) -> str:
    if not value:
        return "—"
    text = str(value)
    return text[:length] + ("…" if len(text) > length else "")


def _severity_paragraph(severity: Optional[str]) -> Paragraph:
    sev = (severity or "INFO").upper()
    color = SEVERITY_COLORS.get(sev, MUTED)
    return Paragraph(
        f'<font color="{_hex(color)}"><b>{_esc(sev)}</b></font>',
        STYLES["table_cell"],
    )


def _p(text: str, style: str = "table_cell") -> Paragraph:
    return Paragraph(text, STYLES[style])


def _kv_table(rows: List[List[Any]], label_width: float = 150, value_width: float = 354) -> Table:
    table = Table(rows, colWidths=[label_width, value_width])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), LIGHT),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    return table


def _data_table(header: List[Paragraph], rows: List[List[Any]], col_widths: List[float]) -> LongTable:
    table = LongTable([header] + rows, colWidths=col_widths, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), SLATE),
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT]),
    ]))
    return table


def _header_cells(labels: List[str]) -> List[Paragraph]:
    return [_p(f"<b>{_esc(label)}</b>", "table_header") for label in labels]


def _event_id_list_cell(event_ids: List[str]) -> Paragraph:
    shown = event_ids[:MAX_SHOWN_EVENT_IDS]
    parts = [f'<font face="Courier">{_esc(eid)}</font>' for eid in shown]
    if len(event_ids) > len(shown):
        parts.append(f"<i>+{len(event_ids) - len(shown)} more</i>")
    if not parts:
        parts.append("—")
    return Paragraph("<br/>".join(parts), STYLES["code"])


def _split_hash(sha: Optional[str]) -> str:
    if not sha:
        return "—"
    text = str(sha)
    if len(text) <= 32:
        return f'<font face="Courier">{_esc(text)}</font>'
    return (
        f'<font face="Courier">{_esc(text[:32])}<br/>{_esc(text[32:])}</font>'
    )


class ForensicReportDoc(BaseDocTemplate):
    def __init__(self, filename: str, **kwargs: Any) -> None:
        super().__init__(filename, **kwargs)
        self._toc_index = 0

    def afterFlowable(self, flowable: Any) -> None:
        if isinstance(flowable, Paragraph):
            style_name = getattr(getattr(flowable, "style", None), "name", "")
            if style_name in ("TOCH1", "TOCH2"):
                text = flowable.getPlainText()
                level = 0 if style_name == "TOCH1" else 1
                digest = hashlib.sha1(f"{level}:{text}".encode("utf-8")).hexdigest()[:16]
                key = f"vig-toc-{digest}"
                self.canv.bookmarkPage(key)
                self.notify("TOCEntry", (level, text, self.page, key))


def _draw_body_header_footer(canvas: Any, doc: ForensicReportDoc) -> None:
    if canvas.getPageNumber() == 1:
        return
    canvas.saveState()
    width, height = letter
    canvas.setStrokeColor(BORDER)
    canvas.setLineWidth(0.5)
    canvas.line(0.75 * inch, height - 0.6 * inch, width - 0.75 * inch, height - 0.6 * inch)
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(MUTED)
    canvas.drawString(0.75 * inch, height - 0.53 * inch, f"{BRAND} — Digital Forensic Investigation Report")
    canvas.drawRightString(width - 0.75 * inch, height - 0.53 * inch, CLASSIFICATION)
    canvas.line(0.75 * inch, 0.6 * inch, width - 0.75 * inch, 0.6 * inch)
    canvas.drawCentredString(width / 2.0, 0.44 * inch, f"Page {canvas.getPageNumber()}")
    canvas.restoreState()


def _severity_chart(severity_counts: Dict[str, int]) -> Any:
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    items = [(sev, int(severity_counts.get(sev, 0))) for sev in order if severity_counts.get(sev, 0)]
    if not items:
        return Paragraph("No event severity data available for this investigation.", STYLES["body_small"])
    drawing = Drawing(504, 195)
    pie = Pie()
    pie.x = 24
    pie.y = 22
    pie.width = 140
    pie.height = 140
    pie.data = [count for _, count in items]
    pie.labels = None
    pie.slices.strokeWidth = 0.5
    pie.slices.strokeColor = colors.white
    pie.startAngle = 90
    for i, (sev, _) in enumerate(items):
        pie.slices[i].fillColor = SEVERITY_COLORS.get(sev, MUTED)
    drawing.add(pie)
    drawing.add(String(24, 176, "Event Severity Distribution", fontSize=9, fillColor=DARK, fontName="Helvetica-Bold"))
    for i, (sev, count) in enumerate(items):
        y = 152 - i * 16
        drawing.add(Rect(210, y - 3, 9, 9, fillColor=SEVERITY_COLORS.get(sev, MUTED), strokeColor=None))
        drawing.add(String(224, y - 1, f"{sev}: {count:,}", fontSize=8, fillColor=TEXT))
    return drawing


def _category_chart(category_counts: Dict[str, int]) -> Any:
    items = sorted(
        ((str(key), int(value)) for key, value in category_counts.items() if key),
        key=lambda kv: -kv[1],
    )[:8]
    if not items:
        return Paragraph("No event category data available.", STYLES["body_small"])
    drawing = Drawing(504, 205)
    chart = VerticalBarChart()
    chart.x = 52
    chart.y = 34
    chart.width = 424
    chart.height = 138
    chart.data = [[count for _, count in items]]
    chart.categoryAxis.categoryNames = [name[:16] for name, _ in items]
    chart.categoryAxis.labels.fontSize = 6.5
    chart.categoryAxis.labels.angle = 0
    chart.valueAxis.valueMin = 0
    chart.valueAxis.labels.fontSize = 7
    chart.bars[0].fillColor = ACCENT
    chart.bars.strokeColor = None
    chart.groupSpacing = 10
    chart.barSpacing = 3
    drawing.add(chart)
    drawing.add(String(52, 186, "Events by Category (top 8)", fontSize=9, fillColor=DARK, fontName="Helvetica-Bold"))
    return drawing


def _cover_section(data: Dict[str, Any], report_id: str, generated_at: datetime) -> List[Any]:
    inv = data["investigation"]
    story: List[Any] = [Spacer(1, 100)]
    story.append(Paragraph(BRAND, STYLES["cover_brand"]))
    story.append(Paragraph(TAGLINE, STYLES["cover_tagline"]))
    story.append(Spacer(1, 18))
    story.append(HRFlowable(width="60%", thickness=1.2, color=ACCENT, spaceBefore=2, spaceAfter=16, hAlign="CENTER"))
    story.append(Paragraph("Digital Forensic Investigation Report", STYLES["cover_title"]))
    story.append(Spacer(1, 8))
    story.append(Paragraph(_esc(inv.get("name") or "Untitled Investigation"), STYLES["cover_subtitle"]))
    story.append(Spacer(1, 30))
    rows = [
        [_p("<b>Investigation ID</b>", "kv_label"), _p(_esc(inv.get("id")), "kv_value")],
        [_p("<b>Report ID</b>", "kv_label"), _p(_esc(report_id), "kv_value")],
        [_p("<b>Report Version</b>", "kv_label"), _p(_esc(REPORT_VERSION), "kv_value")],
        [_p("<b>Generated (UTC)</b>", "kv_label"), _p(generated_at.strftime("%Y-%m-%d %H:%M:%S UTC"), "kv_value")],
        [_p("<b>Investigation Status</b>", "kv_label"), _p(_esc(inv.get("status")), "kv_value")],
        [_p("<b>Incident Category</b>", "kv_label"), _p(_esc(inv.get("category") or "—"), "kv_value")],
        [_p("<b>Prepared By</b>", "kv_label"), _p("System-generated — VIGILANCE Forensics Engine (no investigator identity is invented)", "kv_value")],
        [_p("<b>Classification</b>", "kv_label"), _p(f"<b>{CLASSIFICATION}</b>", "kv_value")],
    ]
    cover_table = _kv_table(rows, label_width=170, value_width=334)
    cover_table.hAlign = "CENTER"
    story.append(cover_table)
    story.append(Spacer(1, 40))
    story.append(Paragraph(
        "This report is generated from investigation data held in the VIGILANCE platform. "
        "Original evidence bytes, hashes, timestamps, and audit records are preserved. "
        "Detection findings are investigative indicators; they are not confirmed attributions of malicious activity. "
        "Human review is required before any conclusion is adopted.",
        STYLES["cover_notice"],
    ))
    return story


def _toc_section() -> List[Any]:
    story: List[Any] = [Paragraph("Table of Contents", STYLES["toc_title"])]
    toc = TableOfContents()
    toc.levelStyles = [STYLES["toc1"], STYLES["toc2"]]
    toc.dotsMinLevel = 0
    story.append(toc)
    return story


def _executive_summary_section(data: Dict[str, Any]) -> List[Any]:
    summary = data["executive_summary"]
    inv = data["investigation"]
    evidence = data.get("evidence_inventory", [])
    sources = sorted({str(item.get("source_system") or "unknown") for item in evidence})
    stats = data.get("event_statistics", {})
    timeline = stats.get("timeline", None)
    period = _period_label(data)
    story: List[Any] = [Paragraph("1. Executive Summary", STYLES["h1"])]
    story.append(Paragraph(
        f"Investigation <b>{_esc(inv.get('name'))}</b> ({_short_id(inv.get('id'), 8)}) examined "
        f"{len(evidence)} evidence file(s) from {len(sources)} source system(s) covering {period}. "
        f"{stats.get('total_events', 0):,} event(s) were ingested and analysed. "
        f"{summary.get('rule_findings', 0)} deterministic rule-based finding(s) and "
        f"{summary.get('ml_findings', 0)} ML-generated finding(s) were produced.",
        STYLES["body"],
    ))
    story.append(Paragraph(
        "Detection outputs are investigative indicators. The presence of alerts does not by itself establish a breach "
        "or compromise; analyst verification against raw evidence is required.",
        STYLES["body"],
    ))
    severity_rows = [
        [_p("<b>Metric</b>", "table_header"), _p("<b>Value</b>", "table_header")],
        [_p("Evidence files", "table_cell"), _p(f"{summary.get('evidence_files', 0):,}", "table_cell")],
        [_p("Events ingested and analysed", "table_cell"), _p(f"{stats.get('total_events', 0):,}", "table_cell")],
        [_p("Rule-based findings", "table_cell"), _p(f"{summary.get('rule_findings', 0):,}", "table_cell")],
        [_p("ML-generated findings", "table_cell"), _p(f"{summary.get('ml_findings', 0):,}", "table_cell")],
        [_p("Investigation status", "table_cell"), _p(_esc(inv.get("status")), "table_cell")],
        [_p("Overall report status", "table_cell"), _p(_esc(summary.get("overall_status", "PENDING_HUMAN_REVIEW")), "table_cell")],
    ]
    story.append(_kv_table(severity_rows, label_width=230, value_width=274))
    story.append(Spacer(1, 8))
    story.append(Paragraph("Severity distribution", STYLES["h2"]))
    story.append(_severity_chart(stats.get("severity_counts", {})))
    attention = summary.get("main_findings_requiring_attention", [])
    if attention:
        story.append(Spacer(1, 6))
        story.append(Paragraph("Main findings requiring attention", STYLES["h2"]))
        for name in attention:
            story.append(Paragraph(f"• {_esc(name)}", STYLES["bullet"]))
    else:
        story.append(Paragraph("No HIGH/CRITICAL findings were generated for this investigation.", STYLES["body"]))
    return story


def _period_label(data: Dict[str, Any]) -> str:
    timeline = data.get("timeline", [])
    stamps = [item.get("normalized_timestamp") for item in timeline if item.get("normalized_timestamp")]
    if not stamps:
        return "an unknown period (no normalized timestamps available)"
    ordered = sorted(stamps)
    return f"{_fmt_ts(ordered[0])} through {_fmt_ts(ordered[-1])}"


def _scope_section(data: Dict[str, Any]) -> List[Any]:
    scope = data["scope_and_methodology"]
    inv = data["investigation"]
    story: List[Any] = [Paragraph("2. Investigation Scope and Methodology", STYLES["h1"])]
    story.append(Paragraph(
        f"<b>Objective and scope.</b> {_esc(inv.get('description') or 'No description provided for this investigation.')}",
        STYLES["body"],
    ))
    rows = [[_p("<b>Methodology element</b>", "table_header"), _p("<b>Applied in this report</b>", "table_header")]]
    labels = [
        ("Collection and ingestion", "collection_and_ingestion"),
        ("Parsing and normalization", "parsing_and_normalization"),
        ("UTC conversion and timezone assumptions", "utc_conversion_and_timezone_assumptions"),
        ("Clock-skew handling", "clock_skew_handling"),
        ("Rule-based detection methodology", "rule_based_detection"),
        ("ML classification and anomaly detection", "ml_classification_and_anomaly_detection"),
        ("Correlation methodology", "correlation_methodology"),
        ("Known limitations", "known_limitations"),
    ]
    for label, key in labels:
        rows.append([_p(label, "table_cell"), _p(_esc(scope.get(key)), "table_cell")])
    story.append(_kv_table(rows, label_width=180, value_width=324))
    story.append(Spacer(1, 8))
    story.append(Paragraph("Log sources examined", STYLES["h2"]))
    sources = scope.get("evidence_sources", [])
    if sources:
        src_rows = [_header_cells(["Source system", "Source category", "File format", "Timezone hint", "File"])]
        for source in sources:
            src_rows.append([
                _p(_esc(source.get("source_system") or "—"), "table_cell"),
                _p(_esc(source.get("source_category") or "—"), "table_cell"),
                _p(_esc(source.get("file_format") or "—"), "table_cell"),
                _p(_esc(source.get("timezone_hint") or "—"), "table_cell"),
                _p(_esc(source.get("original_filename")), "table_cell"),
            ])
        story.append(_data_table(src_rows[0], src_rows[1:], [96, 108, 62, 66, 172]))
    else:
        story.append(Paragraph("No evidence sources were registered for this investigation.", STYLES["body"]))
    return story


def _evidence_section(data: Dict[str, Any]) -> List[Any]:
    evidence = data.get("evidence_inventory", [])
    warnings = data.get("warnings", [])
    story: List[Any] = [Paragraph("3. Evidence Inventory and Integrity", STYLES["h1"])]
    story.append(Paragraph(
        "Original evidence is preserved as sealed bytes at acquisition. Analysis in this report uses normalized or "
        "derived records; the sealed artifacts and their SHA-256 hashes are never modified. Historical hashes are "
        "reported exactly as sealed — verification failures are surfaced prominently and are never hidden.",
        STYLES["body"],
    ))
    failed = [w for w in warnings if "verification failed" in w.lower()]
    for warning in failed:
        story.append(Paragraph(f"INTEGRITY FAILURE — {_esc(warning)}", STYLES["warning"]))
    if not evidence:
        story.append(Paragraph("No evidence files are registered for this investigation.", STYLES["body"]))
        return story
    rows = [_header_cells([
        "Filename", "Evidence ID", "Source system", "Size (bytes)", "Type",
        "Ingested (UTC)", "Integrity result", "SHA-256 (sealed)",
    ])]
    for item in evidence:
        verification = item.get("integrity_verification") or {}
        result = verification.get("result") or "NOT VERIFIED"
        verified_at = _fmt_ts(verification.get("verified_at")) if verification.get("verified_at") else "—"
        result_color = GREEN if result == "MATCH" else (RED if result == "MISMATCH" else AMBER)
        rows.append([
            _p(_esc(item.get("original_filename")), "table_cell"),
            _p(_short_id(item.get("id")), "table_cell"),
            _p(_esc(item.get("source_system") or "—"), "table_cell"),
            _p(_fmt_size(item.get("file_size")), "table_cell"),
            _p(_esc(item.get("file_type") or "—"), "table_cell"),
            _p(_fmt_ts(item.get("upload_timestamp")), "table_cell_small"),
            _p(f'<font color="{_hex(result_color)}"><b>{_esc(result)}</b></font><br/>{_esc(verified_at)}', "table_cell_small"),
            Paragraph(_split_hash(item.get("sha256_hash")), STYLES["code"]),
        ])
    story.append(_data_table(rows[0], rows[1:], [84, 30, 50, 36, 34, 62, 52, 156]))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        "Storage reference and full hash manifest are provided in Appendix B. Source trust reflects optional collector "
        "attestation and is not proof that the source log was truthful before collection.",
        STYLES["body_small"],
    ))
    return story


def _timeline_section(data: Dict[str, Any]) -> List[Any]:
    stats = data.get("event_statistics", {})
    timeline = data.get("timeline", [])
    total = stats.get("total_events", 0)
    story: List[Any] = [Paragraph("4. Event and Timeline Analysis", STYLES["h1"])]
    parsing = stats.get("parsing_status_counts", {})
    ts_status = stats.get("timestamp_status_counts", {})
    rows = [[_p("<b>Measure</b>", "table_header"), _p("<b>Count</b>", "table_header")]]
    rows.append([_p("Total events ingested", "table_cell"), _p(f"{total:,}", "table_cell")])
    rows.append([_p("Successfully parsed (OK)", "table_cell"), _p(f"{parsing.get('OK', 0):,}", "table_cell")])
    rows.append([_p("Partially parsed", "table_cell"), _p(f"{parsing.get('PARTIAL', 0):,}", "table_cell")])
    rows.append([_p("Malformed or rejected (FAILED)", "table_cell"), _p(f"{parsing.get('FAILED', 0):,}", "table_cell")])
    rows.append([_p("Events with uncertain timestamps", "table_cell"), _p(f"{ts_status.get('UNCERTAIN', 0):,}", "table_cell")])
    rows.append([_p("Events included in the timeline below", "table_cell"), _p(f"{len(timeline):,}", "table_cell")])
    story.append(_kv_table(rows, label_width=280, value_width=224))
    story.append(Spacer(1, 8))
    story.append(Paragraph("Severity distribution", STYLES["h2"]))
    story.append(_severity_chart(stats.get("severity_counts", {})))
    story.append(Spacer(1, 8))
    story.append(Paragraph("Event distribution by category", STYLES["h2"]))
    story.append(_category_chart(stats.get("category_counts", {})))
    story.append(Spacer(1, 10))
    story.append(Paragraph("Chronological incident timeline", STYLES["h2"]))
    if not timeline:
        story.append(Paragraph("No timeline events are recorded for this investigation.", STYLES["body"]))
        return story
    sampled = timeline[:TIMELINE_ROW_LIMIT]
    if total > len(sampled):
        story.append(Paragraph(
            f"SAMPLE — this timeline shows {len(sampled):,} of {total:,} events. Selection criteria: chronological order "
            "by normalized UTC timestamp (events without a normalized timestamp sort last). The full event set remains "
            "available through the Investigations API and CSV/JSONL timeline exports.",
            STYLES["warning"],
        ))
    header = _header_cells([
        "UTC timestamp", "Original / TZ status", "Source", "User", "Source IP → Dest IP",
        "Category", "Severity", "Description", "Event ID",
    ])
    rows = [header]
    for event in sampled:
        original = event.get("original_timestamp") or "—"
        ts_status_label = event.get("timestamp_status") or "—"
        rows.append([
            _p(_fmt_ts(event.get("normalized_timestamp")), "table_cell_small"),
            _p(f"{_esc(original)}<br/><i>{_esc(ts_status_label)}</i>", "table_cell_small"),
            _p(_esc(event.get("source_system") or "—"), "table_cell_small"),
            _p(_esc(event.get("username") or "—"), "table_cell_small"),
            _p(f"{_esc(event.get('source_ip') or '—')} → {_esc(event.get('dest_ip') or '—')}", "table_cell_small"),
            _p(_esc(event.get("ai_category") or event.get("event_category") or "—"), "table_cell_small"),
            _severity_paragraph(event.get("severity")),
            _p(_esc(event.get("description")), "table_cell_small"),
            _p(_short_id(event.get("id")), "table_cell_small"),
        ])
    story.append(_data_table(rows[0], rows[1:], [64, 64, 44, 40, 58, 50, 38, 106, 40]))
    return story


def _finding_block(finding: Dict[str, Any], kind: str, model_info: Dict[str, Any]) -> List[Any]:
    sev = (finding.get("severity") or "INFO").upper()
    color = SEVERITY_COLORS.get(sev, MUTED)
    title = f"[{sev}] {_esc(finding.get('detector_name'))} — {_esc(finding.get('alert_type'))} (ID {_short_id(finding.get('id'))})"
    header = Paragraph(
        f'<font color="{_hex(color)}"><b>{_esc(sev)}</b></font> &nbsp; '
        f'<b>{_esc(finding.get("detector_name"))}</b> — {_esc(finding.get("alert_type"))} '
        f'(ID {_short_id(finding.get("id"))})',
        STYLES["h2"],
    )
    rows = [[_p("<b>Field</b>", "table_header"), _p("<b>Value</b>", "table_header")]]
    rows.append([_p("Triggering condition / explanation", "table_cell"), _p(_esc(finding.get("explanation")), "table_cell")])
    rows.append([_p("Affected IP(s)", "table_cell"), _p(_esc(", ".join(finding.get("ip_addresses", [])) or "—"), "table_cell")])
    rows.append([_p("Affected account(s)", "table_cell"), _p(_esc(", ".join(finding.get("usernames", [])) or "—"), "table_cell")])
    rows.append([_p("First observed (UTC)", "table_cell"), _p(_fmt_ts(finding.get("first_observed_utc")), "table_cell")])
    rows.append([_p("Last observed (UTC)", "table_cell"), _p(_fmt_ts(finding.get("last_observed_utc")), "table_cell")])
    rows.append([_p("Matching supporting events", "table_cell"), _p(str(finding.get("supporting_event_count", 0)), "table_cell")])
    rows.append([_p("Total linked events", "table_cell"), _p(str(finding.get("event_count", 0)), "table_cell")])
    rows.append([_p("Supporting event IDs", "table_cell"), _event_id_list_cell(finding.get("supporting_event_ids", []))])
    if finding.get("anomalous_event_ids"):
        rows.append([_p("Anomalous event IDs", "table_cell"), _event_id_list_cell(finding.get("anomalous_event_ids", []))])
    if finding.get("severity_explanation"):
        rows.append([_p("Severity explanation", "table_cell"), _p(_esc(finding.get("severity_explanation")), "table_cell")])
    if finding.get("evidence_quality"):
        rows.append([_p("Evidence quality", "table_cell"), _p(_esc(finding.get("evidence_quality")), "table_cell")])
    if finding.get("duration_seconds") is not None:
        rows.append([_p("Correlation duration (s)", "table_cell"), _p(str(finding.get("duration_seconds")), "table_cell")])
    if finding.get("source_count"):
        rows.append([_p("Source systems", "table_cell"), _p(str(finding.get("source_count")), "table_cell")])
    if kind == "ML":
        rows.append([_p("Model / version", "table_cell"), _p(f"{_esc(model_info.get('model') or '—')} ({_esc(REPORT_VERSION)})", "table_cell")])
        rows.append([_p("Predicted event category", "table_cell"), _p(_esc(finding.get("predicted_category") or "not recorded for this finding"), "table_cell")])
        rows.append([_p("Classifier confidence", "table_cell"), _p(_esc(finding.get("classifier_confidence") if finding.get("classifier_confidence") is not None else "not recorded for this finding"), "table_cell")])
        rows.append([_p("Anomaly score", "table_cell"), _p(_esc(finding.get("anomaly_score") if finding.get("anomaly_score") is not None else "not recorded for this finding"), "table_cell")])
        chain_score = finding.get("chain_risk_score")
        chain_text = (
            f"{chain_score} (investigative indicator, not a probability of compromise)"
            if chain_score is not None
            else "not recorded for this finding (score is a model indicator, not a probability of compromise)"
        )
        rows.append([_p("Chain risk score", "table_cell"), _p(_esc(chain_text), "table_cell")])
        rows.append([_p("Source systems involved", "table_cell"), _p(_esc(", ".join(finding.get("source_systems", [])) or "—"), "table_cell")])
        rows.append([_p("Reason for linking events", "table_cell"), _p(_esc(finding.get("reason_for_linking") or "—"), "table_cell")])
        rows.append([_p("Model limitations", "table_cell"), _p(_esc(finding.get("model_limitations") or "—"), "table_cell")])
        coverage = finding.get("evidence_coverage")
        if coverage == "none":
            rows.append([_p("Evidence sufficiency", "table_cell"), _p(
                f'<b><font color="{_hex(RED)}">INCONCLUSIVE — no valid supporting event IDs were found for this finding.</font></b>',
                "table_cell")])
        elif coverage == "partial":
            rows.append([_p("Evidence sufficiency", "table_cell"), _p(
                "PARTIAL — some cited event IDs could not be validated against this investigation.", "table_cell")])
        else:
            rows.append([_p("Evidence sufficiency", "table_cell"), _p("All cited supporting event IDs validated.", "table_cell")])
    else:
        rows.append([_p("Recommended investigation action", "table_cell"), _p(_esc(finding.get("recommended_action")), "table_cell")])
    block = [header, _kv_table(rows, label_width=170, value_width=334), Spacer(1, 10)]
    return block


def _findings_section(data: Dict[str, Any]) -> List[Any]:
    model_info = data.get("event_statistics", {}).get("model_status", {})
    rule_findings = data.get("rule_findings", [])
    ml_findings = data.get("ml_findings", [])
    story: List[Any] = [Paragraph("5. Detection Findings", STYLES["h1"])]
    story.append(Paragraph(
        "Findings are separated into deterministic rule-based results and ML-generated results. Rule findings describe "
        "conditions that crossed validated thresholds. ML findings are statistical indicators; their scores are not "
        "probabilities of compromise and their categories are not proof of malicious activity.",
        STYLES["body"],
    ))
    story.append(Paragraph("5.1 Deterministic rule-based findings", STYLES["h2"]))
    if rule_findings:
        for finding in rule_findings:
            story.extend(_finding_block(finding, "RULE", model_info))
    else:
        story.append(Paragraph("No rule-based findings were generated for this investigation.", STYLES["body"]))
    story.append(Paragraph("5.2 ML-generated findings", STYLES["h2"]))
    if ml_findings:
        for finding in ml_findings:
            story.extend(_finding_block(finding, "ML", model_info))
    else:
        story.append(Paragraph("No ML-generated findings were produced for this investigation.", STYLES["body"]))
    return story


def _correlation_section(data: Dict[str, Any]) -> List[Any]:
    correlation = data.get("cross_source_correlation", {})
    story: List[Any] = [Paragraph("6. Cross-Source Correlation", STYLES["h1"])]
    story.append(Paragraph(_esc(correlation.get("note", "")), STYLES["body"]))
    sources = correlation.get("sources", [])
    if sources:
        story.append(Paragraph("Sources present in this investigation: " + _esc(", ".join(str(s) for s in sources)), STYLES["body"]))
    findings = [f for f in data.get("rule_findings", []) + data.get("ml_findings", []) if f.get("finding_type") == "ML"]
    linked = [f for f in findings if f.get("supporting_event_count", 0) > 0]
    if linked:
        story.append(Paragraph(
            f"{len(linked)} ML finding(s) cite supporting events; each finding block in Section 5.2 lists the linked "
            "event IDs, entities, and time relationships used for correlation.",
            STYLES["body"],
        ))
    else:
        story.append(Paragraph(
            "No cross-source ML correlations with validated supporting events were produced for this investigation.",
            STYLES["body"],
        ))
    return story


def _assessment_section(data: Dict[str, Any]) -> List[Any]:
    assessment = data.get("findings_assessment", [])
    story: List[Any] = [Paragraph("7. Findings Assessment", STYLES["h1"])]
    story.append(Paragraph(
        "This table separates observed facts (event records, hashes, timestamps) from system-generated interpretations "
        "(rule and ML findings). Investigator conclusions are recorded only through explicit human review.",
        STYLES["body"],
    ))
    if not assessment:
        story.append(Paragraph("No findings to assess.", STYLES["body"]))
        return story
    rows = [_header_cells([
        "Finding ID", "Finding title", "Severity", "Method",
        "Affected host / IP", "Support count", "Confidence / uncertainty", "Review status",
    ])]
    for item in assessment:
        rows.append([
            _p(_short_id(item.get("finding_id")), "table_cell"),
            _p(_esc(item.get("finding_title")), "table_cell"),
            _severity_paragraph(item.get("severity")),
            _p(_esc(item.get("detection_method")), "table_cell"),
            _p(_esc(item.get("affected_host_or_ip")), "table_cell"),
            _p(str(item.get("supporting_evidence_count", 0)), "table_cell"),
            _p(_esc(item.get("confidence_or_uncertainty")), "table_cell"),
            _p(_esc(item.get("review_status")), "table_cell"),
        ])
    story.append(_data_table(rows[0], rows[1:], [42, 116, 46, 44, 84, 44, 66, 62]))
    return story


def _actions_section(data: Dict[str, Any]) -> List[Any]:
    actions = data.get("recommended_actions", [])
    story: List[Any] = [Paragraph("8. Recommended Actions", STYLES["h1"])]
    if not actions:
        story.append(Paragraph(
            "No findings require recommended action at this time. Recommendations remain proportional to the evidence "
            "present; no destructive actions are suggested automatically.",
            STYLES["body"],
        ))
        return story
    rows = [[_p("<b>Finding</b>", "table_header"), _p("<b>Why it needs attention</b>", "table_header"),
             _p("<b>Verification steps</b>", "table_header"), _p("<b>Containment considerations</b>", "table_header"),
             _p("<b>Next evidence to collect</b>", "table_header")]]
    title_by_id = {item.get("finding_id"): item.get("finding_title") for item in data.get("findings_assessment", [])}
    for action in actions:
        rows.append([
            _p(_esc(title_by_id.get(action.get("finding_id")) or _short_id(action.get("finding_id"))), "table_cell"),
            _p(_esc(action.get("why_attention")), "table_cell"),
            _p(_esc(action.get("verification_steps")), "table_cell"),
            _p(_esc(action.get("containment_considerations")), "table_cell"),
            _p(_esc(action.get("next_evidence_to_collect")), "table_cell"),
        ])
    story.append(_data_table(rows[0], rows[1:], [86, 118, 96, 106, 98]))
    return story


def _limitations_section(data: Dict[str, Any]) -> List[Any]:
    limits = data.get("parsing_and_forensic_limitations", {})
    story: List[Any] = [Paragraph("9. Parsing and Forensic Limitations", STYLES["h1"])]
    bullets = [
        f"Unsupported or partially parsed formats: {', '.join(limits.get('unsupported_or_partial_formats', [])) or 'none recorded'}.",
        f"Malformed or rejected records: {limits.get('malformed_or_rejected_records', 0):,}.",
        f"Timestamp ambiguity (uncertain events): {limits.get('timestamp_ambiguity', 0):,}.",
        f"Missing fields: {', '.join(limits.get('missing_fields', [])) or 'none recorded'}.",
        f"Timezone assumptions: {', '.join(limits.get('timezone_assumptions', [])) or 'recorded per evidence file via timezone hints'}.",
        f"Clock-skew uncertainty: {', '.join(limits.get('clock_skew_uncertainty', [])) or 'recorded as ingestion-time assumptions'}.",
        f"Missing telemetry: {', '.join(limits.get('missing_telemetry', [])) or 'none recorded'}.",
        f"ML limitations: {limits.get('ml_limitations', '')}.",
    ]
    for bullet in bullets:
        story.append(Paragraph(f"• {_esc(bullet)}", STYLES["bullet"]))
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        "Parsing problems are surfaced rather than silently discarded. Malformed records never receive invented "
        "timestamps; uncertain timestamps remain flagged throughout the timeline.",
        STYLES["body"],
    ))
    return story


def _conclusion_section(data: Dict[str, Any], investigator_notes: Optional[str], conclusion_status: Optional[str]) -> List[Any]:
    conclusion = data.get("conclusion_and_review", {})
    story: List[Any] = [Paragraph("10. Conclusion and Investigator Review", STYLES["h1"])]
    story.append(Paragraph(_esc(conclusion.get("summary", "")), STYLES["body"]))
    follow_up = conclusion.get("findings_requiring_further_investigation", [])
    if follow_up:
        story.append(Paragraph("Findings requiring further investigation:", STYLES["h2"]))
        for name in follow_up:
            story.append(Paragraph(f"• {_esc(name)}", STYLES["bullet"]))
    story.append(Paragraph("Human review status", STYLES["h2"]))
    story.append(Paragraph(
        f"Current status: <b>{_esc(conclusion.get('human_review_status', 'PENDING'))}</b>. "
        "The system never selects a confirmed-incident conclusion automatically; it requires explicit investigator "
        "confirmation, which is recorded with reviewer identity and timestamp when provided.",
        STYLES["body"],
    ))
    story.append(Paragraph("Investigator notes", STYLES["h2"]))
    story.append(Paragraph(
        _esc(investigator_notes) if investigator_notes else "No investigator notes were provided for this report.",
        STYLES["body"],
    ))
    story.append(Paragraph("Final conclusion status", STYLES["h2"]))
    status_value = conclusion_status or conclusion.get("final_conclusion_status") or "INCONCLUSIVE"
    status_color = GREEN if status_value == "EVIDENCE_SUPPORTS_CONFIRMED_INCIDENT" else (ORANGE if status_value == "SUSPICIOUS_ACTIVITY_OBSERVED" else MUTED)
    story.append(Paragraph(
        f'<font color="{_hex(status_color)}"><b>{_esc(status_value)}</b></font>',
        STYLES["body"],
    ))
    return story


def _appendices_section(data: Dict[str, Any]) -> List[Any]:
    story: List[Any] = [Paragraph("Appendices", STYLES["h1"])]
    story.append(Paragraph("Appendix A — Detection rule details", STYLES["h2"]))
    rule_findings = data.get("rule_findings", [])
    if rule_findings:
        rows = [_header_cells(["Rule", "Alert type", "Severity", "Explanation", "Events"])]
        for finding in rule_findings:
            rows.append([
                _p(_esc(finding.get("detector_name")), "table_cell"),
                _p(_esc(finding.get("alert_type")), "table_cell"),
                _severity_paragraph(finding.get("severity")),
                _p(_esc(finding.get("explanation")), "table_cell"),
                _p(str(finding.get("supporting_event_count", 0)), "table_cell"),
            ])
        story.append(_data_table(rows[0], rows[1:], [100, 96, 46, 214, 48]))
    else:
        story.append(Paragraph("No rule-based findings recorded.", STYLES["body"]))
    story.append(Paragraph("Appendix B — Evidence hash manifest", STYLES["h2"]))
    evidence = data.get("evidence_inventory", [])
    if evidence:
        rows = [_header_cells(["Evidence ID", "Filename", "Sealed SHA-256"])]
        for item in evidence:
            rows.append([
                _p(_short_id(item.get("id")), "table_cell"),
                _p(_esc(item.get("original_filename")), "table_cell"),
                Paragraph(_split_hash(item.get("sha256_hash")), STYLES["code"]),
            ])
        story.append(_data_table(rows[0], rows[1:], [60, 150, 294]))
    else:
        story.append(Paragraph("No evidence files recorded.", STYLES["body"]))
    story.append(Paragraph("Appendix C — Parsing statistics", STYLES["h2"]))
    stats = data.get("event_statistics", {})
    parsing = stats.get("parsing_status_counts", {})
    rows = [[_p("<b>Parsing status</b>", "table_header"), _p("<b>Events</b>", "table_header")]]
    for key, value in sorted(parsing.items(), key=lambda kv: str(kv[0])):
        rows.append([_p(_esc(key), "table_cell"), _p(f"{value:,}", "table_cell")])
    rows.append([_p("<b>Total</b>", "table_cell"), _p(f"<b>{stats.get('total_events', 0):,}</b>", "table_cell")])
    story.append(_kv_table(rows, label_width=250, value_width=254))
    story.append(Paragraph("Appendix D — Model evaluation information", STYLES["h2"]))
    model = stats.get("model_status", {})
    rows = [
        [_p("<b>Element</b>", "table_header"), _p("<b>Value</b>", "table_header")],
        [_p("Event model", "table_cell"), _p(_esc(model.get("model") or "—"), "table_cell")],
        [_p("Model ready", "table_cell"), _p("yes" if model.get("model_ready") else "no", "table_cell")],
        [_p("Sequence model", "table_cell"), _p(_esc(model.get("sequence_model") or "—"), "table_cell")],
        [_p("Sequence mode", "table_cell"), _p(_esc(model.get("sequence_mode") or "—"), "table_cell")],
        [_p("Chain threshold", "table_cell"), _p(_esc(model.get("sequence_threshold")), "table_cell")],
        [_p("Evaluation note", "table_cell"), _p(_esc((model.get("evaluation") or {}).get("note", "") or "—"), "table_cell")],
    ]
    story.append(_kv_table(rows, label_width=170, value_width=334))
    story.append(Paragraph(
        "Model metrics are weakly-supervised estimates on training-derived data; they are not independent, "
        "analyst-confirmed ground-truth measurements.",
        STYLES["body_small"],
    ))
    story.append(Paragraph("Appendix E — Glossary", STYLES["h2"]))
    glossary = [
        ("Anomaly score", "A deviation measure from learned normal behaviour. Not an attack probability."),
        ("Chain (ML finding)", "A group of events linked by shared entities within a time window; an investigative indicator."),
        ("SHA-256", "Cryptographic hash used to seal evidence at acquisition and verify integrity afterwards."),
        ("Timeline sample", "A bounded, explicitly-labelled subset of the full event set, ordered by normalized UTC timestamp."),
        ("UTC normalization", "Conversion of original timestamps to UTC while retaining original values and uncertainty flags."),
    ]
    rows = [[_p("<b>Term</b>", "table_header"), _p("<b>Definition</b>", "table_header")]]
    for term, definition in glossary:
        rows.append([_p(f"<b>{_esc(term)}</b>", "table_cell"), _p(_esc(definition), "table_cell")])
    story.append(_kv_table(rows, label_width=130, value_width=374))
    story.append(Paragraph("Appendix F — Report generation metadata", STYLES["h2"]))
    meta = data.get("report_metadata", {})
    rows = [
        [_p("<b>Element</b>", "table_header"), _p("<b>Value</b>", "table_header")],
        [_p("Platform", "table_cell"), _p(_esc(meta.get("platform")), "table_cell")],
        [_p("Report type", "table_cell"), _p(_esc(meta.get("report_format")), "table_cell")],
        [_p("Report version", "table_cell"), _p(_esc(meta.get("report_version")), "table_cell")],
        [_p("Generated (UTC)", "table_cell"), _p(_fmt_ts(meta.get("generated_at")), "table_cell")],
        [_p("Investigation ID", "table_cell"), _p(_esc(meta.get("investigation_id")), "table_cell")],
    ]
    story.append(_kv_table(rows, label_width=170, value_width=334))
    return story


SECTION_BUILDERS = {
    "executive": _executive_summary_section,
    "scope": _scope_section,
    "evidence": _evidence_section,
    "timeline": _timeline_section,
    "findings": _findings_section,
    "correlation": _correlation_section,
    "assessment": _assessment_section,
    "actions": _actions_section,
    "limitations": _limitations_section,
}

REPORT_TYPE_SECTIONS = {
    "full": ["executive", "scope", "evidence", "timeline", "findings", "correlation", "assessment", "actions", "limitations"],
    "executive": ["executive", "assessment", "actions"],
    "technical": ["scope", "evidence", "timeline", "findings", "correlation", "limitations"],
    "integrity": ["evidence", "limitations"],
    "timeline": ["timeline"],
}


def generate_pdf_report(
    investigation_id: str,
    db: Session,
    report_type: str = "full",
    include_raw_events: bool = False,
    max_events: Optional[int] = None,
    max_alerts: Optional[int] = None,
    investigator_notes: Optional[str] = None,
    conclusion_status: Optional[str] = None,
) -> InvestigationReport:
    data = build_report_data(
        investigation_id,
        db,
        report_type=report_type,
        include_raw_events=include_raw_events,
        max_events=max_events,
        max_alerts=max_alerts,
    )
    inv = data["investigation"]
    report_id = generate_uuid()
    generated_at = datetime.now(timezone.utc)

    reports_dir = Path(settings.REPORTS_PATH)
    reports_dir.mkdir(parents=True, exist_ok=True)
    timestamp_str = generated_at.strftime("%Y%m%d_%H%M%S")
    report_filename = f"report_{inv['id'][:8]}_{timestamp_str}_{report_type}.pdf"
    report_path = reports_dir / report_filename

    page_width, page_height = letter
    margin = 0.75 * inch
    frame = Frame(
        margin,
        margin,
        page_width - 2 * margin,
        page_height - 1.5 * inch,
        id="body",
    )
    doc = ForensicReportDoc(
        str(report_path),
        pagesize=letter,
        leftMargin=margin,
        rightMargin=margin,
        topMargin=0.9 * inch,
        bottomMargin=0.9 * inch,
        title=f"VIGILANCE Forensic Report — {inv.get('name')}",
        author="VIGILANCE Digital Forensics Platform",
        subject="Digital Forensic Investigation Report",
    )
    doc.addPageTemplates([
        PageTemplate(id="Document", frames=[frame], onPage=_draw_body_header_footer),
    ])

    story: List[Any] = []
    story.extend(_cover_section(data, report_id, generated_at))
    story.append(PageBreak())
    story.extend(_toc_section())
    story.append(PageBreak())

    section_keys = REPORT_TYPE_SECTIONS.get(report_type, REPORT_TYPE_SECTIONS["full"])
    for key in section_keys:
        builder = SECTION_BUILDERS[key]
        story.extend(builder(data))
        story.append(Spacer(1, 6))
    if report_type in ("full", "technical"):
        story.append(PageBreak())
        story.extend(_appendices_section(data))
    story.append(PageBreak())
    story.extend(_conclusion_section(data, investigator_notes, conclusion_status))

    doc.multiBuild(story)

    file_size = report_path.stat().st_size
    report_record = InvestigationReport(
        id=report_id,
        investigation_id=investigation_id,
        format="pdf",
        file_path=str(report_path.resolve()),
        generated_at=generated_at,
        file_size=file_size,
    )
    db.add(report_record)
    db.commit()
    db.refresh(report_record)
    return report_record