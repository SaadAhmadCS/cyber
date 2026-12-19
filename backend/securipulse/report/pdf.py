"""Executive PDF audit report (ReportLab).

Sections: cover page with score, executive summary with severity charts,
findings overview table, detailed findings with remediation, methodology &
scope, and disclaimer.
"""

from __future__ import annotations

import datetime as dt
import io
from typing import Any
from xml.sax.saxutils import escape

from reportlab.graphics.charts.barcharts import HorizontalBarChart
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.shapes import Circle, Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (CondPageBreak, KeepTogether, PageBreak, Paragraph, Preformatted,
                                SimpleDocTemplate, Spacer, Table, TableStyle)

from .. import __version__
from ..config import Settings, get_settings

SEV_COLORS = {
    "critical": colors.HexColor("#B91C1C"), "high": colors.HexColor("#EA580C"),
    "medium": colors.HexColor("#CA8A04"), "low": colors.HexColor("#2563EB"),
    "info": colors.HexColor("#6B7280"),
}
INK = colors.HexColor("#0F172A")
ACCENT = colors.HexColor("#10B981")
MUTED = colors.HexColor("#64748B")
LIGHT = colors.HexColor("#F1F5F9")
GRADE_COLORS = {"A": "#10B981", "B": "#84CC16", "C": "#EAB308", "D": "#F97316", "F": "#DC2626"}
SEVERITIES = ["critical", "high", "medium", "low", "info"]


def _t(text: Any) -> str:
    """Escape for Paragraph markup and strip characters the base fonts lack."""
    s = "" if text is None else str(text)
    s = s.encode("latin-1", "replace").decode("latin-1")
    return escape(s)


def _plain(text: Any, limit: int = 1200) -> str:
    s = "" if text is None else str(text)
    s = s.encode("latin-1", "replace").decode("latin-1")
    lines = []
    for line in s[:limit].splitlines():
        while len(line) > 95:
            lines.append(line[:95])
            line = "  " + line[95:]
        lines.append(line)
    return "\n".join(lines)


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    st = {
        "h1": ParagraphStyle("h1", parent=base["Heading1"], fontName="Helvetica-Bold", fontSize=18,
                             textColor=INK, spaceAfter=8, spaceBefore=4),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=13,
                             textColor=INK, spaceAfter=4, spaceBefore=10),
        "h3": ParagraphStyle("h3", parent=base["Heading3"], fontName="Helvetica-Bold", fontSize=10.5,
                             textColor=INK, spaceAfter=2, spaceBefore=6),
        "body": ParagraphStyle("body", parent=base["BodyText"], fontName="Helvetica", fontSize=9.5,
                               leading=13.5, textColor=INK),
        "small": ParagraphStyle("small", parent=base["BodyText"], fontName="Helvetica", fontSize=8,
                                leading=10.5, textColor=MUTED),
        "cell": ParagraphStyle("cell", parent=base["BodyText"], fontName="Helvetica", fontSize=8.2,
                               leading=10.5, textColor=INK),
        "cellw": ParagraphStyle("cellw", parent=base["BodyText"], fontName="Helvetica-Bold", fontSize=8,
                                leading=10, textColor=colors.white, alignment=TA_CENTER),
        "code": ParagraphStyle("code", fontName="Courier", fontSize=7.4, leading=9.2, textColor=INK,
                               backColor=LIGHT, borderPadding=5, leftIndent=4, rightIndent=4),
        "bullet": ParagraphStyle("bullet", parent=base["BodyText"], fontName="Helvetica", fontSize=9.2,
                                 leading=12.5, leftIndent=12, bulletIndent=2, textColor=INK),
    }
    return st


def _cover(canvas, doc, data: dict[str, Any], settings: Settings) -> None:
    w, h = A4
    canvas.saveState()
    canvas.setFillColor(INK)
    canvas.rect(0, h - 120 * mm, w, 120 * mm, stroke=0, fill=1)
    canvas.setFillColor(ACCENT)
    canvas.rect(0, h - 122 * mm, w, 2 * mm, stroke=0, fill=1)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 30)
    canvas.drawString(22 * mm, h - 45 * mm, "SecuriPulse")
    canvas.setFont("Helvetica", 14)
    canvas.setFillColor(colors.HexColor("#A7F3D0"))
    canvas.drawString(22 * mm, h - 55 * mm, "Web & API Security Audit Report")
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica", 10.5)
    target = (data.get("target") or "")[:80]
    canvas.drawString(22 * mm, h - 75 * mm, f"Target:  {target}")
    created = data.get("created_at") or dt.datetime.now(dt.timezone.utc).isoformat()
    canvas.drawString(22 * mm, h - 82 * mm, f"Scan date:  {str(created)[:19].replace('T', ' ')} UTC")
    if data.get("id"):
        canvas.drawString(22 * mm, h - 89 * mm, f"Scan ID:  {data['id']}")
    canvas.setFont("Helvetica", 9)
    canvas.setFillColor(colors.HexColor("#CBD5E1"))
    canvas.drawString(22 * mm, h - 108 * mm, "CONFIDENTIAL - intended for the system owner only")

    # Grade badge
    summ = data.get("summary", {})
    grade = summ.get("grade") or "?"
    cx, cy = w - 45 * mm, h - 70 * mm
    canvas.setFillColor(colors.HexColor(GRADE_COLORS.get(grade, "#64748B")))
    canvas.circle(cx, cy, 22 * mm, stroke=0, fill=1)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 44)
    canvas.drawCentredString(cx, cy - 6 * mm, grade)
    canvas.setFont("Helvetica-Bold", 10)
    canvas.drawCentredString(cx, cy - 30 * mm, f"Score {summ.get('score', '-')}/100")

    # Lower half: summary boxes
    counts = summ.get("counts", {})
    x0, y0, bw = 22 * mm, h - 160 * mm, 31 * mm
    for i, sev in enumerate(SEVERITIES):
        x = x0 + i * (bw + 3 * mm)
        canvas.setFillColor(SEV_COLORS[sev])
        canvas.roundRect(x, y0, bw, 24 * mm, 3 * mm, stroke=0, fill=1)
        canvas.setFillColor(colors.white)
        canvas.setFont("Helvetica-Bold", 22)
        canvas.drawCentredString(x + bw / 2, y0 + 11 * mm, str(counts.get(sev, 0)))
        canvas.setFont("Helvetica", 8.5)
        canvas.drawCentredString(x + bw / 2, y0 + 4.5 * mm, sev.upper())

    canvas.setFillColor(INK)
    canvas.setFont("Helvetica-Bold", 11)
    canvas.drawString(22 * mm, 72 * mm, "Prepared by")
    canvas.setFont("Helvetica", 10)
    canvas.drawString(22 * mm, 65 * mm, settings.report_author)
    canvas.drawString(22 * mm, 59 * mm, "Course: Introduction to Cyber Security")
    canvas.setFont("Helvetica-Bold", 11)
    canvas.drawString(110 * mm, 72 * mm, "Supervisor")
    canvas.setFont("Helvetica", 10)
    canvas.drawString(110 * mm, 65 * mm, settings.report_supervisor)
    canvas.setFillColor(MUTED)
    canvas.setFont("Helvetica", 8)
    canvas.drawString(22 * mm, 20 * mm, f"Generated by SecuriPulse v{__version__} - automated, non-destructive assessment. "
                                        "Severity per CVSS v3.1; categories per OWASP Top 10:2021.")
    canvas.restoreState()


def _later(canvas, doc, data: dict[str, Any]) -> None:
    w, h = A4
    canvas.saveState()
    canvas.setStrokeColor(colors.HexColor("#E2E8F0"))
    canvas.line(18 * mm, h - 14 * mm, w - 18 * mm, h - 14 * mm)
    canvas.setFont("Helvetica-Bold", 8.5)
    canvas.setFillColor(INK)
    canvas.drawString(18 * mm, h - 11.5 * mm, "SecuriPulse Security Audit")
    canvas.setFont("Helvetica", 8.5)
    canvas.setFillColor(MUTED)
    canvas.drawRightString(w - 18 * mm, h - 11.5 * mm, (data.get("target") or "")[:70])
    canvas.drawString(18 * mm, 10 * mm, "Confidential")
    canvas.drawRightString(w - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def _severity_charts(counts: dict[str, int]) -> Drawing:
    d = Drawing(170 * mm, 62 * mm)
    data = [counts.get(s, 0) for s in SEVERITIES]
    bc = HorizontalBarChart()
    bc.x, bc.y, bc.width, bc.height = 22 * mm, 6 * mm, 80 * mm, 50 * mm
    bc.data = [list(reversed(data))]
    bc.categoryAxis.categoryNames = [s.title() for s in reversed(SEVERITIES)]
    bc.categoryAxis.labels.fontName = "Helvetica"
    bc.categoryAxis.labels.fontSize = 8
    bc.valueAxis.valueMin = 0
    bc.valueAxis.valueMax = max(max(data), 1) + 1
    bc.valueAxis.valueStep = max(1, (max(data) + 1) // 5)
    bc.valueAxis.labels.fontSize = 7
    bc.barWidth = 7
    for i, s in enumerate(reversed(SEVERITIES)):
        bc.bars[(0, i)].fillColor = SEV_COLORS[s]
    bc.bars.strokeColor = None
    d.add(bc)
    d.add(String(22 * mm, 58 * mm, "Findings by severity", fontName="Helvetica-Bold", fontSize=9))

    total = sum(data)
    if total:
        pie = Pie()
        pie.x, pie.y, pie.width, pie.height = 122 * mm, 8 * mm, 44 * mm, 44 * mm
        nonzero = [(s, c) for s, c in zip(SEVERITIES, data) if c]
        pie.data = [c for _, c in nonzero]
        pie.labels = [f"{s.title()} {c}" for s, c in nonzero]
        pie.simpleLabels = 0
        pie.sideLabels = 1
        pie.slices.fontSize = 7
        pie.slices.strokeColor = colors.white
        pie.slices.strokeWidth = 1
        for i, (s, _) in enumerate(nonzero):
            pie.slices[i].fillColor = SEV_COLORS[s]
        d.add(pie)
        d.add(Circle(144 * mm, 30 * mm, 10 * mm, fillColor=colors.white, strokeColor=None))
        d.add(String(144 * mm, 29 * mm, str(total), textAnchor="middle", fontName="Helvetica-Bold", fontSize=12))
    return d


def _exec_summary_text(data: dict[str, Any]) -> str:
    s = data.get("summary", {})
    c = s.get("counts", {})
    target = data.get("target", "the target")
    parts = [f"SecuriPulse performed an automated, non-destructive security assessment of <b>{_t(target)}</b>. "
             f"The application received a security score of <b>{s.get('score')}/100 (grade {s.get('grade')})</b> "
             f"and an overall risk rating of <b>{_t(s.get('risk_level'))}</b>."]
    serious = c.get("critical", 0) + c.get("high", 0)
    if serious:
        parts.append(f" {serious} finding(s) are rated Critical or High and should be fixed before the "
                     "application is exposed to real users.")
    elif c.get("medium", 0):
        parts.append(" No Critical or High issues were found; the Medium findings are hardening gaps that "
                     "should be scheduled in the next sprint.")
    else:
        parts.append(" No significant weaknesses were identified by the automated checks.")
    parts.append(" Every finding below includes the evidence observed, its CVSS v3.1 vector and score, the "
                 "OWASP Top 10 category and step-by-step remediation for the detected technology stack.")
    return "".join(parts)


def build_pdf(data: dict[str, Any], settings: Settings | None = None) -> bytes:
    settings = settings or get_settings()
    st = _styles()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=20 * mm, bottomMargin=18 * mm,
                            title=f"SecuriPulse report - {data.get('target', '')}",
                            author=settings.report_author, subject="Web application security audit")
    findings: list[dict[str, Any]] = data.get("findings", [])
    summ = data.get("summary", {})
    story: list[Any] = [PageBreak()]

    # ---------------------------------------------------------------- summary
    story.append(Paragraph("1. Executive summary", st["h1"]))
    story.append(Paragraph(_exec_summary_text(data), st["body"]))
    story.append(Spacer(1, 6))
    stats = data.get("stats", {})
    techs = data.get("technologies", {})
    metrics = [
        ["Security score", f"{summ.get('score')}/100 (grade {summ.get('grade')})",
         "Highest CVSS", f"{summ.get('max_cvss', 0)}"],
        ["Total findings", str(summ.get("total", len(findings))),
         "Scan duration", f"{stats.get('duration_seconds', '-')} s"],
        ["Pages crawled", str(stats.get("pages_crawled", "-")),
         "HTTP requests", str(stats.get("requests", "-"))],
        ["Injection points", str(stats.get("injection_points", "-")),
         "Detected stack", ", ".join(f"{k} {v}".strip() for k, v in techs.items())[:60] or "-"],
    ]
    t = Table([[Paragraph(_t(c), st["cell"]) for c in row] for row in metrics],
              colWidths=[32 * mm, 52 * mm, 32 * mm, 58 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), LIGHT), ("BACKGROUND", (2, 0), (2, -1), LIGHT),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
    ]))
    story += [t, Spacer(1, 8), _severity_charts(summ.get("counts", {}))]

    top = [f for f in findings if f["severity"] in ("critical", "high")][:5]
    if top:
        story.append(Paragraph("Top priorities", st["h2"]))
        for f in top:
            story.append(Paragraph(
                f"<b>{_t(f['title'])}</b> ({f['severity'].title()}, CVSS {f['cvss_score']}) - "
                f"{_t((f.get('remediation') or {}).get('steps', [''])[0])}", st["bullet"], bulletText="\u2022"))

    # --------------------------------------------------------- overview table
    story.append(CondPageBreak(60 * mm))
    story.append(Paragraph("2. Findings overview", st["h1"]))
    rows = [[Paragraph("<b>#</b>", st["cell"]), Paragraph("<b>Severity</b>", st["cell"]),
             Paragraph("<b>CVSS</b>", st["cell"]), Paragraph("<b>Finding</b>", st["cell"]),
             Paragraph("<b>Location</b>", st["cell"])]]
    for i, f in enumerate(findings, 1):
        loc = f["url"] + (f" [{f['parameter']}]" if f.get("parameter") else "")
        rows.append([Paragraph(str(i), st["cell"]), Paragraph(f["severity"].upper(), st["cellw"]),
                     Paragraph(f"{f['cvss_score']:.1f}", st["cell"]), Paragraph(_t(f["title"]), st["cell"]),
                     Paragraph(_t(loc[:110]), st["cell"])])
    table = Table(rows, colWidths=[8 * mm, 20 * mm, 14 * mm, 66 * mm, 66 * mm], repeatRows=1)
    style = [("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#CBD5E1")),
             ("BACKGROUND", (0, 0), (-1, 0), LIGHT), ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]
    for i, f in enumerate(findings, 1):
        style.append(("BACKGROUND", (1, i), (1, i), SEV_COLORS[f["severity"]]))
    table.setStyle(TableStyle(style))
    story.append(table if findings else Paragraph("No findings.", st["body"]))

    # ------------------------------------------------------- detailed findings
    story.append(PageBreak())
    story.append(Paragraph("3. Detailed findings and remediation", st["h1"]))
    for i, f in enumerate(findings, 1):
        rem = f.get("remediation") or {}
        sev = f["severity"]
        head = Table([[Paragraph(f"{sev.upper()}<br/>{f['cvss_score']:.1f}", st["cellw"]),
                       Paragraph(f"<b>{i}. {_t(f['title'])}</b><br/>"
                                 f"<font color='#64748B' size='7.5'>{_t(f['category'])} | {_t(f['cwe'])} | "
                                 f"confidence: {_t(f.get('confidence'))}</font>", st["cell"])]],
                     colWidths=[20 * mm, 154 * mm])
        head.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, 0), SEV_COLORS[sev]),
                                  ("BACKGROUND", (1, 0), (1, 0), LIGHT),
                                  ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                  ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
        block: list[Any] = [head, Spacer(1, 4)]
        block.append(Paragraph(f"<b>Location:</b> {_t(f['url'])}"
                               + (f" &nbsp; <b>Parameter:</b> {_t(f['parameter'])}" if f.get("parameter") else ""),
                               st["body"]))
        block.append(Paragraph(f"<b>CVSS v3.1:</b> {_t(f.get('cvss_vector') or 'Informational (not scored)')}",
                               st["body"]))
        story.append(KeepTogether(block))
        story.append(Paragraph("<b>Description.</b> " + _t(f["description"]), st["body"]))
        if rem.get("business_impact"):
            story.append(Paragraph("<b>Business impact.</b> " + _t(rem["business_impact"]), st["body"]))
        if f.get("evidence"):
            story.append(Paragraph("Evidence", st["h3"]))
            story.append(Preformatted(_plain(f["evidence"], 700), st["code"]))
        if f.get("request"):
            story.append(Paragraph(f"<font color='#64748B'>Proof request: {_t(f['request'][:300])}</font>",
                                   st["small"]))
        if rem.get("steps"):
            src = "AI (Gemini)" if rem.get("source") == "gemini" else "SecuriPulse knowledge base"
            story.append(Paragraph(f"Remediation <font size='7.5' color='#64748B'>({src})</font>", st["h3"]))
            for step in rem["steps"]:
                story.append(Paragraph(_t(step), st["bullet"], bulletText="\u2022"))
        for sn in (rem.get("snippets") or [])[:2]:
            story.append(Paragraph(f"<font size='8' color='#64748B'>{_t(sn.get('label') or sn.get('stack'))}</font>",
                                   st["small"]))
            story.append(Preformatted(_plain(sn["code"], 900), st["code"]))
        if rem.get("references"):
            story.append(Paragraph("References: " + ", ".join(_t(r) for r in rem["references"][:3]), st["small"]))
        story.append(Spacer(1, 10))

    # ------------------------------------------------------------ methodology
    story.append(PageBreak())
    story.append(Paragraph("4. Methodology and scope", st["h1"]))
    scope = data.get("scope", {})
    story.append(Paragraph(
        f"<b>Authorization.</b> The target was approved by the scope guard via <b>{_t(scope.get('method', '-'))}</b>: "
        f"{_t(scope.get('reason', ''))} Resolved addresses: {_t(', '.join(scope.get('addresses', [])))}. "
        "All traffic was pinned to these addresses; redirects to other hosts were not followed.", st["body"]))
    story.append(Spacer(1, 4))
    checks = [
        ("Security headers", "CSP, HSTS, X-Frame-Options/frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy."),
        ("Cookie flags", "Secure, HttpOnly and SameSite on every Set-Cookie observed."),
        ("CORS", "Origin reflection, null origin and wildcard policies using an unresolvable .invalid origin."),
        ("SSL/TLS", "Certificate trust and expiry, negotiated cipher, TLS 1.0/1.1 support."),
        ("Fingerprinting", "Server/framework banners and technology detection used for tailored fixes."),
        ("Sensitive files", "25+ well-known paths (.git, .env, backups, phpinfo, API docs) with content validation and soft-404 detection."),
        ("Crawler", "Same-origin links, GET forms and API routes extracted from JavaScript bundles; destructive links and password forms are skipped."),
        ("Reflected XSS", "Unique alphanumeric canary followed by a harmless made-up HTML tag; no script is ever sent."),
        ("SQL injection", "Error-based detection with a single quote and confirmation with balanced quotes; no data is extracted."),
        ("Ports", "TCP connect to ~24 common service ports on the authorized IP only."),
    ]
    ct = Table([[Paragraph(f"<b>{a}</b>", st["cell"]), Paragraph(b, st["cell"])] for a, b in checks],
               colWidths=[34 * mm, 140 * mm])
    ct.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#CBD5E1")),
                            ("BACKGROUND", (0, 0), (0, -1), LIGHT), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story += [ct, Spacer(1, 8)]
    story.append(Paragraph("Severity rating", st["h2"]))
    story.append(Paragraph(
        "Each finding carries a CVSS v3.1 base vector; the score is computed with the official FIRST formula "
        "(Critical 9.0-10.0, High 7.0-8.9, Medium 4.0-6.9, Low 0.1-3.9, Informational 0). The overall security "
        "score starts at 100 and deducts weighted points per finding with diminishing returns for repeats; any "
        "Critical finding caps the score at 39 and any High finding at 59.", st["body"]))
    story.append(Paragraph("Limitations and disclaimer", st["h2"]))
    story.append(Paragraph(
        "Automated scanning cannot prove the absence of vulnerabilities. Business-logic flaws, authorization "
        "issues between users, stored and DOM-based XSS, blind SQL injection and vulnerabilities behind "
        "authentication that was not supplied are outside the scope of this assessment. Findings should be "
        "verified and complemented by a manual penetration test. This report was produced only for a target "
        "the requester confirmed they own or are authorized to test.", st["body"]))

    doc.build(story, onFirstPage=lambda c, d: _cover(c, d, data, settings),
              onLaterPages=lambda c, d: _later(c, d, data))
    return buf.getvalue()
