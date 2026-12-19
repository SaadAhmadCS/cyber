"""Build the viva slide deck docs/slides/SecuriPulse_Viva.pptx (python-pptx).

Numbers come from backend/benchmarks/results/benchmark_results.json.

    pip install python-pptx
    python docs/tools/build_slides.py
"""

from __future__ import annotations

import json
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Emu, Inches, Pt

ROOT = Path(__file__).resolve().parents[2]
FIG = ROOT / "docs/figures"
OUT = ROOT / "docs/slides"
RES = json.loads((ROOT / "backend/benchmarks/results/benchmark_results.json").read_text())
T = {t["target"].split(" (")[0]: t for t in RES["targets"]}

BG = RGBColor(0x0B, 0x10, 0x18)
PANEL = RGBColor(0x14, 0x1C, 0x28)
FG = RGBColor(0xE6, 0xED, 0xF3)
MUTED = RGBColor(0x8B, 0x98, 0xA9)
ACCENT = RGBColor(0x2E, 0xE6, 0xA6)
CYAN = RGBColor(0x4C, 0xC9, 0xF0)
DANGER = RGBColor(0xFF, 0x4D, 0x6D)
AMBER = RGBColor(0xFF, 0xB7, 0x03)
FONT = "Segoe UI"

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
BLANK = prs.slide_layouts[6]
W, H = prs.slide_width, prs.slide_height


def text(slide, x, y, w, h, s, size=18, color=FG, bold=False, align=PP_ALIGN.LEFT, font=FONT):
    tb = slide.shapes.add_textbox(x, y, w, h)
    tf = tb.text_frame
    tf.word_wrap = True
    lines = s if isinstance(s, list) else [s]
    for i, line in enumerate(lines):
        para = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        para.alignment = align
        r = para.add_run()
        r.text = line
        r.font.size, r.font.bold, r.font.name = Pt(size), bold, font
        r.font.color.rgb = color
    return tb


def box(slide, x, y, w, h, fill=PANEL, line=None):
    shp = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h)
    shp.adjustments[0] = 0.08
    shp.fill.solid()
    shp.fill.fore_color.rgb = fill
    if line is None:
        shp.line.fill.background()
    else:
        shp.line.color.rgb = line
        shp.line.width = Pt(1.25)
    shp.shadow.inherit = False
    return shp


def bullets(slide, x, y, w, h, items, size=18, color=FG, bullet_color=ACCENT, gap=8):
    tb = slide.shapes.add_textbox(x, y, w, h)
    tf = tb.text_frame
    tf.word_wrap = True
    for i, item in enumerate(items):
        para = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        para.space_after = Pt(gap)
        r = para.add_run()
        r.text = "▸  "
        r.font.size, r.font.color.rgb, r.font.name = Pt(size), bullet_color, FONT
        r = para.add_run()
        r.text = item
        r.font.size, r.font.color.rgb, r.font.name = Pt(size), color, FONT
    return tb


def base(title, kicker=None, n=None):
    s = prs.slides.add_slide(BLANK)
    s.background.fill.solid()
    s.background.fill.fore_color.rgb = BG
    bar = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, Inches(0.12), H)
    bar.fill.solid()
    bar.fill.fore_color.rgb = ACCENT
    bar.line.fill.background()
    if kicker:
        text(s, Inches(0.6), Inches(0.35), Inches(10), Inches(0.4), kicker.upper(), 12, ACCENT, True)
    text(s, Inches(0.6), Inches(0.65), Inches(12), Inches(0.9), title, 32, FG, True)
    text(s, Inches(0.6), Inches(7.0), Inches(9), Inches(0.3),
         "SecuriPulse · Saad Ahmad (SP24-BCS-052) · Supervisor: Dr. Sulma Rashid", 10, MUTED)
    if n:
        text(s, Inches(12.2), Inches(7.0), Inches(0.6), Inches(0.3), str(n), 10, MUTED, align=PP_ALIGN.RIGHT)
    return s


def picture(slide, name, x, y, w=None, h=None):
    return slide.shapes.add_picture(str(FIG / name), x, y, width=w, height=h)


# 1. Title -----------------------------------------------------------------
s = prs.slides.add_slide(BLANK)
s.background.fill.solid()
s.background.fill.fore_color.rgb = BG
for i, c in enumerate((ACCENT, CYAN, AMBER, DANGER)):
    r = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.8 + i * 0.5), Inches(1.6), Inches(0.35), Inches(0.08))
    r.fill.solid()
    r.fill.fore_color.rgb = c
    r.line.fill.background()
text(s, Inches(0.8), Inches(1.9), Inches(11.5), Inches(1.2), "SecuriPulse", 60, FG, True)
text(s, Inches(0.8), Inches(3.0), Inches(11.5), Inches(1.0),
     "Automated Web & API Vulnerability Scanner with AI-Driven Remediation", 26, ACCENT)
text(s, Inches(0.8), Inches(4.4), Inches(11), Inches(1.6), [
    "Saad Ahmad  ·  SP24-BCS-052",
    "Supervisor: Dr. Sulma Rashid",
    "Introduction to Cyber Security (CSC354)  ·  6th Semester",
], 18, MUTED)

# 2. Problem ----------------------------------------------------------------
s = base("Why this project?", "Problem", 2)
cards = [
    ("Cost and complexity", "Professional scanners are expensive or hard to set up, so small teams and students skip security testing."),
    ("Generic advice", "Reports list problems but rarely say how to fix them in the team's own framework."),
    ("Easy to misuse", "Most scanners will point at any site. Unauthorised scanning is an offence under PECA 2016."),
]
for i, (h, b) in enumerate(cards):
    x = Inches(0.6 + i * 4.15)
    box(s, x, Inches(2.0), Inches(3.9), Inches(3.6), line=[DANGER, AMBER, CYAN][i])
    text(s, x + Inches(0.3), Inches(2.3), Inches(3.3), Inches(0.6), h, 22, [DANGER, AMBER, CYAN][i], True)
    text(s, x + Inches(0.3), Inches(3.1), Inches(3.3), Inches(2.4), b, 17, FG)
text(s, Inches(0.6), Inches(6.0), Inches(12), Inches(0.6),
     "Goal: find common OWASP Top 10 flaws, score them with CVSS v3.1, explain the fix for the exact stack, and refuse to be misused.",
     17, ACCENT)

# 3. Solution ---------------------------------------------------------------
s = base("What SecuriPulse does", "Solution", 3)
feats = [
    ("11 scan phases", "Headers, TLS, ports, 26 sensitive files, crawler with JS route discovery, cookies, CORS, reflected XSS, error-based SQLi, error leaks"),
    ("CVSS v3.1 + OWASP", "Official FIRST formula, CWE and OWASP Top 10:2021 for every finding, 0-100 score and A-F grade"),
    ("AI remediation", "Gemini with validated JSON output; offline library of 183 fixes for 7 stacks when there is no key or no internet"),
    ("Live dashboard", "Next.js: live progress (SSE), charts, finding detail, history, before/after compare, PDF report"),
    ("Ethics in code", "Authorisation box, ownership token for public domains, pinned DNS, rate limits, audit log"),
    ("Tested", "79 automated tests; benchmark on VulnShop, SafeShop, OWASP Juice Shop and DVWA"),
]
for i, (h, b) in enumerate(feats):
    col, row = i % 3, i // 3
    x, y = Inches(0.6 + col * 4.15), Inches(1.8 + row * 2.5)
    box(s, x, y, Inches(3.9), Inches(2.25))
    text(s, x + Inches(0.25), y + Inches(0.2), Inches(3.4), Inches(0.5), h, 20, ACCENT, True)
    text(s, x + Inches(0.25), y + Inches(0.8), Inches(3.4), Inches(1.4), b, 14, FG)

# 4. Architecture -------------------------------------------------------------
s = base("Architecture", "Design", 4)
picture(s, "fig_architecture.png", Inches(0.6), Inches(1.6), w=Inches(8.4))
bullets(s, Inches(9.3), Inches(1.8), Inches(3.8), Inches(5), [
    "FastAPI + aiohttp async engine",
    "Scope guard in front of every scan",
    "SQLAlchemy: SQLite or PostgreSQL / Supabase",
    "Gemini, with offline fallback",
    "PDF + JSON reports",
    "Docker lab on an internal network",
], 16)

# 5. Detection --------------------------------------------------------------
s = base("How detection stays safe and accurate", "Techniques", 5)
rows = [
    ("SQL injection", "Add one quote → new DB error?  Then two quotes → error gone = confirmed. No UNION, no SLEEP, no data read."),
    ("Reflected XSS", "Random canary, then a made-up tag like <spx3k9a2b>. Reported only if it comes back unencoded. No script sent."),
    ("Sensitive files", "Content must match (.env needs KEY=value, .git/HEAD needs ref:). Soft-404 page fingerprinted first."),
    ("Crawler", "Same-origin, page and depth limits, API routes pulled from JS bundles, never follows logout/delete/reset links."),
    ("CVSS v3.1", "SQLi AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H = 9.8 Critical; reflected XSS = 6.1 Medium."),
]
for i, (h, b) in enumerate(rows):
    y = Inches(1.7 + i * 1.03)
    box(s, Inches(0.6), y, Inches(12.1), Inches(0.9))
    text(s, Inches(0.85), y + Inches(0.22), Inches(2.6), Inches(0.5), h, 18, ACCENT, True)
    text(s, Inches(3.5), y + Inches(0.2), Inches(9.0), Inches(0.6), b, 15, FG)

# 6. Ethics -----------------------------------------------------------------
s = base("Ethical guardrails built into the code", "Safety", 6)
bullets(s, Inches(0.6), Inches(1.8), Inches(6.2), Inches(5), [
    "API refuses any scan without authorized = true",
    "Public domains must prove ownership: token at /.well-known/securipulse.txt or DNS TXT",
    "Cloud metadata, link-local and reserved IPs always blocked",
    "DNS pinned after the check: no rebinding tricks",
    "15 req/s, 6 parallel, 1,500-request budget, GET only by default",
    "Every allowed or denied request in the audit log",
], 17)
box(s, Inches(7.3), Inches(1.9), Inches(5.4), Inches(3.9), line=AMBER)
text(s, Inches(7.6), Inches(2.15), Inches(4.9), Inches(0.5), "PECA 2016", 22, AMBER, True)
text(s, Inches(7.6), Inches(2.8), Inches(4.9), Inches(2.9),
     "Unauthorised access to an information system is an offence in Pakistan. SecuriPulse treats authorisation as a "
     "technical requirement, not a line in the README. All experiments ran on the author's own machine in an "
     "isolated Docker network.", 16, FG)

# 7. Results ----------------------------------------------------------------
s = base("Measured results", "Evaluation", 7)
stats = [
    (f"{T['VulnShop']['detected']}/{T['VulnShop']['expected']}", "VulnShop flaws found", ACCENT),
    (str(T["VulnShop"]["false_positives"] + T["SafeShop"]["false_positives"]), "false positives (VulnShop + SafeShop)", CYAN),
    (f"{T['OWASP Juice Shop']['detected']}/{T['OWASP Juice Shop']['expected']}", "Juice Shop in-scope flaws", AMBER),
    (f"{T['DVWA']['detected']}/{T['DVWA']['expected']}", "DVWA in-scope flaws", DANGER),
]
for i, (big, small, c) in enumerate(stats):
    x = Inches(0.6 + i * 3.1)
    box(s, x, Inches(1.7), Inches(2.85), Inches(1.6))
    text(s, x, Inches(1.8), Inches(2.85), Inches(0.9), big, 40, c, True, PP_ALIGN.CENTER)
    text(s, x + Inches(0.15), Inches(2.7), Inches(2.55), Inches(0.6), small, 13, MUTED, align=PP_ALIGN.CENTER)
picture(s, "fig_detection.png", Inches(0.6), Inches(3.55), h=Inches(3.3))
picture(s, "fig_performance.png", Inches(6.9), Inches(3.55), h=Inches(3.3))

# 8. Severity + demo ----------------------------------------------------------
s = base("What the scans found", "Evaluation", 8)
picture(s, "fig_severity.png", Inches(0.6), Inches(1.6), w=Inches(7.4))
bullets(s, Inches(8.3), Inches(1.8), Inches(4.6), Inches(5), [
    f"Scans took {min(t['time_mean_s'] for t in T.values()):.1f}-{max(t['time_mean_s'] for t in T.values()):.1f} s and "
    f"{min(t['requests'] for t in T.values())}-{max(t['requests'] for t in T.values())} requests",
    "Each vulnerable app had a critical SQL injection, so each got grade F",
    f"SafeShop (secure twin): grade A, score {T['SafeShop']['score']}",
    "Extra lab findings were confirmed by hand with curl",
], 16)

# 9. Limitations ------------------------------------------------------------
s = base("Limitations and future work", "Honest scope", 9)
bullets(s, Inches(0.6), Inches(1.8), Inches(6), Inches(5), [
    "No blind / time-based SQL injection",
    "No stored or DOM-based XSS (needs a browser)",
    "No access-control or business-logic testing",
    "Login only through a pasted session cookie",
    "Gemini tested with a simulated client; live output quality not measured",
], 17, bullet_color=DANGER)
bullets(s, Inches(7.0), Inches(1.8), Inches(5.8), Inches(5), [
    "Headless browser for DOM XSS",
    "Tests generated from OpenAPI specs",
    "Job queue and scheduled re-scans",
    "SARIF export for CI code scanning",
    "User study of AI-generated fixes",
], 17, bullet_color=CYAN)

# 10. Demo / thanks -----------------------------------------------------------
s = base("Live demo", "Thank you", 10)
bullets(s, Inches(0.6), Inches(1.8), Inches(7.5), Inches(5), [
    "Scope check refuses a site I don't own",
    "Juice Shop scan with live progress",
    "SQL injection: evidence, CVSS breakdown, fix for Express",
    "Authenticated DVWA scan",
    "Compare VulnShop vs SafeShop, then download the PDF",
], 18)
box(s, Inches(8.6), Inches(2.0), Inches(4.1), Inches(2.6), line=ACCENT)
text(s, Inches(8.8), Inches(2.3), Inches(3.7), Inches(2.2),
     ["docker compose up --build -d", "", "open http://localhost:3000"], 14, ACCENT, font="Consolas")
text(s, Inches(8.6), Inches(5.0), Inches(4.1), Inches(0.8), "Questions?", 32, FG, True, PP_ALIGN.CENTER)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    prs.save(OUT / "SecuriPulse_Viva.pptx")
    print("wrote", OUT / "SecuriPulse_Viva.pptx", len(prs.slides), "slides")


if __name__ == "__main__":
    main()
