"""PDF executive report rendering."""

from securipulse.report.pdf import build_pdf


def test_pdf_renders(vuln_scan):
    data = vuln_scan.to_dict()
    data.update(id="test", created_at="2026-01-01T00:00:00", finished_at="2026-01-01T00:00:05")
    pdf = build_pdf(data)
    assert pdf[:4] == b"%PDF" and len(pdf) > 20_000


def test_pdf_renders_clean_scan():
    data = {"target": "http://127.0.0.1:1/", "status": "completed", "findings": [], "technologies": {},
            "summary": {"score": 100, "grade": "A", "risk_level": "Low", "max_cvss": 0.0, "total": 0,
                        "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}},
            "stats": {"requests": 10, "duration": 1.0, "pages": 1}, "scope": {}, "log": []}
    assert build_pdf(data)[:4] == b"%PDF"
