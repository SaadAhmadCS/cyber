"""SecuriPulse benchmark: detection accuracy, false positives and speed.

Targets (all local; never point this at a site you do not own):

* VulnShop  - our deliberately vulnerable Flask app, full ground truth (19 flaws).
* SafeShop  - the same shop implemented securely; every medium+ finding is a
              false positive.
* OWASP Juice Shop and DVWA (docker-compose lab) - scored against the subset of
  their *documented* vulnerabilities that fall inside SecuriPulse's scope
  (EXPECTED_LAB below). Lab findings not in that list are printed for manual
  review rather than silently counted as true or false positives.

Usage:
    python benchmarks/benchmark.py                       # local apps only
    python benchmarks/benchmark.py --juice http://127.0.0.1:3001 --dvwa http://127.0.0.1:8081
    python benchmarks/benchmark.py --repeat 3 --out results/

Writes benchmark_results.json and benchmark_results.md.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from werkzeug.serving import make_server  # noqa: E402

from securipulse.context import ScanOptions  # noqa: E402
from securipulse.engine import run_scan  # noqa: E402
from tests.targets import hardened, vulnapp  # noqa: E402

# Informational check ids are never counted as true or false positives.
INFO_ONLY = {"exposure.robots", "headers.permissions_policy", "tls.no_https", "ports.open"}

# Documented lab vulnerabilities that SecuriPulse is designed to find.
# (check_id, path or None, parameter or None, why it is a real issue)
EXPECTED_LAB = {
    "juice": [
        ("sqli.error_based", "/rest/products/search", "q", "Juice Shop challenge: login/search SQL injection"),
        ("exposure.dir_listing", "/ftp", None, "Juice Shop challenge: confidential document in /ftp"),
        ("exposure.metrics", None, None, "Juice Shop challenge: exposed Prometheus metrics"),
        ("errors.stack_trace", None, None, "Juice Shop challenge: error handling leaks stack traces"),
        ("headers.csp_missing", None, None, "No Content-Security-Policy on the app"),
        ("cors.wildcard", None, None, "API answers with Access-Control-Allow-Origin: *"),
    ],
    "dvwa": [
        ("sqli.error_based", "/vulnerabilities/sqli/", "id", "DVWA module: SQL Injection (low)"),
        ("xss.reflected", "/vulnerabilities/xss_r/", "name", "DVWA module: Reflected XSS (low)"),
        ("exposure.config_backup", None, None, "Backup of config.inc.php with DB credentials"),
        ("exposure.dir_listing", None, None, "Apache directory listing enabled"),
        ("exposure.phpinfo", None, None, "phpinfo() page exposed"),
        ("headers.csp_missing", None, None, "No Content-Security-Policy"),
        ("headers.clickjacking", None, None, "No X-Frame-Options / frame-ancestors"),
        ("info.banner_server", None, None, "Apache version disclosed in Server header"),
    ],
}
# Findings outside EXPECTED_LAB that were checked by hand (curl) on
# 2026-12-18 and confirmed to be real issues on these lab images. Anything
# else that shows up is counted as a false positive until reviewed.
REVIEWED_TRUE = {
    "juice": {
        "exposure.api_docs": "GET /api-docs/ returns the Swagger UI page",
        "headers.referrer_policy": "No Referrer-Policy header on GET /",
    },
    "dvwa": {
        "cookies.httponly": "Set-Cookie: PHPSESSID=...; path=/ (no HttpOnly)",
        "cookies.samesite": "Set-Cookie: PHPSESSID=...; path=/ (no SameSite)",
        "headers.nosniff_missing": "No X-Content-Type-Options header",
        "headers.referrer_policy": "No Referrer-Policy header",
    },
}

# Documented lab flaws that are deliberately OUT of scope (listed so the
# report is honest about misses).
OUT_OF_SCOPE_LAB = {
    "juice": ["DOM-based XSS in the Angular search page", "Broken authentication / access control challenges",
              "Business-logic flaws (e.g. negative basket quantities)"],
    "dvwa": ["Blind SQL injection (sqli_blind)", "Stored and DOM XSS", "Command injection, file upload, "
             "file inclusion, CSRF and brute force modules (need exploitation, excluded by design)"],
}


class Server(threading.Thread):
    def __init__(self, app):
        super().__init__(daemon=True)
        self.srv = make_server("127.0.0.1", 0, app, threaded=True)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"

    def run(self):
        self.srv.serve_forever()


def match(f, cid, path, param):
    if f["check_id"] != cid:
        return False
    if path and not urlsplit(f["url"]).path.startswith(path):
        return False
    return not param or f.get("parameter") == param


def score(findings, expected):
    detected, missed = [], []
    for cid, path, param, *why in expected:
        (detected if any(match(f, cid, path, param) for f in findings) else missed).append(
            {"check_id": cid, "path": path, "parameter": param, "why": why[0] if why else ""})
    unexpected = [f for f in findings
                  if f["check_id"] not in INFO_ONLY
                  and not any(match(f, c, p, q) for c, p, q, *_ in expected)]
    return detected, missed, unexpected


async def scan(url, options, repeat):
    times, last = [], None
    for _ in range(repeat):
        t0 = time.perf_counter()
        last = await run_scan(url, options)
        times.append(time.perf_counter() - t0)
    return last, times


def summarize(name, res, times, detected, missed, unexpected, note=""):
    d = res.to_dict()
    tp, fn = len(detected), len(missed)
    return {
        "target": name, "url": res.target, "status": res.status, "note": note,
        "requests": res.stats.get("requests"), "pages": res.stats.get("pages_crawled"),
        "injection_points": res.stats.get("injection_points"),
        "time_mean_s": round(statistics.mean(times), 2), "time_runs_s": [round(t, 2) for t in times],
        "findings_total": len(d["findings"]), "counts": d["summary"]["counts"],
        "score": d["summary"]["score"], "grade": d["summary"]["grade"],
        "expected": tp + fn, "detected": tp, "missed": missed,
        "recall": round(tp / (tp + fn), 3) if tp + fn else None,
        "unexpected": [{"check_id": f["check_id"], "severity": f["severity"], "url": f["url"],
                        "parameter": f.get("parameter")} for f in unexpected],
        "detected_list": detected,
    }


async def main_async(args):
    out = []
    opts = ScanOptions(port_scan=False)
    vs, hs = Server(vulnapp.app), Server(hardened.app)
    vs.start(), hs.start()

    res, times = await scan(vs.url, opts, args.repeat)
    gt = [(c, p, q, "planted flaw") for c, p, q in vulnapp.GROUND_TRUTH]
    det, mis, unexp = score([f.to_dict() for f in res.findings], gt)
    row = summarize("VulnShop (test app)", res, times, det, mis, unexp,
                    "complete ground truth; unexpected = false positives")
    row["false_positives"] = len(unexp)
    tp = len(det)
    row["precision"] = round(tp / (tp + len(unexp)), 3) if tp + len(unexp) else None
    safe_hits = [f for f in res.findings if f.check_id in ("sqli.error_based", "xss.reflected")
                 and any(urlsplit(f.url).path == p for p, _ in vulnapp.SAFE_PARAMS)]
    row["safe_endpoint_false_positives"] = len(safe_hits)
    row["destructive_link_visited"] = "/logout" in vulnapp.VISITED
    out.append(row)

    res, times = await scan(hs.url, opts, args.repeat)
    serious = [f.to_dict() for f in res.findings if f.severity in ("medium", "high", "critical")]
    row = summarize("SafeShop (hardened app)", res, times, [], [], serious,
                    "secure implementation; every medium+ finding is a false positive")
    row["false_positives"] = len(serious)
    out.append(row)

    if args.juice:
        res, times = await scan(args.juice, ScanOptions(port_scan=False), args.repeat)
        det, mis, unexp = score([f.to_dict() for f in res.findings], EXPECTED_LAB["juice"])
        row = summarize("OWASP Juice Shop", res, times, det, mis, unexp,
                        "scored against documented in-scope flaws")
        row["out_of_scope"] = OUT_OF_SCOPE_LAB["juice"]
        reviewed = [u for u in row["unexpected"] if u["check_id"] in REVIEWED_TRUE["juice"]]
        row["reviewed_true"] = [dict(u, evidence=REVIEWED_TRUE["juice"][u["check_id"]]) for u in reviewed]
        row["false_positives"] = len(row["unexpected"]) - len(reviewed)
        out.append(row)

    if args.dvwa:
        from benchmarks.labs import dvwa_session
        cookie = dvwa_session(args.dvwa)
        o = ScanOptions(port_scan=False, extra_headers={"Cookie": cookie},
                        seed_paths=["/vulnerabilities/sqli/?id=1&Submit=Submit",
                                    "/vulnerabilities/xss_r/?name=test"])
        res, times = await scan(args.dvwa, o, args.repeat)
        det, mis, unexp = score([f.to_dict() for f in res.findings], EXPECTED_LAB["dvwa"])
        row = summarize("DVWA (security=low, logged in)", res, times, det, mis, unexp,
                        "scored against documented in-scope flaws")
        row["out_of_scope"] = OUT_OF_SCOPE_LAB["dvwa"]
        reviewed = [u for u in row["unexpected"] if u["check_id"] in REVIEWED_TRUE["dvwa"]]
        row["reviewed_true"] = [dict(u, evidence=REVIEWED_TRUE["dvwa"][u["check_id"]]) for u in reviewed]
        row["false_positives"] = len(row["unexpected"]) - len(reviewed)
        out.append(row)
    return out


def to_markdown(rows, snippets):
    lines = ["# SecuriPulse benchmark results", "",
             f"Measured on {time.strftime('%Y-%m-%d %H:%M')} (local lab, port scan off).", "",
             "| Target | Expected | Detected | Recall | FP | Findings | Requests | Mean time (s) | Grade |",
             "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        fp = r.get("false_positives", "review")
        if r.get("reviewed_true"):
            fp = f"{fp} ({len(r['reviewed_true'])} extra confirmed by hand)"
        rec = f"{r['recall']:.0%}" if r.get("recall") is not None else "-"
        lines.append(f"| {r['target']} | {r['expected'] or '-'} | {r['detected'] or '-'} | {rec} | {fp} | "
                     f"{r['findings_total']} | {r['requests']} | {r['time_mean_s']} | {r['grade']} |")
    lines.append("")
    for r in rows:
        lines += [f"## {r['target']}", "", f"- URL: `{r['url']}`  status: {r['status']}  note: {r['note']}",
                  f"- Severity counts: {r['counts']}"]
        if "precision" in r:
            lines.append(f"- Precision: {r['precision']}  safe-endpoint FPs: {r['safe_endpoint_false_positives']}"
                         f"  destructive link visited: {r['destructive_link_visited']}")
        for m in r["missed"]:
            lines.append(f"- MISSED: {m['check_id']} {m['path'] or ''} {m['parameter'] or ''}")
        reviewed_ids = {u["check_id"] for u in r.get("reviewed_true", [])}
        for u in r.get("reviewed_true", []):
            lines.append(f"- Extra finding confirmed by hand: {u['check_id']} ({u['severity']}) - {u['evidence']}")
        for u in r["unexpected"]:
            if u["check_id"] not in reviewed_ids:
                lines.append(f"- Possible false positive: {u['check_id']} ({u['severity']}) {u['url']}")
        for o in r.get("out_of_scope", []):
            lines.append(f"- Out of scope by design: {o}")
        lines.append("")
    if snippets:
        lines += ["## Remediation snippet syntax check", "",
                  f"- Unique knowledge-base snippets: {snippets['unique_snippets']}",
                  *[f"- {k}: {v}" for k, v in sorted(snippets["totals"].items())], ""]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--juice", help="Juice Shop base URL (local lab)")
    ap.add_argument("--dvwa", help="DVWA base URL (local lab)")
    ap.add_argument("--repeat", type=int, default=1, help="runs per target for timing")
    ap.add_argument("--out", default=str(ROOT / "benchmarks" / "results"))
    args = ap.parse_args()
    rows = asyncio.run(main_async(args))
    from benchmarks.validate_snippets import validate
    snippets = validate()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "benchmark_results.json").write_text(json.dumps({"targets": rows, "snippets": {
        "unique_snippets": snippets["unique_snippets"], "totals": snippets["totals"]}}, indent=2))
    md = to_markdown(rows, snippets)
    (out / "benchmark_results.md").write_text(md)
    print(md)


if __name__ == "__main__":
    main()
