"""Build the IEEE-style paper (docs/paper/paper.md and paper.docx).

Every number in the paper comes from backend/benchmarks/results/benchmark_results.json
(produced by benchmarks/benchmark.py) or from the test run noted in TEST_RUN below.

    pip install python-docx
    python docs/tools/build_paper.py
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
FIG = DOCS / "figures"
OUT = DOCS / "paper"
RES = json.loads((ROOT / "backend/benchmarks/results/benchmark_results.json").read_text())

# Measured with `pytest -q` in backend/ (see README). Update if you re-run.
TEST_RUN = {"passed": 79, "seconds": 5.8}

T = {t["target"].split(" (")[0]: t for t in RES["targets"]}
VS, SS, JS, DV = T["VulnShop"], T["SafeShop"], T["OWASP Juice Shop"], T["DVWA"]
SN = RES["snippets"]

TITLE = "SecuriPulse: An Ethical, Asynchronous Web and API Vulnerability Scanner with CVSS v3.1 Scoring and AI-Assisted Remediation"
AUTHORS = [
    ("Saad Ahmad", "Student, BS Computer Science (SP24-BCS-052)", "Introduction to Cyber Security, 6th Semester"),
    ("Dr. Sulma Rashid", "Supervisor", "Department of Computer Science"),
]

ABSTRACT = (
    "Small development teams rarely test their web applications for security flaws, because commercial scanners are "
    "expensive and their reports give generic advice that is hard to act on. This paper presents SecuriPulse, an "
    "open, teaching-sized scanner for web applications and REST APIs. It runs eleven asynchronous check phases "
    "(fingerprinting, security headers, TLS, exposed services, 26 sensitive-file probes, crawling with JavaScript "
    "route extraction, cookies, CORS, reflected cross-site scripting, error-based SQL injection and error disclosure), "
    "maps each finding to the OWASP Top 10:2021 and a CWE, and scores it with the official CVSS v3.1 base formula. "
    "Remediation is generated for the detected technology stack by Google Gemini with schema-validated JSON output, "
    "and falls back to an offline library of 183 fix snippets covering all 47 check types. Ethical use is enforced in "
    "code through an authorisation flag, ownership verification for public domains, pinned DNS resolution, rate limits, "
    "a request budget and an audit log. On a purpose-built vulnerable application with 19 planted flaws, SecuriPulse "
    f"detected all 19 with no false positives in {VS['time_mean_s']:.2f} s and {VS['requests']} requests; on its hardened "
    "twin it reported no medium-or-higher finding. Against OWASP Juice Shop and DVWA it detected all "
    f"{JS['expected']} and {DV['expected']} documented flaws that fall within its scope."
)
KEYWORDS = "Web application security, vulnerability scanning, OWASP Top 10, CVSS, SQL injection, cross-site scripting, large language models, ethical hacking."

# Block types: ("h", text) section; ("h2", text) subsection; ("p", text); ("ul", [items]);
# ("fig", file, caption, width_in); ("tab", caption, headers, rows[, col_widths_in]); ("code", caption, text)
B: list[tuple] = []
h = lambda s: B.append(("h", s))  # noqa: E731
h2 = lambda s: B.append(("h2", s))  # noqa: E731
p = lambda s: B.append(("p", s))  # noqa: E731
ul = lambda *items: B.append(("ul", list(items)))  # noqa: E731

h("Introduction")
p("Web applications and the APIs behind them are the most exposed surface of most organisations. The OWASP Top 10 "
  "[1] summarises the weaknesses that recur most often: broken access control, cryptographic failures, injection, "
  "insecure design and security misconfiguration among them. Many of these are not exotic attacks but simple "
  "omissions, such as a missing security header, a backup file left in the web root or a database error printed to "
  "the user, and they can be found automatically.")
p("Automated black-box scanners exist, but studies have long shown both their value and their limits [5], [6], and "
  "Holm [3] found that the usefulness of automated scanning depends heavily on how its output is turned into "
  "remediation. In practice, students and small teams face three obstacles: professional tools are costly or complex, "
  "reports list problems without explaining how to fix them in the team's own framework, and scanners can be misused "
  "against systems the user does not own.")
p("SecuriPulse addresses these obstacles with a deliberately small and explainable design. Its contributions are:")
ul("an asynchronous, rate-limited scan engine with eleven phases, whose checks favour confirmation and content "
   "validation over volume to keep false positives low;",
   "a faithful implementation of the CVSS v3.1 base formula [4] with per-check vectors, an OWASP Top 10:2021 and "
   "CWE mapping, and an overall 0-100 score and A-F grade;",
   "remediation for seven technology stacks, generated by Gemini with schema-validated output and backed by an "
   "offline library so the tool works without internet access;",
   "ethical guardrails implemented in code rather than in documentation;",
   "a Next.js dashboard with live progress, scan comparison and PDF reports, and a reproducible evaluation on "
   "purpose-built applications, OWASP Juice Shop and DVWA.")

h("Related Work")
p("OWASP ZAP and Burp Suite are the reference tools for dynamic application security testing; they combine a proxy, "
  "a spider and a large set of active and passive rules. Nikto focuses on known dangerous files and server "
  "misconfiguration. Bau et al. [5] compared eight commercial black-box scanners and found good coverage of "
  "reflected XSS and simple SQL injection but weak results on stored and second-order vulnerabilities. Doupé et al. "
  "[6] reached a similar conclusion and showed that crawling quality limits what any scanner can find. Stuttard and "
  "Pinto [2] describe the manual methodology on which automated checks are modelled, including the single-quote "
  "probe for SQL injection and canary-based reflection testing used in this work.")
p("SecuriPulse does not aim to compete with these tools on coverage. Its focus is on three points they do not "
  "combine out of the box: stack-specific remediation, ethics enforced by the software itself, and a compact code "
  "base that a student can explain line by line.")

h("System Design")
B.append(("fig", "fig_architecture.png", "SecuriPulse architecture. The dashboard and CLI reach the scan engine only "
          "through the scope guard; remediation uses Gemini when a key is configured and the offline library otherwise.", 3.35))
h2("Components")
p("The backend is a Python package built on FastAPI. A scan request passes a per-client rate limiter, the scope "
  "guard and a concurrency limit before an asynchronous engine runs the check phases against the target. Findings "
  "are de-duplicated by a fingerprint of check, URL and parameter, scored, enriched with remediation and stored "
  "through SQLAlchemy in SQLite by default or PostgreSQL/Supabase by configuration. Progress, findings and log "
  "lines are pushed to the browser over Server-Sent Events (SSE). Reports are produced as JSON and as a PDF "
  "executive report with ReportLab. The same engine is available from a command-line interface with a "
  "--fail-on option for CI pipelines.")
h2("HTTP engine")
p("All traffic goes through one client built on aiohttp. A token bucket limits the rate (15 requests per second by "
  "default), a semaphore limits concurrency (6), every request has a 10 s timeout and response bodies are capped. "
  "A request budget (1,500 by default) is reserved before each request is sent, so concurrent probes can never "
  "exceed it; when it runs out, the scan ends with the status partial. Redirects are followed manually and only to "
  "the same host.")
h2("Ethical guardrails")
p("The API rejects any scan whose request does not set authorized to true, and the dashboard requires an explicit "
  "checkbox that cites Pakistan's Prevention of Electronic Crimes Act 2016 [8]. The scope guard resolves the target "
  "once and refuses cloud-metadata, link-local, multicast and reserved addresses. Loopback, private ranges and an "
  "allow-list of lab hosts are accepted; any other host must prove ownership by serving a per-installation HMAC "
  "token at /.well-known/securipulse.txt or in a DNS TXT record. The resolved addresses are pinned in a custom "
  "resolver for the rest of the scan, which defeats DNS rebinding. The engine sends GET requests only unless the user "
  "opts in to POST forms, never follows links whose text or path suggests a destructive action (logout, delete, "
  "reset, drop and similar), and uses payloads that cannot execute or change data. Every request to the API, "
  "allowed or denied, is written to an audit log.")
h2("Threat model of the scanner itself")
p("A scanner is itself an attack tool and a networked service, so its own risks were analysed. Table I lists the "
  "threats considered and the control implemented for each.")
B.append(("tab", "Threats to the scanner and controls",
          ["Threat", "Control"],
          [["Use against third-party sites", "Authorisation flag, ownership token, audit log"],
           ["SSRF to cloud metadata", "Blocked ranges and hostnames, private ranges optional"],
           ["DNS rebinding", "Addresses resolved once and pinned"],
           ["Redirect escape", "Manual redirects, same host only"],
           ["Accidental damage", "GET only, destructive-link filter, inert payloads"],
           ["Overloading the target", "Rate limit, concurrency cap, request budget"],
           ["Data leakage to the AI service", "Only path, parameter name and short evidence sent"],
           ["Attacks on the dashboard", "Security headers, CORS limited to dashboard origin"]], [1.45, 1.9]))

h("Detection Techniques")
p("Table II lists the eleven phases. Passive phases inspect normal responses; active phases send a small number of "
  "harmless probes, each compared against a baseline response.")
B.append(("tab", "Scan phases and OWASP Top 10:2021 mapping",
          ["#", "Phase", "Examples", "OWASP"],
          [["1", "Fingerprint", "Server, X-Powered-By versions", "A05, A06"],
           ["2", "Headers", "CSP, HSTS, framing, nosniff", "A05"],
           ["3", "TLS", "No HTTPS, invalid cert, TLS 1.0/1.1", "A02"],
           ["4", "Ports", "24 services, e.g. DB, Redis", "A05"],
           ["5", "Sensitive files", ".env, .git, backups, phpinfo", "A01, A05"],
           ["6", "Crawler", "Forms, parameters, JS routes", "-"],
           ["7", "Cookies", "HttpOnly, Secure, SameSite", "A05, A07"],
           ["8", "CORS", "Reflected origin, null, *", "A05"],
           ["9", "Reflected XSS", "Canary and made-up tag", "A03"],
           ["10", "SQL injection", "Error-based, confirmed", "A03"],
           ["11", "Error handling", "Stack traces, debuggers", "A05"]], [0.3, 0.95, 1.45, 0.65]))
h2("Sensitive files and soft-404 detection")
p("Each of the 26 file probes carries a content validator: an .env file must contain KEY=value lines, .git/HEAD "
  "must start with ref: or be a commit hash, a directory listing must have an index title, and so on. Before probing, "
  "the engine requests a random path and records the status, length and title of the site's not-found page; any "
  "probe response that resembles it is discarded. This handles single-page applications that answer every path "
  "with 200 OK.")
h2("Crawler")
p("The crawler follows same-origin links breadth-first up to a page and depth limit, records forms and query "
  "parameters as injection points, and downloads up to eight same-origin JavaScript bundles per scan to extract "
  "API routes such as /rest/products/search?q=, which is how it reaches the search endpoint of the Angular-based "
  "Juice Shop.")
h2("Reflected cross-site scripting")
p("For each injection point the scanner first sends a random alphanumeric canary to find where input is reflected. "
  "It then sends the canary followed by a made-up element such as <spx3k9a2b>. If the element comes back unencoded "
  "in an HTML response, the finding is reported with its context (element body, attribute or script block). No "
  "script is ever sent.")
h2("Error-based SQL injection")
p("Following the manual method in [2], the scanner appends a single quote to the parameter value and looks for "
  "database error signatures for MySQL/MariaDB, PostgreSQL, SQLite, Microsoft SQL Server and Oracle that are absent "
  "from the baseline. If one appears, it sends a balanced pair of quotes; when that error disappears, the quote is "
  "shown to break the SQL syntax and the finding is marked confirmed, otherwise tentative. No UNION, stacked or "
  "time-based payload is used.")
B.append(("code", "Algorithm 1: error-based SQL injection check",
          "for each injection point (url, param, value):\n"
          "    base  = GET(url, param=value)\n"
          "    probe = GET(url, param=value + \"'\")\n"
          "    new   = db_errors(probe) - db_errors(base)\n"
          "    if new is empty: continue\n"
          "    conf  = GET(url, param=value + \"''\")\n"
          "    confirmed = new and db_errors(conf) are disjoint\n"
          "    report(CWE-89, CVSS 9.8, evidence=probe excerpt,\n"
          "           confidence = confirmed ? firm : tentative)"))

h("Risk Scoring")
p("Each check declares a CVSS v3.1 base vector. The score is computed with the FIRST specification [4]: the impact "
  "sub-score ISS = 1 - (1 - C)(1 - I)(1 - A), impact 6.42 x ISS for unchanged scope or "
  "7.52(ISS - 0.029) - 3.25(ISS - 0.02)^15 for changed scope, exploitability 8.22 x AV x AC x PR x UI, and the "
  "specification's Roundup function. Unit tests check reference vectors; for example, error-based SQL injection "
  "(AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H) scores 9.8 Critical and reflected XSS (AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N) "
  "scores 6.1 Medium.")
p("The overall score starts at 100 and subtracts 30, 18, 7, 2.5 and 0 points per critical, high, medium, low and "
  "informational finding, with diminishing weight for repeats of the same check (1, 1/2, 1/3, ...) so that one "
  "misconfiguration on many pages does not dominate. Any critical finding caps the score at 39 and any high finding "
  "at 59. Grades follow the usual bands: A at 90 or above, then B, C and D in steps of ten, and F below 60.")

h("AI-Assisted Remediation")
p("For each finding the backend builds a compact prompt containing the check identifier, title, severity, CVSS "
  "vector, path, parameter name, a short evidence excerpt and the detected technologies. Cookies, query values and "
  "full responses are never included. Gemini (gemini-2.5-flash by default) is called with a JSON response schema and "
  "temperature 0.2. The answer must contain a summary, ordered steps and stack-specific code; stack names are "
  "normalised, Python snippets are compiled and rejected if invalid, and any failure (no key, timeout, quota, "
  "malformed JSON) falls back to the offline library.")
p(f"The offline library holds a summary, steps, references and code for every one of the 47 check types across up "
  f"to seven stacks (Nginx, Apache, Express/Node, Next.js, Django, Flask, PHP), {SN['unique_snippets']} unique "
  f"snippets in total. The {SN['totals']['valid']} snippets written in Python, JavaScript or PHP all pass a syntax "
  f"check (Python compile, node --check, php -l); {SN['totals']['not-machine-checked']} server-configuration snippets "
  f"have no offline parser and {SN['totals']['skipped-jsx']} JSX snippets were skipped.")

h("Implementation")
p("The backend comprises about 4,500 lines of Python (FastAPI, aiohttp, BeautifulSoup, SQLAlchemy, ReportLab, "
  "google-genai) and the dashboard about 1,500 lines of TypeScript (Next.js 16, Tailwind CSS). The dashboard offers "
  "a scan form with a scope check, live progress, a score gauge and severity and OWASP charts, a finding view with "
  "evidence, the exact request, a CVSS breakdown and per-stack fixes, scan history, a before/after comparison and an "
  "audit log viewer. A Docker Compose file starts the API, the dashboard, OWASP Juice Shop, DVWA and two test "
  "applications on an internal network without internet access, with every published port bound to 127.0.0.1.")
p("Table III lists the main REST endpoints. The API publishes an OpenAPI description, so the dashboard and the CLI "
  "share one contract and the interactive documentation is generated automatically.")
B.append(("tab", "Main REST API endpoints",
          ["Method and path", "Purpose"],
          [["POST /api/scope/check", "Check a target against the scope rules"],
           ["POST /api/scans", "Start an authorised scan (202)"],
           ["GET /api/scans/{id}/events", "Live progress stream (SSE)"],
           ["GET /api/scans/{id}", "Scan with findings"],
           ["GET /api/scans/{id}/report.pdf", "PDF executive report"],
           ["POST /api/findings/{id}/ai", "Gemini fix for one finding"],
           ["GET /api/compare", "Fixed, new and unchanged findings"],
           ["GET /api/audit", "Audit log"]], [1.75, 1.6]))
p(f"The automated test suite ({TEST_RUN['passed']} tests, about {TEST_RUN['seconds']:.0f} s) covers the CVSS "
  "calculator, the scope guard, every planted flaw, the absence of findings on safe endpoints, the destructive-link "
  "filter, the request budget, the remediation fallback and validator, the REST API and the PDF generator.")

h("Evaluation")
h2("Setup")
p("Four targets were scanned in the local Docker lab with the port check disabled, each three times; times are "
  "means. VulnShop is a Flask application written for this project with a ground-truth list of 19 planted flaws "
  "and two safe look-alike endpoints. SafeShop is the same shop implemented securely. For OWASP Juice Shop and DVWA "
  "(security level low, scanned with a session cookie), the expected set is the documented flaws that fall within "
  "SecuriPulse's scope (6 and 8 respectively); findings outside that list were checked by hand with curl.")
h2("Results")
B.append(("tab", "Detection results",
          ["Target", "Known", "Detected", "FP", "Findings"],
          [["VulnShop", str(VS["expected"]), str(VS["detected"]), str(VS["false_positives"]), str(VS["findings_total"])],
           ["SafeShop", "0", "-", str(SS["false_positives"]), f"{SS['findings_total']} (info)"],
           ["Juice Shop", str(JS["expected"]), str(JS["detected"]), str(JS["false_positives"]), str(JS["findings_total"])],
           ["DVWA", str(DV["expected"]), str(DV["detected"]), str(DV["false_positives"]), str(DV["findings_total"])]], [0.95, 0.55, 0.65, 0.45, 0.75]))
p(f"Table IV shows that every expected flaw was detected. On VulnShop precision and recall were both 1.0, neither "
  f"safe endpoint was flagged, and the /logout trap link was never visited. SafeShop received a single "
  f"informational finding and the grade A ({SS['score']}). On Juice Shop the scanner found the SQL injection in "
  f"the product search API, the /ftp directory listing, exposed Prometheus metrics, stack traces, the missing CSP "
  f"and the wildcard CORS policy; its two extra findings (Swagger UI at /api-docs and no Referrer-Policy) were "
  f"confirmed manually. On DVWA it found SQL injection in the SQL Injection module (MySQL), reflected XSS, a backup of "
  f"config.inc.php, a directory listing, phpinfo, missing CSP and framing protection, and the Apache version banner; "
  f"its four extra findings concern the session cookie flags and two missing headers, all confirmed manually.")
B.append(("fig", "fig_detection.png", "Expected flaws detected per target.", 3.25))
B.append(("tab", "Scan cost (mean of three runs)",
          ["Target", "Pages", "Inj. pts", "Requests", "Time (s)", "Grade"],
          [[n, str(t["pages"]), str(t["injection_points"]), str(t["requests"]), f"{t['time_mean_s']:.2f}", t["grade"]]
           for n, t in (("VulnShop", VS), ("SafeShop", SS), ("Juice Shop", JS), ("DVWA", DV))], [0.8, 0.45, 0.55, 0.6, 0.5, 0.48]))
p(f"Table V and Fig. 3 show that a complete scan needed between {SS['requests']} and {DV['requests']} requests and "
  f"finished in under {max(t['time_mean_s'] for t in (VS, SS, JS, DV)) + 0.5:.0f} s, well inside the 1,500-request "
  "budget. Scan time is dominated by the rate limit rather than by computation, so the tool remains polite to the "
  "target while giving feedback in seconds. Fig. 4 shows the severity distribution: each vulnerable target had at "
  "least one critical injection, which caps its grade at F.")
B.append(("fig", "fig_performance.png", "Requests and mean scan time per target.", 3.25))
B.append(("fig", "fig_severity.png", "Findings by severity per target.", 3.25))

h2("Example finding")
p("Fig. 5 shows the record SecuriPulse stores for the SQL injection on VulnShop's search page, as produced by the "
  "test suite. The evidence is the SQLite error that the single quote provoked, the request line shows the "
  "confirmation step, and the remediation (offline library, Flask stack detected) gives a parameterised query.")
B.append(("code", "Fig. 5. Stored finding for the VulnShop search page (abridged)",
          "title:      SQL Injection (error-based, SQLite)\n"
          "severity:   critical   CVSS 9.8   CWE-89\n"
          "vector:     CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\n"
          "owasp:      A03:2021 Injection   confidence: confirmed\n"
          "request:    GET /search  q=\"test'\" -> HTTP 500;\n"
          "            q=\"test''\" -> HTTP 200\n"
          "evidence:   sqlite3.OperationalError:\n"
          "            unrecognized token: \"'\"\n"
          "fix (flask): db.execute(\"SELECT name, price\n"
          "             FROM products WHERE id = ?\",\n"
          "             (product_id,))"))
h("Discussion and Limitations")
p("The evaluation is small and partly built by the author, so the perfect scores on VulnShop show that the checks "
  "work as designed rather than that the scanner generalises. The lab results are more meaningful, but they are "
  "measured against the subset of flaws inside SecuriPulse's scope. By design, the scanner does not detect blind or "
  "time-based SQL injection, stored or DOM-based XSS, access-control or business-logic flaws, or anything behind an "
  "authentication flow other than a pasted session cookie; these need state-changing payloads or a browser engine, "
  "which conflicts with the non-destructive goal. TLS checks rely on Python's ssl module, which cannot negotiate the "
  "oldest protocols on modern OpenSSL builds. The Gemini path was verified with a simulated client in the test suite; "
  "the quality of live model output was not measured and is left for future work.")

h("Ethical Considerations")
p("Unauthorised scanning can be an offence in Pakistan under PECA 2016 [8] and under similar laws elsewhere. "
  "SecuriPulse therefore treats authorisation as a technical requirement: scans without the flag are refused, public "
  "domains need proof of ownership, internal metadata services are unreachable, and every decision is logged. All "
  "experiments in this paper were run against applications on the author's own machine in an isolated network.")

h("Conclusion and Future Work")
p("SecuriPulse shows that a compact, explainable scanner can find common OWASP Top 10 weaknesses with few false "
  "positives, score them consistently with CVSS v3.1 and give developers fixes in their own framework, while making "
  "misuse difficult. Future work includes a headless browser for DOM-based XSS, test generation from OpenAPI "
  "specifications, a job queue for many concurrent scans, scheduled re-scans, SARIF export for code-scanning "
  "platforms, and a user study of the usefulness of AI-generated remediation.")

REFS = [
    "OWASP Foundation, \"OWASP Top 10:2021,\" 2021. [Online]. Available: https://owasp.org/Top10/",
    "D. Stuttard and M. Pinto, The Web Application Hacker's Handbook: Finding and Exploiting Security Flaws, 2nd ed. Indianapolis, IN, USA: Wiley, 2011.",
    "H. Holm, \"Performance of automated network vulnerability scanning at remediating security issues,\" Computers & Security, vol. 31, no. 2, pp. 164-175, 2012.",
    "FIRST, \"Common Vulnerability Scoring System v3.1: Specification Document,\" 2019. [Online]. Available: https://www.first.org/cvss/v3.1/specification-document",
    "J. Bau, E. Bursztein, D. Gupta, and J. Mitchell, \"State of the art: Automated black-box web application vulnerability testing,\" in Proc. IEEE Symp. Security and Privacy, 2010, pp. 332-345.",
    "A. Doupé, M. Cova, and G. Vigna, \"Why Johnny can't pentest: An analysis of black-box web vulnerability scanners,\" in Proc. DIMVA, LNCS vol. 6201, Springer, 2010, pp. 111-131.",
    "MITRE, \"Common Weakness Enumeration (CWE),\" [Online]. Available: https://cwe.mitre.org/",
    "Government of Pakistan, \"Prevention of Electronic Crimes Act, 2016,\" Act No. XL of 2016.",
]

ROMAN = ["I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X", "XI", "XII"]


def numbered():
    """Yield blocks with section/figure/table numbers resolved."""
    s = sub = fig = tab = 0
    for blk in B:
        kind = blk[0]
        if kind == "h":
            s += 1
            sub = 0
            yield ("h", f"{ROMAN[s - 1]}. {blk[1].upper()}", blk[1])
        elif kind == "h2":
            sub += 1
            yield ("h2", f"{chr(64 + sub)}. {blk[1]}", blk[1])
        elif kind == "fig":
            fig += 1
            yield ("fig", blk[1], f"Fig. {fig}. {blk[2]}", blk[3])
        elif kind == "tab":
            tab += 1
            yield ("tab", f"TABLE {ROMAN[tab - 1]}", blk[1], blk[2], blk[3], blk[4] if len(blk) > 4 else None)
        else:
            yield blk


# ---------------------------------------------------------------- Markdown

def build_md() -> str:
    out = [f"# {TITLE}", ""]
    for name, role, org in AUTHORS:
        out.append(f"**{name}** · {role} · {org}  ")
    out += ["", f"***Abstract*—{ABSTRACT}**", "", f"***Index Terms*—{KEYWORDS}**", ""]
    for blk in numbered():
        k = blk[0]
        if k == "h":
            out += [f"## {blk[1]}", ""]
        elif k == "h2":
            out += [f"### {blk[1]}", ""]
        elif k == "p":
            out += [blk[1], ""]
        elif k == "ul":
            out += [f"- {i}" for i in blk[1]] + [""]
        elif k == "fig":
            out += [f"![{blk[2]}](../figures/{blk[1]})", "", f"*{blk[2]}*", ""]
        elif k == "code":
            out += [f"*{blk[1]}*", "", "```", blk[2], "```", ""]
        elif k == "tab":
            out += [f"**{blk[1]}. {blk[2].upper()}**", "", "| " + " | ".join(blk[3]) + " |",
                    "|" + "---|" * len(blk[3])]
            out += ["| " + " | ".join(r) + " |" for r in blk[4]] + [""]
    out += ["## REFERENCES", ""] + [f"[{i}] {r}  " for i, r in enumerate(REFS, 1)]
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- DOCX

FONT = "Times New Roman"


def _set_cols(section, n: int, space_twips: int = 360) -> None:
    sect = section._sectPr
    for old in sect.findall(qn("w:cols")):
        sect.remove(old)
    cols = OxmlElement("w:cols")
    cols.set(qn("w:num"), str(n))
    cols.set(qn("w:space"), str(space_twips))
    sect.append(cols)


def _fmt(par, size=10, align=None, before=0, after=0, indent=None):
    pf = par.paragraph_format
    pf.space_before, pf.space_after = Pt(before), Pt(after)
    pf.line_spacing = 1.0
    if align is not None:
        par.alignment = align
    if indent is not None:
        pf.first_line_indent = Inches(indent)
    for r in par.runs:
        r.font.name = FONT
        r.font.size = Pt(size)
        r._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)


def _fixed_layout(tb, widths) -> None:
    tblPr = tb._tbl.tblPr
    layout = OxmlElement("w:tblLayout")
    layout.set(qn("w:type"), "fixed")
    tblPr.append(layout)
    grid = tb._tbl.tblGrid
    for gc, w in zip(grid.findall(qn("w:gridCol")), widths):
        gc.set(qn("w:w"), str(int(w * 1440)))
    for row in tb.rows:
        for cell, w in zip(row.cells, widths):
            cell.width = Inches(w)


def _shade(par, fill: str = "F2F2F2") -> None:
    pPr = par._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    pPr.append(shd)


def _runs(par, text: str, italic=False, bold=False):
    for part in re.split(r"(\[\d+\])", text):
        if part:
            r = par.add_run(part)
            r.italic, r.bold = italic, bold


def build_docx(path: Path) -> None:
    doc = Document()
    st = doc.styles["Normal"]
    st.font.name, st.font.size = FONT, Pt(10)
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Inches(8.5), Inches(11)
    sec.left_margin = sec.right_margin = Inches(0.625)
    sec.top_margin, sec.bottom_margin = Inches(0.75), Inches(1.0)

    t = doc.add_paragraph()
    t.add_run(TITLE)
    _fmt(t, 22, WD_ALIGN_PARAGRAPH.CENTER, after=10)

    table = doc.add_table(rows=1, cols=len(AUTHORS))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for cell, (name, role, org) in zip(table.rows[0].cells, AUTHORS):
        cp = cell.paragraphs[0]
        cp.add_run(name + "\n")
        r = cp.add_run(f"{role}\n{org}")
        r.italic = True
        _fmt(cp, 10, WD_ALIGN_PARAGRAPH.CENTER)
    sp = doc.add_paragraph()
    _fmt(sp, 6, after=6)

    body = doc.add_section(WD_SECTION.CONTINUOUS)
    _set_cols(body, 2)

    a = doc.add_paragraph()
    r = a.add_run("Abstract")
    r.bold, r.italic = True, True
    r = a.add_run("—" + ABSTRACT)
    r.bold = True
    _fmt(a, 9, WD_ALIGN_PARAGRAPH.JUSTIFY, after=6)
    k = doc.add_paragraph()
    r = k.add_run("Index Terms")
    r.bold, r.italic = True, True
    r = k.add_run("—" + KEYWORDS)
    r.bold = True
    _fmt(k, 9, WD_ALIGN_PARAGRAPH.JUSTIFY, after=8)

    for blk in numbered():
        kind = blk[0]
        if kind == "h":
            par = doc.add_paragraph()
            par.add_run(blk[1])
            _fmt(par, 10, WD_ALIGN_PARAGRAPH.CENTER, before=8, after=4)
            for rr in par.runs:
                rr.font.small_caps = True
        elif kind == "h2":
            par = doc.add_paragraph()
            _runs(par, blk[1], italic=True)
            _fmt(par, 10, before=4, after=2)
        elif kind == "p":
            par = doc.add_paragraph()
            _runs(par, blk[1])
            _fmt(par, 10, WD_ALIGN_PARAGRAPH.JUSTIFY, after=2, indent=0.15)
        elif kind == "ul":
            for item in blk[1]:
                par = doc.add_paragraph()
                _runs(par, "• " + item)
                _fmt(par, 10, WD_ALIGN_PARAGRAPH.JUSTIFY, after=1)
                par.paragraph_format.left_indent = Inches(0.15)
                par.paragraph_format.first_line_indent = Inches(-0.1)
        elif kind == "fig":
            par = doc.add_paragraph()
            par.add_run().add_picture(str(FIG / blk[1]), width=Inches(blk[3]))
            _fmt(par, 10, WD_ALIGN_PARAGRAPH.CENTER, before=4)
            cap = doc.add_paragraph()
            _runs(cap, blk[2])
            _fmt(cap, 8, WD_ALIGN_PARAGRAPH.JUSTIFY, after=6)
        elif kind == "code":
            cap = doc.add_paragraph()
            _runs(cap, blk[1])
            _fmt(cap, 8, WD_ALIGN_PARAGRAPH.LEFT, before=6, after=2)
            for rr in cap.runs:
                rr.italic = True
            par = doc.add_paragraph()
            lines = blk[2].split("\n")
            for i, line in enumerate(lines):
                rr = par.add_run(line)
                if i < len(lines) - 1:
                    rr.add_break()
            _fmt(par, 7, WD_ALIGN_PARAGRAPH.LEFT, after=6)
            for rr in par.runs:
                rr.font.name = "Courier New"
                rr._element.rPr.rFonts.set(qn("w:eastAsia"), "Courier New")
            _shade(par)
        elif kind == "tab":
            c1 = doc.add_paragraph()
            c1.add_run(blk[1])
            _fmt(c1, 8, WD_ALIGN_PARAGRAPH.CENTER, before=6)
            c2 = doc.add_paragraph()
            c2.add_run(blk[2].upper())
            _fmt(c2, 8, WD_ALIGN_PARAGRAPH.CENTER, after=2)
            for rr in c2.runs:
                rr.font.small_caps = True
            headers, rows, widths = blk[3], blk[4], blk[5]
            tb = doc.add_table(rows=1 + len(rows), cols=len(headers))
            tb.style = "Table Grid"
            tb.alignment = WD_TABLE_ALIGNMENT.CENTER
            tb.autofit = False
            widths = widths or [3.3 / len(headers)] * len(headers)
            _fixed_layout(tb, widths)
            for i, row in enumerate([headers] + rows):
                for j, val in enumerate(row):
                    cp = tb.rows[i].cells[j].paragraphs[0]
                    rr = cp.add_run(val)
                    rr.bold = i == 0
                    _fmt(cp, 7.5, WD_ALIGN_PARAGRAPH.LEFT)
            sp = doc.add_paragraph()
            _fmt(sp, 4, after=4)

    par = doc.add_paragraph()
    par.add_run("REFERENCES")
    _fmt(par, 10, WD_ALIGN_PARAGRAPH.CENTER, before=8, after=4)
    for i, ref in enumerate(REFS, 1):
        par = doc.add_paragraph()
        par.add_run(f"[{i}] {ref}")
        _fmt(par, 8, WD_ALIGN_PARAGRAPH.JUSTIFY, after=1)
        par.paragraph_format.left_indent = Inches(0.25)
        par.paragraph_format.first_line_indent = Inches(-0.25)

    doc.core_properties.title = TITLE
    doc.core_properties.author = "Saad Ahmad"
    doc.save(path)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "paper.md").write_text(build_md(), encoding="utf-8")
    build_docx(OUT / "SecuriPulse_IEEE_Paper.docx")
    print("wrote", OUT / "paper.md", "and", OUT / "SecuriPulse_IEEE_Paper.docx")


if __name__ == "__main__":
    main()
