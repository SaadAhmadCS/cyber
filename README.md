<div align="center">

# 🛡️ SecuriPulse

**Automated Web & API Vulnerability Scanner with AI-Driven Remediation**

Introduction to Cyber Security · 6th Semester project
**Saad Ahmad** (SP24-BCS-052) · Supervisor: **Dr. Sulma Rashid**

</div>

SecuriPulse scans a web application or REST API you are authorised to test, maps every weakness to the
**OWASP Top 10:2021**, scores it with the official **CVSS v3.1** formula, and explains how to fix it in the
target's own technology stack, using **Google Gemini** when an API key is set and a built-in, offline fix library
otherwise. Results appear live in a **Next.js dashboard** and as a polished **PDF executive report**.

> ⚠️ **Ethics first.** Only scan systems you own or have written permission to test. Unauthorised scanning is an
> offence under Pakistan's PECA 2016 (sections 3-5) and similar laws worldwide. SecuriPulse enforces this in code:
> see [Ethical guardrails](#ethical-guardrails).

---

## Contents
1. [Features](#features)
2. [Quick start (Docker, 2 commands)](#quick-start-docker)
3. [Running without Docker](#running-without-docker)
4. [Command-line scanner](#command-line-scanner)
5. [Architecture](#architecture)
6. [What it checks](#what-it-checks)
7. [Ethical guardrails](#ethical-guardrails)
8. [AI remediation (Gemini)](#ai-remediation-gemini)
9. [Measured results](#measured-results)
10. [Tests and benchmark](#tests-and-benchmark)
11. [Project layout](#project-layout)
12. [Screenshots](#screenshots)
13. [Limitations and future work](#limitations-and-future-work)

## Features

| Area | What you get |
|---|---|
| Scanner | Async engine (aiohttp) with 11 phases and 47 check types: security headers, cookie flags, CORS, TLS, technology fingerprinting, 26 sensitive-file probes, 24-port service check, crawler with JavaScript API-route discovery, reflected-XSS canary and error-based SQL injection |
| Scoring | Official CVSS v3.1 base score and vector for every finding, CWE id, OWASP category, confidence level, overall 0-100 score and A-F grade |
| AI remediation | Gemini (structured JSON output, validated, syntax-checked Python) with stack-specific fixes for Nginx, Apache, Express/Node, Next.js, Django, Flask and PHP; automatic fallback to a 183-snippet offline fix library |
| Dashboard | Next.js 16 + TypeScript + Tailwind: new-scan form with authorisation checkbox and scope check, **live progress over Server-Sent Events**, score gauge, severity donut, OWASP chart, filterable findings with evidence, CVSS breakdown and per-stack fixes, history, **before/after comparison**, audit log |
| Reports | PDF executive report (cover, grade, charts, top priorities, detailed findings, methodology, limitations) and JSON export |
| Safety | Authorisation checkbox, scope guard with domain-ownership verification, pinned DNS, rate limiting, request budget, destructive-link filter, append-only audit log |
| Storage | SQLAlchemy: SQLite by default; PostgreSQL / Supabase by changing one environment variable |
| Lab | One `docker compose up` starts the app plus OWASP Juice Shop, DVWA and two purpose-built test apps on an isolated network |
| Quality | 79 automated tests (pytest) and a reproducible benchmark script |

## Quick start (Docker)

Requirements: Docker Desktop (or Docker Engine + Compose v2).

```bash
docker compose up --build -d
```

Open **http://localhost:3000**, tick the authorisation box, pick a lab target (e.g. *OWASP Juice Shop*) and press
**Start security scan**. To enable Gemini, create a `.env` file next to `docker-compose.yml` first:

```bash
echo "GEMINI_API_KEY=your-key-from-aistudio.google.com" > .env
```

| Service | URL (host) | Name inside the lab network |
|---|---|---|
| Dashboard | http://localhost:3000 | - |
| API + Swagger docs | http://localhost:8000/docs | `backend` |
| OWASP Juice Shop | http://localhost:3001 | `http://juice-shop:3000` |
| DVWA | http://localhost:8081 (login admin / password, then "Create / Reset Database") | `http://dvwa` |
| VulnShop (vulnerable test app) | internal only | `http://vulnapp:5000` |
| SafeShop (hardened test app) | internal only | `http://hardenedapp:5000` |

All ports are bound to `127.0.0.1`, and the vulnerable apps sit on an `internal` Docker network with no internet
access. Stop everything with `docker compose down` (add `-v` to delete scan history).

**Authenticated DVWA scan:** DVWA's vulnerable pages need a login. Get a session cookie with
`python backend/benchmarks/labs.py http://localhost:8081`, paste it into *Scan options → Session cookie*, and scan
`http://dvwa`.

## Running without Docker

Python 3.11+ and Node.js 20+.

```bash
# 1. API (terminal 1)
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
cp .env.example .env                                   # optional: add GEMINI_API_KEY
python -m securipulse serve --port 8000

# 2. Dashboard (terminal 2)
cd frontend
npm install
npm run dev                                            # http://localhost:3000

# 3. A target to practise on (terminal 3)
cd backend
python -m tests.targets.vulnapp --port 5001            # then scan http://127.0.0.1:5001
```

`.env` is read from the environment; on Windows use `set GEMINI_API_KEY=...` or the Docker setup.

## Command-line scanner

```bash
cd backend
python -m securipulse scan http://127.0.0.1:5001 --authorized --pdf report.pdf --json report.json
python -m securipulse scan http://127.0.0.1:3001 --authorized --ai --ai-limit 3      # Gemini for top 3 findings
python -m securipulse scan http://127.0.0.1:5001 --authorized --fail-on high         # exit code 1 for CI pipelines
python -m securipulse verify-token example.com                                       # ownership token for a public domain
```

Useful flags: `--passive` (no XSS/SQLi probes), `--no-ports`, `--max-pages N`, `--header "Cookie: ..."`,
`--seed /path?x=1`, `--allow-post`.

## Architecture

![Architecture](docs/figures/fig_architecture.png)

```mermaid
flowchart LR
  U[User] -->|browser| FE[Next.js dashboard]
  U -->|terminal| CLI[CLI]
  FE -->|REST + SSE| API[FastAPI service]
  API --> G{{Scope guard\nauthorisation + ownership}}
  G -->|approved| ENG[Async scan engine]
  CLI --> G
  ENG --> T[(Target app)]
  ENG --> SC[CVSS v3.1 scoring]
  SC --> REM[Remediation]
  REM -->|key set| GEM[Gemini API]
  REM -->|offline| KB[Fix library]
  API --> DB[(SQLite / PostgreSQL)]
  API --> PDF[PDF + JSON reports]
  API --> AUD[(Audit log)]
```

More detail (scan pipeline, sequence diagram, data model): [docs/architecture.md](docs/architecture.md).

## What it checks

| # | Phase | Examples of findings | OWASP 2021 |
|---|---|---|---|
| 1 | Fingerprinting | Server / X-Powered-By version disclosure, framework detection | A05, A06 |
| 2 | Security headers | Missing/weak CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy | A05 |
| 3 | TLS | No HTTPS, invalid/expired/expiring certificate, TLS 1.0/1.1, weak ciphers | A02 |
| 4 | Ports | Databases, Redis, Docker API, etc. reachable (24 ports) | A05 |
| 5 | Sensitive files | `.env`, `.git/`, SQL/ZIP backups, `config.php.bak`, phpinfo, Swagger, actuator, metrics, directory listing (each validated by content, with soft-404 detection) | A01, A05 |
| 6 | Crawler | Same-origin pages, forms, query parameters, API routes found inside JavaScript bundles | - |
| 7 | Cookies | Session cookies without HttpOnly / Secure / SameSite | A05, A07 |
| 8 | CORS | Reflected origin with credentials, `null` origin, wildcard | A05 |
| 9 | Reflected XSS | Random canary + harmless made-up tag; attribute/script context check | A03 |
| 10 | SQL injection | Error-based detection for MySQL, PostgreSQL, SQLite, MSSQL, Oracle with a balanced-quote confirmation request | A03 |
| 11 | Error handling | Stack traces and debug pages (Python, Node, Java, PHP, .NET, Laravel, Django) | A05 |

## Ethical guardrails

* **Authorisation checkbox**: the API refuses any scan without `authorized: true`; refusals are logged.
* **Scope guard**: lab hosts (allow-list, loopback, private ranges) are accepted; a **public domain must prove
  ownership** by serving a per-install HMAC token at `/.well-known/securipulse.txt` or in a DNS TXT record.
  Cloud-metadata, link-local, multicast and reserved addresses are always refused.
* **Pinned resolution**: the engine connects only to the IPs approved during the scope check and follows
  redirects only to the same host (prevents DNS-rebinding and open-redirect escapes).
* **Non-destructive payloads**: random canaries and one quote character, never exploitation, data extraction,
  brute force or file upload. Links that look destructive (logout, delete, reset, drop...) are never followed;
  POST forms and login forms are skipped by default.
* **Politeness limits**: 15 requests/s, 6 in parallel, 10 s timeout, 1,500-request budget, 2 concurrent scans,
  5 scans/minute per client (all configurable).
* **Audit log**: every request, allowed or denied, with time, client and reason (`/audit` page).
* **Data minimisation**: Gemini receives only the path, parameter name and a short evidence excerpt: no cookies,
  query values or full responses.

## AI remediation (Gemini)

For each finding, the backend sends a compact JSON description plus the detected technology to Gemini
(`gemini-2.5-flash` by default) with `response_mime_type=application/json`, a JSON schema and temperature 0.2.
The answer is validated: required fields must exist, Python snippets must compile, stack names are normalised.
Any error (no key, timeout, quota, invalid JSON) falls back to the offline fix library, so the demo never breaks.
In the dashboard, open a finding and press **✦ Generate fix with Gemini**. Results are cached per finding.

## Measured results

Measured on 18 Dec 2026 in the local Docker lab (port check off, mean of 3 runs). Full output:
[backend/benchmarks/results/benchmark_results.md](backend/benchmarks/results/benchmark_results.md).

| Target | Known in-scope flaws | Detected | False positives | Findings | Requests | Mean time | Grade |
|---|---|---|---|---|---|---|---|
| VulnShop (test app, full ground truth) | 19 | 19 | 0 | 21 | 72 | 3.81 s | F |
| SafeShop (hardened twin) | 0 | - | 0 | 1 (info) | 59 | 2.94 s | A (100) |
| OWASP Juice Shop | 6 | 6 | 0 | 10 | 78 | 4.27 s | F |
| DVWA (low, logged in) | 8 | 8 | 0 | 15 | 109 | 6.27 s | F |

*Juice Shop and DVWA are scored against their documented flaws that fall inside SecuriPulse's scope; 6 extra
findings on them were confirmed by hand. Blind SQLi, stored/DOM XSS and exploitation-only modules are out of scope
and listed in the benchmark file.* Remediation library: 183 unique snippets; the 105 written in Python, JavaScript
or PHP all pass a syntax check (`python benchmarks/validate_snippets.py`); 75 server-config snippets (Nginx, Apache,
php.ini) have no offline parser and 3 JSX snippets are skipped.

![Detection](docs/figures/fig_detection.png)

## Tests and benchmark

```bash
cd backend
pytest -q                                   # 79 tests: CVSS, scope guard, scanner, API, remediation, PDF
python benchmarks/benchmark.py --juice http://127.0.0.1:3001 --dvwa http://127.0.0.1:8081 --repeat 3
python benchmarks/validate_snippets.py
python ../docs/tools/make_figures.py         # redraw charts from the benchmark JSON
```

The scanner tests start **VulnShop** (19 planted flaws, listed in `GROUND_TRUTH`) and **SafeShop** (the same shop
done securely) in background threads and assert every flaw is found, nothing is flagged on the safe endpoints or on
SafeShop, the `/logout` trap link is never visited, and the request budget holds.

## Project layout

```
securipulse/
├── backend/
│   ├── securipulse/            # Python package
│   │   ├── checks/             # one module per check family
│   │   ├── remediation/        # Gemini client + offline fix library
│   │   ├── report/pdf.py       # ReportLab executive report
│   │   ├── api.py  cli.py  engine.py  crawler.py  http.py  scope.py  cvss.py  db.py
│   ├── tests/                  # pytest + targets/vulnapp.py, targets/hardened.py
│   └── benchmarks/             # benchmark.py, validate_snippets.py, labs.py, results/
├── frontend/                   # Next.js 16 dashboard (src/app, src/components, src/lib)
├── docs/
│   ├── architecture.md  proposal.md  demo-script.md
│   ├── paper/                  # IEEE paper (.md, .docx, .pdf)
│   ├── slides/                 # viva slide deck (.pptx)
│   ├── figures/                # charts used in the paper and slides
│   └── tools/                  # scripts that build figures, paper and slides
└── docker-compose.yml
```

## Screenshots

Take these during your own run and save them in `docs/screenshots/` (file names are referenced here):

| Dashboard | Live scan | Results |
|---|---|---|
| `docs/screenshots/dashboard.png` | `docs/screenshots/live-scan.png` | `docs/screenshots/results.png` |

| Finding + AI fix | Compare scans | PDF report |
|---|---|---|
| `docs/screenshots/finding-ai.png` | `docs/screenshots/compare.png` | `docs/screenshots/pdf.png` |

## Limitations and future work

* Detects **reflected** XSS and **error-based** SQLi only; blind/time-based SQLi, stored and DOM XSS need either
  payloads that change data or a headless browser, and are deliberately left out.
* No authentication flows beyond a pasted session cookie; no business-logic or access-control testing.
* TLS checks use Python's `ssl` module, which cannot negotiate the oldest protocols on modern OpenSSL builds.
* Future work: headless-browser DOM XSS, OpenAPI-driven API testing, scheduled re-scans, SARIF export for CI.

## References

1. OWASP Foundation, "OWASP Top 10:2021," 2021. https://owasp.org/Top10/
2. D. Stuttard and M. Pinto, *The Web Application Hacker's Handbook: Finding and Exploiting Security Flaws*, 2nd ed. Indianapolis, IN, USA: Wiley, 2011.
3. H. Holm, "Performance of automated network vulnerability scanning at remediating security issues," *Computers & Security*, vol. 31, no. 2, pp. 164-175, 2012.
4. FIRST, "Common Vulnerability Scoring System v3.1: Specification Document," 2019. https://www.first.org/cvss/v3.1/specification-document
