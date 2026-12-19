# Project Proposal

**Course:** Introduction to Cyber Security (CSC354) · 6th Semester
**Supervisor:** Dr. Sulma Rashid
**Student:** Saad Ahmad (SP24-BCS-052)

## Title
**SecuriPulse: Automated Web & API Vulnerability Scanner with AI-Driven Remediation**

## 1. Introduction
Web applications and REST APIs are the most exposed part of almost every organisation. Small teams and students
rarely run security testing because professional scanners are expensive, noisy, and report problems without
explaining how to fix them in the team's own technology. SecuriPulse is a lightweight, ethical scanner that finds
common OWASP Top 10 weaknesses, scores them with CVSS v3.1, and produces fixes tailored to the detected stack.

## 2. Problem statement
1. Manual testing is slow and inconsistent; automated scanners are often costly or hard to configure.
2. Scanner output lists issues but gives generic advice, so developers do not act on it.
3. Scanning tools can be misused against systems the user does not own.

## 3. Objectives
1. Build an asynchronous scanner covering security headers, cookies, CORS, TLS, exposed files and services,
   reflected XSS, error-based SQL injection and verbose error handling.
2. Map every finding to OWASP Top 10:2021 and a CWE, and score it with the official CVSS v3.1 formula.
3. Generate stack-specific remediation with Google Gemini, with an offline fallback so the tool works without
   internet access.
4. Provide a web dashboard with live progress, charts, history, scan comparison and PDF reports.
5. Enforce ethical use: authorisation, ownership verification, rate limiting and an audit log.
6. Evaluate detection and false-positive rates on OWASP Juice Shop, DVWA and purpose-built test applications.

## 4. Methodology
* **Backend:** Python 3.11+, FastAPI, aiohttp, BeautifulSoup, SQLAlchemy, ReportLab.
* **Frontend:** Next.js, TypeScript, Tailwind CSS, Server-Sent Events.
* **AI:** Gemini API with structured JSON output, validation, and an offline knowledge base fallback.
* **Storage:** SQLite by default, PostgreSQL / Supabase through configuration.
* **Testing:** pytest with local vulnerable and hardened Flask applications; benchmark against OWASP Juice Shop and
  DVWA in an isolated Docker network.

## 5. Scope
In scope: passive configuration checks, file exposure, reflected XSS, error-based SQLi, error disclosure.
Out of scope: exploitation, data extraction, brute force, denial of service, blind/time-based SQLi, stored and
DOM XSS, business-logic testing.

## 6. Timeline (3 weeks)
| Week | Work |
|---|---|
| 1 | Scope guard, HTTP engine, crawler, header/cookie/CORS/TLS/exposure checks, CVSS module |
| 2 | XSS and SQLi modules, remediation (Gemini + offline), API, database, PDF report, tests |
| 3 | Dashboard, Docker lab, benchmark on Juice Shop and DVWA, paper, slides |

## 7. Expected outcomes
A working scanner, dashboard and CLI; measured detection and false-positive rates; an IEEE-style paper; and a
demonstration on deliberately vulnerable applications.

## 8. Ethical considerations
The tool will only be run against systems the student owns or the lab applications. Unauthorised testing is an
offence under Pakistan's Prevention of Electronic Crimes Act (PECA) 2016. The software refuses scans without
explicit authorisation and requires proof of ownership for public domains.

## References
[1] OWASP Foundation, "OWASP Top 10:2021," 2021. [Online]. Available: https://owasp.org/Top10/

[2] D. Stuttard and M. Pinto, *The Web Application Hacker's Handbook: Finding and Exploiting Security Flaws*,
2nd ed. Indianapolis, IN, USA: Wiley, 2011.

[3] H. Holm, "Performance of automated network vulnerability scanning at remediating security issues,"
*Computers & Security*, vol. 31, no. 2, pp. 164-175, 2012.
