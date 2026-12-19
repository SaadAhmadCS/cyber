# SecuriPulse viva: demo script and examiner Q&A

**Total time: about 10 minutes.** Practise once with a stopwatch.

## Before the viva (15 minutes earlier)

1. `docker compose up -d` in the project folder; wait until `docker compose ps` shows the backend as *healthy*.
2. Open DVWA at http://localhost:8081, log in as `admin` / `password`, press **Create / Reset Database**, then set
   *DVWA Security* to **Low**.
3. Run `python backend/benchmarks/labs.py http://localhost:8081` and copy the printed cookie into a notepad.
4. Run one Juice Shop scan in advance so *History* and *Compare* are not empty.
5. If you have a Gemini key, check the green **Gemini** badge in the top bar. If not, the offline fix library is used
   (say so; it is a feature, not a failure).
6. Open the slide deck `docs/slides/SecuriPulse_Viva.pptx` and the PDF of one earlier scan.
7. Turn off notifications and set the browser zoom to 110%.

## Demo flow

| Time | Show | Say |
|---|---|---|
| 0:00 | Slides 1-3 | "Small teams don't run security tests because scanners are costly and the advice is generic. SecuriPulse finds OWASP Top 10 issues, scores them with CVSS v3.1 and gives fixes for the exact stack." |
| 1:30 | Slide 4 (architecture) | Next.js dashboard → FastAPI → scope guard → async engine (11 phases) → CVSS → Gemini or offline library → SQL database + PDF. |
| 2:30 | Dashboard, **Ethics** page | "The tool refuses to scan without the authorisation box, blocks cloud metadata addresses, and asks for an ownership token before scanning a public domain. Everything is written to an audit log." |
| 3:00 | New scan: type `https://example.com` and press *Check scope* | It shows the verification instructions: the scanner will not touch a site you can't prove you own. |
| 3:30 | Pick **OWASP Juice Shop**, tick the box, *Start* | Point at the live progress bar, the phase list and findings appearing in real time (Server-Sent Events). |
| 4:30 | Results page | Score gauge and grade F, severity donut, OWASP chart, detected technology (Express, Angular). |
| 5:00 | Open the **SQL injection** finding | Evidence (the SQLite error), the exact request, CVSS vector 9.8 broken down metric by metric, CWE-89, OWASP A03. |
| 5:45 | Remediation tabs, then **Generate fix with Gemini** | Parameterised query for Express/Node. "If the API is down, it falls back to the offline library, so the tool never breaks in front of a client." |
| 6:30 | New scan on `http://dvwa`, paste the cookie in *Scan options* | Authenticated scan: finds SQLi in `/vulnerabilities/sqli/` and reflected XSS in `/vulnerabilities/xss_r/`, plus the `config.inc.php` backup. |
| 7:30 | **Compare**: VulnShop vs SafeShop | "Same shop, written badly and written well: 21 findings fixed, score from 0 to 100. This is how a team proves its fixes worked." |
| 8:00 | **Download PDF** | Cover page, executive summary, charts, top priorities, detailed findings, methodology, limitations. |
| 8:30 | Terminal: `pytest -q` (79 passed) | "Every planted flaw is a test case; the hardened app must stay clean." |
| 9:00 | Slides: results and limitations | VulnShop 19/19 with 0 false positives; Juice Shop 6/6; DVWA 8/8; honest limits. |

**If something fails live:** open the PDF and the screenshots folder, and show the benchmark file
`backend/benchmarks/results/benchmark_results.md`. Never claim a result you can't show.

## Likely examiner questions

**Q1. How is this different from OWASP ZAP or Nikto?**
ZAP and Nikto are mature and cover far more. SecuriPulse is deliberately smaller, with three things they don't do
out of the box: stack-specific fixes (AI plus an offline library), an ethics layer built into the code (authorisation,
ownership token, audit log), and a dashboard that compares scans to prove fixes. It is a teaching-sized tool whose
every line I can explain.

**Q2. How do you calculate CVSS?**
With the official FIRST v3.1 base formula: Impact Sub-Score from C/I/A, exploitability = 8.22 × AV × AC × PR × UI,
different formula when Scope is Changed, and the spec's `Roundup` to one decimal. Tests check reference vectors,
e.g. `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8. Each check declares a base vector; the score is a base score,
not environmental.

**Q3. How do you detect SQL injection without exploiting it?**
Error-based only. I send the original value plus one quote. If the response contains a database error signature
(MySQL, PostgreSQL, SQLite, MSSQL, Oracle) that was not in the baseline, I send a second request with two quotes.
If that error disappears, the quote is breaking the SQL syntax, which confirms injection. No `UNION`, no `SLEEP`,
no data read.

**Q4. And XSS?**
First a random alphanumeric canary such as `sp4k2x9q1m` to see where input is reflected. Then the canary plus a
made-up, harmless element like `<spx3k9a2b>`. If that tag comes back unencoded in HTML I report reflected XSS and
record the context (tag body, attribute, script block, where I also check whether quotes come back unencoded). No
script is ever sent, so nothing can execute.

**Q5. How do you avoid false positives?**
Baseline comparison for every probe, content validation for exposed files (a `.env` must look like `KEY=value`, a
`.git/HEAD` must start with `ref:`), soft-404 detection (random path first, and anything that looks like that page
is ignored), confirmation request for SQLi, de-duplication by fingerprint. On the hardened SafeShop and on the safe
look-alike endpoints of VulnShop, false positives were 0.

**Q6. What does it NOT find?**
Blind/time-based SQLi, stored XSS, DOM XSS, access-control and business-logic flaws, anything behind a login it
wasn't given a cookie for. These need data-changing payloads or a browser, and I left them out on purpose for
safety.

**Q7. How do you stop someone using it to attack other sites?**
Authorisation checkbox (API rejects without it), allow-list for lab hosts, public domains must serve an HMAC token
at `/.well-known/securipulse.txt` or in DNS TXT, cloud metadata and reserved IPs always blocked, rate limits, and an
audit log of every request including denials.

**Q8. What is DNS pinning and why do you need it?**
The scope check resolves the hostname once and the engine connects only to those IPs. Otherwise an attacker's DNS
could answer with a public IP during the check and `169.254.169.254` during the scan (DNS rebinding) to reach cloud
metadata.

**Q9. What exactly do you send to Gemini?**
Check id, title, severity, CVSS, path, parameter name, a short evidence excerpt and the detected stack. No cookies,
no query values, no full responses. The response must be valid JSON matching a schema; Python snippets must compile;
otherwise the offline fix is used.

**Q10. Why both AI and an offline library?**
Reliability and privacy. The scanner must work in an air-gapped lab, during an outage, or when the client forbids
sending data to a third party. The library has a fix for every one of the 47 check types in up to 7 stacks; the 105
snippets in Python, JavaScript and PHP pass a syntax check.

**Q11. How did you measure accuracy?**
VulnShop has a written ground-truth list of 19 flaws plus safe look-alike endpoints; recall 19/19, 0 false
positives. For Juice Shop and DVWA I listed documented flaws within my scope (6 and 8); all were found. Extra
findings were checked by hand with curl. Means of 3 runs.

**Q12. Why is the overall score capped when there's a critical?**
One exploitable injection matters more than many header issues; without the cap, a site with one SQLi and perfect
headers would look healthy.

**Q13. What is the request budget for?**
Hard limit (default 1,500) so a large site or a crawler trap can't turn the scan into a load test. A test checks the
budget is never exceeded; the scan ends as *partial*.

**Q14. Why FastAPI and aiohttp?**
Scanning is I/O-bound; async lets one process run many polite requests concurrently. FastAPI gives typed
validation, automatic Swagger docs and native SSE streaming.

**Q15. How would you scale or improve it?**
Headless browser for DOM XSS, OpenAPI-driven API testing, a job queue (Redis/Celery) for many scans, scheduled
re-scans, SARIF output for GitHub code scanning.

**Q16. What laws apply?**
In Pakistan, PECA 2016 makes unauthorised access to information systems an offence. That's why authorisation is
a hard requirement in the code, not just a line in the README.
