# SecuriPulse benchmark results

Measured on 2026-12-18 18:13 (local lab, port scan off).

| Target | Expected | Detected | Recall | FP | Findings | Requests | Mean time (s) | Grade |
|---|---|---|---|---|---|---|---|---|
| VulnShop (test app) | 19 | 19 | 100% | 0 | 21 | 72 | 3.81 | F |
| SafeShop (hardened app) | - | - | - | 0 | 1 | 59 | 2.94 | A |
| OWASP Juice Shop | 6 | 6 | 100% | 0 (2 extra confirmed by hand) | 10 | 78 | 4.27 | F |
| DVWA (security=low, logged in) | 8 | 8 | 100% | 0 (4 extra confirmed by hand) | 15 | 109 | 6.27 | F |

## VulnShop (test app)

- URL: `http://127.0.0.1:42151/`  status: completed  note: complete ground truth; unexpected = false positives
- Severity counts: {'critical': 2, 'high': 4, 'medium': 7, 'low': 6, 'info': 2}
- Precision: 1.0  safe-endpoint FPs: 0  destructive link visited: False

## SafeShop (hardened app)

- URL: `http://127.0.0.1:36855/`  status: completed  note: secure implementation; every medium+ finding is a false positive
- Severity counts: {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 1}

## OWASP Juice Shop

- URL: `http://127.0.0.1:3001/`  status: completed  note: scored against documented in-scope flaws
- Severity counts: {'critical': 1, 'high': 0, 'medium': 4, 'low': 3, 'info': 2}
- Extra finding confirmed by hand: exposure.api_docs (low) - GET /api-docs/ returns the Swagger UI page
- Extra finding confirmed by hand: headers.referrer_policy (low) - No Referrer-Policy header on GET /
- Out of scope by design: DOM-based XSS in the Angular search page
- Out of scope by design: Broken authentication / access control challenges
- Out of scope by design: Business-logic flaws (e.g. negative basket quantities)

## DVWA (security=low, logged in)

- URL: `http://127.0.0.1:8081/`  status: completed  note: scored against documented in-scope flaws
- Severity counts: {'critical': 1, 'high': 1, 'medium': 7, 'low': 4, 'info': 2}
- Extra finding confirmed by hand: cookies.httponly (medium) - Set-Cookie: PHPSESSID=...; path=/ (no HttpOnly)
- Extra finding confirmed by hand: cookies.samesite (low) - Set-Cookie: PHPSESSID=...; path=/ (no SameSite)
- Extra finding confirmed by hand: headers.nosniff_missing (low) - No X-Content-Type-Options header
- Extra finding confirmed by hand: headers.referrer_policy (low) - No Referrer-Policy header
- Out of scope by design: Blind SQL injection (sqli_blind)
- Out of scope by design: Stored and DOM XSS
- Out of scope by design: Command injection, file upload, file inclusion, CSRF and brute force modules (need exploitation, excluded by design)

## Remediation snippet syntax check

- Unique knowledge-base snippets: 183
- not-machine-checked: 75
- skipped-jsx: 3
- valid: 105
