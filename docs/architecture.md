# SecuriPulse architecture

## 1. Components

```mermaid
flowchart TB
  subgraph Client
    FE[Next.js 16 dashboard<br/>TypeScript + Tailwind]
    CLI[Command-line scanner]
  end
  subgraph Backend[FastAPI service · Python]
    API[REST API + SSE stream]
    RL[Rate limiter<br/>5 scans/min/client, 2 concurrent]
    SG[Scope guard<br/>authorisation · ownership token · pinned DNS]
    ENG[Async scan engine<br/>aiohttp · token bucket · request budget]
    CHK[Check modules<br/>11 phases]
    CV[CVSS v3.1 calculator]
    REM[Remediation service]
    REP[PDF / JSON reports]
    AUD[Audit log]
  end
  DB[(SQLAlchemy<br/>SQLite · PostgreSQL · Supabase)]
  GEM[Google Gemini API]
  KB[Offline fix library<br/>47 checks × 7 stacks]
  TGT[(Authorised target)]

  FE -- HTTPS JSON / EventSource --> API
  CLI --> SG
  API --> RL --> SG --> ENG --> CHK --> TGT
  CHK --> CV --> REM
  REM -- key set --> GEM
  REM -- fallback --> KB
  API --> REP
  API --> DB
  API --> AUD --> DB
```

## 2. Scan pipeline

```mermaid
flowchart LR
  A[Target URL] --> B{Authorised?}
  B -- no --> X[400 + audit entry]
  B -- yes --> C{Scope guard}
  C -- metadata / reserved IP --> Y[403 + audit entry]
  C -- public host without token --> Z[403 + verification instructions]
  C -- approved IPs --> D[Fingerprint]
  D --> E[Headers] --> F[TLS] --> G[Ports] --> H[Sensitive files]
  H --> I[Crawl + JS route extraction]
  I --> J[Cookies] --> K[CORS] --> L[Reflected XSS] --> M[Error-based SQLi] --> N[Error handling]
  N --> O[De-duplicate + CVSS + OWASP map]
  O --> P[Remediation: Gemini or offline]
  P --> Q[(Store)] --> R[Score + grade]
```

Each phase reports progress (0-100 %), which the API stores and streams to the dashboard. A phase that fails is
logged and skipped; the scan finishes with status `partial` if the request budget runs out.

## 3. Request lifecycle (dashboard)

```mermaid
sequenceDiagram
  participant U as User
  participant FE as Dashboard
  participant API as FastAPI
  participant E as Engine
  participant T as Target
  U->>FE: URL + tick "I am authorised"
  FE->>API: POST /api/scope/check
  API-->>FE: allowed / needs verification
  FE->>API: POST /api/scans {target, authorized:true, options}
  API->>API: rate limit, scope guard, audit
  API-->>FE: 202 {id}
  FE->>API: GET /api/scans/{id}/events (SSE)
  API->>E: run_scan (background task)
  loop each phase
    E->>T: rate-limited GET requests (pinned IP)
    T-->>E: responses
    E-->>API: progress + findings
    API-->>FE: event: progress / finding / log
  end
  API-->>FE: event: done {score, grade}
  U->>FE: open finding, "Generate fix with Gemini"
  FE->>API: POST /api/findings/{id}/ai
  API-->>FE: validated fix (or offline fallback)
  U->>FE: Download PDF
  FE->>API: GET /api/scans/{id}/report.pdf
```

## 4. Data model

```mermaid
erDiagram
  SCAN ||--o{ FINDING : has
  SCAN {
    string id PK
    string target
    string host
    string status "queued, running, completed, partial, failed, cancelled"
    int score
    string grade
    string risk_level
    float max_cvss
    json counts
    json technologies
    json stats
    json options
    json scope
    json log
    datetime created_at
    datetime finished_at
  }
  FINDING {
    int id PK
    string scan_id FK
    string check_id
    string fingerprint
    string title
    string severity
    float cvss_score
    string cvss_vector
    string category "OWASP 2021"
    string cwe
    string url
    string parameter
    text evidence
    string confidence
    json remediation
    json ai_remediation
  }
  AUDIT_LOG {
    int id PK
    datetime ts
    string action
    string target
    string client
    bool authorized_confirmed
    string outcome
    string detail
    string scan_id
  }
```

## 5. Scoring

* **CVSS v3.1** base score from the official FIRST formula (`backend/securipulse/cvss.py`), including the
  `Roundup` function, scope change and the severity bands None/Low/Medium/High/Critical. Every check declares its
  vector, e.g. error-based SQLi `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = **9.8**, reflected XSS
  `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` = **6.1**.
* **Overall score** starts at 100 and subtracts 30 / 18 / 7 / 2.5 / 0 per critical / high / medium / low / info
  finding, with diminishing weight for repeats of the same check (1, 1/2, 1/3...). Any critical caps the score at
  39 and any high at 59. Grades: A >= 90, B >= 80, C >= 70, D >= 60, F below.

## 6. Security of the scanner itself

| Threat | Control |
|---|---|
| Used against third-party sites | Authorisation flag, ownership token for public hosts, audit log |
| SSRF into cloud metadata / internal services | Blocked ranges (169.254.0.0/16, metadata hostnames, multicast, reserved), private ranges can be switched off |
| DNS rebinding | IPs resolved once during scope check and pinned for every request |
| Redirect escape | Redirects followed manually, same host only |
| Accidental damage | GET-only by default, destructive-link filter, harmless payloads, request budget |
| Overloading a target | Token-bucket rate limit, concurrency cap, timeouts, response body cap |
| Dashboard attacks | Security headers on API and frontend, CORS limited to the dashboard origin, no secrets in the browser |
| Data leakage to AI | Only path, parameter name and short evidence sent to Gemini; cookies and query values stripped |
