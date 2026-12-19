"""Built-in remediation knowledge base (works offline, no API key needed).

Every check id the scanner can emit has an entry here with a plain-English
explanation, business impact, ordered fix steps, references and code/config
snippets for common stacks. The Gemini module (gemini.py) can enrich these
with finding-specific advice, but the demo never depends on network access.

Stack keys: nginx, apache, express, nextjs, django, flask, php.
"""

from __future__ import annotations

from typing import Any

STACK_LABELS = {
    "nginx": ("Nginx", "nginx"),
    "apache": ("Apache httpd", "apache"),
    "express": ("Node.js / Express", "javascript"),
    "nextjs": ("Next.js", "javascript"),
    "django": ("Django", "python"),
    "flask": ("Flask", "python"),
    "php": ("PHP", "php"),
}

OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"


def _header_snippets(name: str, value: str, django: str | None = None) -> dict[str, str]:
    js_value = value.replace('"', '\\"')
    py_value = value.replace('"', '\\"')
    return {
        "nginx": f'# inside the server { "{" } ... { "}" } block\nadd_header {name} "{value}" always;',
        "apache": f'# httpd.conf, vhost or .htaccess (requires mod_headers)\nHeader always set {name} "{value}"',
        "express": (
            "// npm install helmet  (sets this and other security headers)\n"
            "// or set the header explicitly:\n"
            "app.use((req, res, next) => {\n"
            f'  res.setHeader("{name}", "{js_value}");\n'
            "  next();\n"
            "});"
        ),
        "nextjs": (
            "// next.config.js\n"
            "module.exports = {\n"
            "  async headers() {\n"
            "    return [\n"
            "      {\n"
            '        source: "/(.*)",\n'
            f'        headers: [{{ key: "{name}", value: "{js_value}" }}],\n'
            "      },\n"
            "    ];\n"
            "  },\n"
            "};"
        ),
        "django": django or (
            "# middleware.py - add 'yourapp.middleware.SecurityHeadersMiddleware' to MIDDLEWARE\n"
            "class SecurityHeadersMiddleware:\n"
            "    def __init__(self, get_response):\n"
            "        self.get_response = get_response\n\n"
            "    def __call__(self, request):\n"
            "        response = self.get_response(request)\n"
            f'        response["{name}"] = "{py_value}"\n'
            "        return response"
        ),
        "flask": (
            "@app.after_request\n"
            "def set_security_headers(response):\n"
            f'    response.headers["{name}"] = "{py_value}"\n'
            "    return response"
        ),
        "php": f'<?php\n// at the top of every entry script (before any output)\nheader("{name}: {value.replace(chr(34), chr(39))}");',
    }


def _deny_path_snippets(location_regex: str, apache_match: str, express_regex: str) -> dict[str, str]:
    return {
        "nginx": f"location ~ {location_regex} {{\n    deny all;\n    return 404;\n}}",
        "apache": f'<LocationMatch "{apache_match}">\n    Require all denied\n</LocationMatch>',
        "express": (
            "// block sensitive paths before express.static()\n"
            f"app.use({express_regex}, (req, res) => res.sendStatus(404));"
        ),
        "nextjs": (
            "// middleware.js (project root)\n"
            'import { NextResponse } from "next/server";\n\n'
            "export function middleware(request) {\n"
            f"  if ({express_regex}.test(request.nextUrl.pathname)) {{\n"
            "    return new NextResponse(null, { status: 404 });\n"
            "  }\n"
            "  return NextResponse.next();\n"
            "}"
        ),
        "django": (
            "# Never place secrets or VCS folders under STATIC_ROOT / MEDIA_ROOT.\n"
            "# Serve static files from a dedicated directory only:\n"
            'STATIC_ROOT = BASE_DIR / "staticfiles"\n'
            'STATICFILES_DIRS = [BASE_DIR / "static"]'
        ),
        "flask": (
            "import re\n"
            "from flask import abort, request\n\n"
            f"BLOCKED = re.compile(r\"{express_regex.strip('/')}\")\n\n"
            "@app.before_request\n"
            "def block_sensitive_paths():\n"
            "    if BLOCKED.search(request.path):\n"
            "        abort(404)"
        ),
        "php": (
            "# .htaccess in the web root (Apache + PHP, mod_alias)\n"
            f'RedirectMatch 404 "{apache_match}"'
        ),
    }


KB: dict[str, dict[str, Any]] = {
    # ------------------------------------------------------------- headers
    "headers.csp_missing": {
        "summary": "The site does not tell the browser which scripts are allowed to run. If an attacker "
                   "manages to inject HTML (XSS), the browser will execute their script.",
        "business_impact": "Turns any injection bug into account takeover, data theft or defacement; "
                           "CSP is also expected by PCI DSS and most security questionnaires.",
        "steps": [
            "Start with a strict policy in Report-Only mode to see what would break.",
            "Move inline scripts to files or give them a nonce, then enforce the policy.",
            "Include frame-ancestors, object-src 'none' and base-uri 'self'.",
        ],
        "snippets": _header_snippets(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
            django=(
                "# pip install django-csp ; add 'csp.middleware.CSPMiddleware' to MIDDLEWARE\n"
                "CONTENT_SECURITY_POLICY = {\n"
                '    "DIRECTIVES": {\n'
                '        "default-src": ["\'self\'"],\n'
                '        "script-src": ["\'self\'"],\n'
                '        "object-src": ["\'none\'"],\n'
                '        "frame-ancestors": ["\'self\'"],\n'
                "    }\n"
                "}"),
        ),
        "references": [OWASP_HEADERS, "https://developer.mozilla.org/docs/Web/HTTP/CSP"],
    },
    "headers.csp_weak": {
        "summary": "A CSP exists, but it allows inline or wildcard scripts, so it would not stop an XSS attack.",
        "business_impact": "Gives a false sense of security; injected scripts still run.",
        "steps": [
            "Remove 'unsafe-inline' and 'unsafe-eval' from script-src.",
            "Use per-request nonces or hashes for the inline scripts you really need.",
            "Replace wildcards (*, https:) with the exact origins you load scripts from.",
        ],
        "snippets": _header_snippets(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'nonce-{RANDOM_PER_REQUEST}'; object-src 'none'; base-uri 'self'"),
        "references": ["https://csp-evaluator.withgoogle.com/"],
    },
    "headers.hsts_missing": {
        "summary": "Browsers are not told to always use HTTPS, so the first request can be intercepted "
                   "and downgraded to HTTP on public Wi-Fi.",
        "business_impact": "Session hijacking and credential theft on untrusted networks.",
        "steps": [
            "Redirect all HTTP traffic to HTTPS.",
            "Send Strict-Transport-Security with max-age of at least one year on HTTPS responses.",
            "After testing, add includeSubDomains and consider HSTS preload.",
        ],
        "snippets": _header_snippets(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains",
            django="# settings.py\nSECURE_HSTS_SECONDS = 31536000\nSECURE_HSTS_INCLUDE_SUBDOMAINS = True\nSECURE_SSL_REDIRECT = True"),
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html"],
    },
    "headers.hsts_short": {
        "summary": "HSTS is enabled but expires quickly, so returning visitors lose protection.",
        "business_impact": "Users can again be downgraded to HTTP after the short window.",
        "steps": ["Raise max-age to 31536000 (one year)."],
        "snippets": _header_snippets(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains",
            django="# settings.py\nSECURE_HSTS_SECONDS = 31536000"),
        "references": ["https://hstspreload.org/"],
    },
    "headers.clickjacking": {
        "summary": "Other websites can load this page inside an invisible frame and trick users into "
                   "clicking buttons they cannot see.",
        "business_impact": "Unwanted actions performed by logged-in users (changing settings, purchases, likes).",
        "steps": [
            "Send X-Frame-Options: DENY (or SAMEORIGIN if you frame your own pages).",
            "Also add frame-ancestors to your Content-Security-Policy.",
        ],
        "snippets": _header_snippets(
            "X-Frame-Options", "DENY",
            django="# settings.py (XFrameOptionsMiddleware is enabled by default)\nX_FRAME_OPTIONS = \"DENY\""),
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html"],
    },
    "headers.nosniff_missing": {
        "summary": "Browsers may guess the type of a file and run, for example, an uploaded text file as a script.",
        "business_impact": "Enables XSS through file uploads or user-controlled responses.",
        "steps": ["Send X-Content-Type-Options: nosniff on every response.",
                  "Make sure every response has the correct Content-Type."],
        "snippets": _header_snippets(
            "X-Content-Type-Options", "nosniff",
            django="# settings.py\nSECURE_CONTENT_TYPE_NOSNIFF = True"),
        "references": [OWASP_HEADERS],
    },
    "headers.referrer_policy": {
        "summary": "When users click external links, the full page address (possibly with tokens or "
                   "personal data in the URL) is sent to the other site.",
        "business_impact": "Leaks of password-reset tokens, internal paths or customer identifiers to third parties.",
        "steps": ["Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)."],
        "snippets": _header_snippets(
            "Referrer-Policy", "strict-origin-when-cross-origin",
            django="# settings.py\nSECURE_REFERRER_POLICY = \"strict-origin-when-cross-origin\""),
        "references": ["https://developer.mozilla.org/docs/Web/HTTP/Headers/Referrer-Policy"],
    },
    "headers.permissions_policy": {
        "summary": "The site does not restrict powerful browser features such as camera, microphone or "
                   "location for itself and embedded third-party content.",
        "business_impact": "Low by itself; limits damage if a third-party script is compromised.",
        "steps": ["Send a Permissions-Policy that disables features you do not use."],
        "snippets": _header_snippets("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"),
        "references": ["https://developer.mozilla.org/docs/Web/HTTP/Headers/Permissions-Policy"],
    },
    "headers.xxss_deprecated": {
        "summary": "The old X-XSS-Protection filter is enabled; modern browsers removed it and it can cause leaks.",
        "business_impact": "Minimal; cleanup item.",
        "steps": ["Set X-XSS-Protection: 0 and rely on a strong Content-Security-Policy."],
        "snippets": _header_snippets("X-XSS-Protection", "0"),
        "references": [OWASP_HEADERS],
    },
    # ------------------------------------------------------------- cookies
    "cookies.httponly": {
        "summary": "The session cookie can be read by JavaScript, so a single XSS bug lets an attacker "
                   "copy it and log in as the victim.",
        "business_impact": "Account takeover of any user who opens a malicious link.",
        "steps": ["Set the HttpOnly flag on session and authentication cookies.",
                  "Also set Secure and SameSite=Lax (or Strict)."],
        "snippets": {
            "express": ('app.use(session({\n  secret: process.env.SESSION_SECRET,\n'
                        '  cookie: { httpOnly: true, secure: true, sameSite: "lax" },\n}));'),
            "nextjs": ('// app/api/login/route.js\nimport { cookies } from "next/headers";\n\n'
                       'export async function POST() {\n  const store = await cookies();\n'
                       '  store.set("session", "token-value", { httpOnly: true, secure: true, sameSite: "lax", path: "/" });\n'
                       '  return Response.json({ ok: true });\n}'),
            "django": "# settings.py\nSESSION_COOKIE_HTTPONLY = True\nSESSION_COOKIE_SECURE = True\nSESSION_COOKIE_SAMESITE = \"Lax\"",
            "flask": ('app.config.update(\n    SESSION_COOKIE_HTTPONLY=True,\n    SESSION_COOKIE_SECURE=True,\n'
                      '    SESSION_COOKIE_SAMESITE="Lax",\n)\n'
                      '# for custom cookies:\n# resp.set_cookie("name", value, httponly=True, secure=True, samesite="Lax")'),
            "php": ("<?php\n// php.ini: session.cookie_httponly = 1, session.cookie_secure = 1, session.cookie_samesite = Lax\n"
                    "session_set_cookie_params([\n    'httponly' => true,\n    'secure' => true,\n    'samesite' => 'Lax',\n]);\nsession_start();"),
            "nginx": "# when proxying an app you cannot change:\nproxy_cookie_flags ~ httponly secure samesite=lax;",
            "apache": "# mod_headers\nHeader always edit Set-Cookie ^(.*)$ \"$1; HttpOnly; Secure; SameSite=Lax\"",
        },
        "references": ["https://owasp.org/www-community/HttpOnly"],
    },
    "cookies.secure": {
        "summary": "The cookie can be sent over unencrypted HTTP, where anyone on the network can read it.",
        "business_impact": "Session theft on public Wi-Fi.",
        "steps": ["Set the Secure flag on all cookies and serve the whole site over HTTPS."],
        "snippets": {},  # filled from cookies.httponly below
        "references": ["https://developer.mozilla.org/docs/Web/HTTP/Cookies#restrict_access_to_cookies"],
    },
    "cookies.samesite": {
        "summary": "The browser may attach this cookie to requests started by other websites, which "
                   "enables Cross-Site Request Forgery (CSRF).",
        "business_impact": "Attackers can make logged-in users perform actions (transfers, profile changes).",
        "steps": ["Set SameSite=Lax (or Strict) on session cookies.",
                  "Keep using anti-CSRF tokens for state-changing forms."],
        "snippets": {},
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"],
    },
    # ---------------------------------------------------------------- CORS
    "cors.reflected_credentials": {
        "summary": "The API trusts every website. A malicious page can read users' private data through "
                   "their logged-in browser.",
        "business_impact": "Mass theft of personal data and tokens; a reportable data breach.",
        "steps": [
            "Replace origin reflection with an explicit allow-list of trusted origins.",
            "Never allow the 'null' origin.",
            "Only send Access-Control-Allow-Credentials: true for allow-listed origins.",
        ],
        "snippets": {
            "express": ('// npm install cors\nconst cors = require("cors");\n'
                        'const allowed = ["https://app.example.com"];\n\n'
                        "app.use(cors({\n  origin: (origin, cb) => cb(null, !origin || allowed.includes(origin)),\n"
                        "  credentials: true,\n}));"),
            "nextjs": ('// middleware.js\nimport { NextResponse } from "next/server";\n'
                       'const allowed = ["https://app.example.com"];\n\n'
                       "export function middleware(request) {\n  const origin = request.headers.get(\"origin\");\n"
                       "  const res = NextResponse.next();\n  if (origin && allowed.includes(origin)) {\n"
                       '    res.headers.set("Access-Control-Allow-Origin", origin);\n'
                       '    res.headers.set("Access-Control-Allow-Credentials", "true");\n'
                       '    res.headers.set("Vary", "Origin");\n  }\n  return res;\n}'),
            "django": ('# pip install django-cors-headers\nCORS_ALLOWED_ORIGINS = ["https://app.example.com"]\n'
                       "CORS_ALLOW_CREDENTIALS = True\nCORS_ALLOW_ALL_ORIGINS = False"),
            "flask": ('# pip install flask-cors\nfrom flask_cors import CORS\n\n'
                      'CORS(app, origins=["https://app.example.com"], supports_credentials=True)'),
            "nginx": ('map $http_origin $cors_origin {\n    default "";\n    "https://app.example.com" $http_origin;\n}\n'
                      "# in the server/location block:\n"
                      "add_header Access-Control-Allow-Origin $cors_origin always;\n"
                      "add_header Access-Control-Allow-Credentials true always;\nadd_header Vary Origin always;"),
            "apache": ('SetEnvIf Origin "^https://app\\.example\\.com$" CORS_OK=$0\n'
                       'Header always set Access-Control-Allow-Origin "%{CORS_OK}e" env=CORS_OK\n'
                       'Header always set Access-Control-Allow-Credentials "true" env=CORS_OK\nHeader merge Vary Origin'),
            "php": ("<?php\n$allowed = ['https://app.example.com'];\n$origin = $_SERVER['HTTP_ORIGIN'] ?? '';\n"
                    "if (in_array($origin, $allowed, true)) {\n    header(\"Access-Control-Allow-Origin: $origin\");\n"
                    "    header('Access-Control-Allow-Credentials: true');\n    header('Vary: Origin');\n}"),
        },
        "references": ["https://portswigger.net/web-security/cors"],
    },
    "cors.reflected_origin": {
        "summary": "The server echoes any website's origin back as trusted. Today it exposes only public "
                   "data, but it becomes critical if credentials are ever enabled.",
        "business_impact": "Latent data-exposure risk; fails most security reviews.",
        "steps": ["Use an explicit origin allow-list instead of reflecting the Origin header."],
        "snippets": {},
        "references": ["https://portswigger.net/web-security/cors"],
    },
    "cors.wildcard": {
        "summary": "Any website can read responses from this endpoint. Fine for public data; risky for "
                   "anything internal or user-specific.",
        "business_impact": "Data exposure if the endpoint ever returns non-public information.",
        "steps": ["Confirm the endpoint is meant to be public.",
                  "Otherwise restrict Access-Control-Allow-Origin to your own front-end origin."],
        "snippets": {},
        "references": ["https://developer.mozilla.org/docs/Web/HTTP/CORS"],
    },
    # ----------------------------------------------------------- injection
    "xss.reflected": {
        "summary": "Text from the URL is placed into the page without escaping, so an attacker can craft "
                   "a link that runs their JavaScript in the victim's browser.",
        "business_impact": "Session hijacking, phishing inside your own domain, fake login forms, "
                           "malware distribution; damages customer trust.",
        "steps": [
            "Encode all untrusted data for the HTML context where it is written (use the template "
            "engine's auto-escaping; never mark user input as safe).",
            "Validate input against an allow-list where possible.",
            "Deploy a strict Content-Security-Policy as defence in depth.",
            "Set HttpOnly on session cookies so XSS cannot steal them.",
        ],
        "snippets": {
            "flask": ('from flask import render_template_string, request\nfrom markupsafe import escape\n\n'
                      '@app.route("/search")\ndef search():\n    q = request.args.get("q", "")\n'
                      "    # Jinja2 auto-escapes {{ q }}; never use |safe or Markup() on user input\n"
                      '    return render_template_string("<p>Results for {{ q }}</p>", q=q)\n\n'
                      "# when building strings manually:\n# html = f\"<p>{escape(q)}</p>\""),
            "django": ('# templates auto-escape {{ q }} - never use |safe or mark_safe() on user input\n'
                       "from django.utils.html import escape\n\n\ndef search(request):\n"
                       '    q = request.GET.get("q", "")\n'
                       '    return render(request, "search.html", {"q": q})\n\n'
                       "# manual HTML: escape(q)"),
            "express": ('// npm install escape-html (or use a template engine with auto-escaping, e.g. EJS <%= %>)\n'
                        'const escapeHtml = require("escape-html");\n\n'
                        'app.get("/search", (req, res) => {\n  const q = String(req.query.q || "");\n'
                        '  res.send(`<p>Results for ${escapeHtml(q)}</p>`);\n});'),
            "nextjs": ("// React escapes values rendered with {} automatically.\n"
                       "// Never pass user input to dangerouslySetInnerHTML.\n"
                       "export default async function SearchPage({ searchParams }) {\n"
                       "  const { q = \"\" } = await searchParams;\n"
                       "  return <p>Results for {q}</p>;\n}"),
            "php": ("<?php\n$q = $_GET['q'] ?? '';\necho '<p>Results for ' . htmlspecialchars($q, ENT_QUOTES | ENT_HTML5, 'UTF-8') . '</p>';"),
            "nginx": ('# defence in depth only - fix the code first\n'
                      "add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'\" always;"),
            "apache": ('# defence in depth only - fix the code first\n'
                       "Header always set Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'\""),
        },
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
                       "https://owasp.org/Top10/A03_2021-Injection/"],
    },
    "sqli.error_based": {
        "summary": "User input is pasted directly into a database query. An attacker can change the query "
                   "to read every table, bypass the login or modify data.",
        "business_impact": "Full database compromise: customer data breach, regulatory fines, "
                           "fraud and possible server takeover.",
        "steps": [
            "Use parameterised queries / prepared statements for every query (never string concatenation).",
            "Use an ORM's query builder instead of raw SQL where possible.",
            "Run the application with a least-privilege database account.",
            "Disable detailed database errors in production and log them server-side.",
        ],
        "snippets": {
            "flask": ('import sqlite3\n\n@app.route("/product")\ndef product():\n'
                      '    product_id = request.args.get("id", "")\n'
                      "    db = sqlite3.connect(\"shop.db\")\n"
                      "    # placeholder (?) - the driver sends the value separately from the SQL\n"
                      '    row = db.execute("SELECT name, price FROM products WHERE id = ?", (product_id,)).fetchone()\n'
                      "    return {\"product\": row}"),
            "django": ('# ORM (safe by default)\nproduct = Product.objects.filter(id=request.GET.get("id")).first()\n\n'
                       "# raw SQL: always pass params separately\nfrom django.db import connection\n\n"
                       "with connection.cursor() as cur:\n"
                       '    cur.execute("SELECT name FROM shop_product WHERE id = %s", [request.GET.get("id")])'),
            "express": ('// mysql2 / pg: use placeholders, never template strings\n'
                        'app.get("/product", async (req, res) => {\n'
                        '  const [rows] = await pool.execute("SELECT name, price FROM products WHERE id = ?", [req.query.id]);\n'
                        "  res.json(rows);\n});\n\n"
                        "// Sequelize: Product.findAll({ where: { name: { [Op.like]: `%${q}%` } } })  (escaped by the ORM)"),
            "nextjs": ('// app/api/products/route.js - Prisma or a driver with placeholders\n'
                       'import { prisma } from "@/lib/prisma";\n\n'
                       "export async function GET(request) {\n"
                       '  const q = request.nextUrl.searchParams.get("q") ?? "";\n'
                       "  const products = await prisma.product.findMany({ where: { name: { contains: q } } });\n"
                       "  return Response.json(products);\n}"),
            "php": ("<?php\n$pdo = new PDO($dsn, $user, $pass, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);\n"
                    "$stmt = $pdo->prepare('SELECT first_name, last_name FROM users WHERE user_id = ?');\n"
                    "$stmt->execute([$_GET['id'] ?? '']);\n$user = $stmt->fetch();"),
            "nginx": "# No server-config fix exists for SQL injection - the application code must use parameterised queries.\n# A WAF (e.g. ModSecurity + OWASP CRS) can reduce risk temporarily.",
            "apache": "# No server-config fix exists for SQL injection - fix the code.\n# Temporary mitigation: mod_security with the OWASP Core Rule Set.\nSecRuleEngine On",
        },
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
                       "https://owasp.org/Top10/A03_2021-Injection/"],
    },
    # ------------------------------------------------------------- exposure
    "exposure.git": {
        "summary": "The site's .git folder is downloadable, which gives attackers the full source code "
                   "and history, often including passwords and API keys.",
        "business_impact": "Source code theft, leaked secrets and a roadmap for further attacks.",
        "steps": [
            "Block access to /.git (and other dot-folders) in the web server.",
            "Deploy build artefacts only, not the repository working copy.",
            "Rotate any secret that was ever committed to the repository.",
        ],
        "snippets": _deny_path_snippets(r"/\.(git|svn|hg|env)", r"^/\.(git|svn|hg|env)", r"/\/\.(git|svn|hg|env)/"),
        "references": ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information"],
    },
    "exposure.env": {
        "summary": "The .env configuration file can be downloaded. It normally holds database passwords "
                   "and API keys.",
        "business_impact": "Immediate compromise of databases and third-party accounts (payment, e-mail, cloud).",
        "steps": [
            "Block dot-files in the web server and move .env outside the web root.",
            "Rotate every credential in the file right away; assume they are compromised.",
            "Use a secrets manager or environment variables injected at runtime.",
        ],
        "snippets": _deny_path_snippets(r"/\.(git|svn|hg|env)", r"^/\.(git|svn|hg|env)", r"/\/\.(git|svn|hg|env)/"),
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"],
    },
    "exposure.backup": {
        "summary": "A backup or database dump is publicly downloadable.",
        "business_impact": "Complete data breach without needing any other vulnerability.",
        "steps": ["Delete backups from the web root and store them in private, encrypted storage.",
                  "Block common backup extensions in the web server."],
        "snippets": _deny_path_snippets(r"\.(sql|bak|zip|tar|gz|old|backup)$", r"\.(sql|bak|zip|tar|gz|old|backup)$",
                                        r"/\.(sql|bak|zip|tar|gz|old|backup)$/"),
        "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
    },
    "exposure.config_backup": {
        "summary": "A backup copy of a server-side configuration file is shown as plain text, revealing credentials.",
        "business_impact": "Database and admin credentials exposed.",
        "steps": ["Delete *.bak / *~ copies from the server.", "Rotate the exposed credentials.",
                  "Block backup file extensions in the web server."],
        "snippets": _deny_path_snippets(r"\.(bak|old|orig|swp|save)$|~$", r"\.(bak|old|orig|swp|save)$",
                                        r"/(\.(bak|old|orig|swp|save)|~)$/"),
        "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
    },
    "exposure.ds_store": {
        "summary": "A macOS .DS_Store file lists the names of files in the folder, including hidden ones.",
        "business_impact": "Helps attackers find unlinked files.",
        "steps": ["Delete .DS_Store files from deployments and add them to .gitignore.", "Block dot-files."],
        "snippets": _deny_path_snippets(r"/\.DS_Store", r"/\.DS_Store", r"/\.DS_Store/"),
        "references": [],
    },
    "exposure.svn": {
        "summary": "Subversion metadata is exposed, allowing reconstruction of the source code.",
        "business_impact": "Source code and secrets leak.",
        "steps": ["Block /.svn in the web server and deploy exported builds only."],
        "snippets": _deny_path_snippets(r"/\.(git|svn|hg|env)", r"^/\.(git|svn|hg|env)", r"/\/\.(git|svn|hg|env)/"),
        "references": [],
    },
    "exposure.phpinfo": {
        "summary": "A phpinfo() page shows the server's full PHP configuration and environment.",
        "business_impact": "Reveals versions, paths and sometimes secrets in environment variables.",
        "steps": ["Delete phpinfo.php / info.php from production."],
        "snippets": _deny_path_snippets(r"^/(phpinfo|info)\.php$", r"^/(phpinfo|info)\.php$", r"/^\/(phpinfo|info)\.php$/"),
        "references": [],
    },
    "exposure.server_status": {
        "summary": "Apache's live status page is public, showing visitors' IPs and the URLs they request.",
        "business_impact": "Privacy leak and reconnaissance aid.",
        "steps": ["Restrict mod_status to localhost or an admin network."],
        "snippets": {"apache": "<Location \"/server-status\">\n    SetHandler server-status\n    Require ip 127.0.0.1\n</Location>",
                     "nginx": "location /server-status {\n    allow 127.0.0.1;\n    deny all;\n}"},
        "references": ["https://httpd.apache.org/docs/2.4/mod/mod_status.html"],
    },
    "exposure.actuator": {
        "summary": "A Spring Boot actuator endpoint exposes internal configuration.",
        "business_impact": "Secrets and internal URLs leak; some actuators allow code execution.",
        "steps": ["Expose only /actuator/health publicly; protect the rest with authentication."],
        "snippets": {"nginx": "location /actuator/ {\n    allow 10.0.0.0/8;\n    deny all;\n}"},
        "references": ["https://docs.spring.io/spring-boot/reference/actuator/endpoints.html"],
    },
    "exposure.metrics": {
        "summary": "Internal monitoring metrics are public.",
        "business_impact": "Reveals software versions, internal names and usage figures that help attackers.",
        "steps": ["Serve metrics on an internal port, or require authentication for /metrics."],
        "snippets": {
            "nginx": "location = /metrics {\n    allow 10.0.0.0/8;\n    allow 127.0.0.1;\n    deny all;\n}",
            "express": ('// expose metrics only on an internal port\nconst metricsApp = require("express")();\n'
                        'metricsApp.get("/metrics", metricsHandler);\nmetricsApp.listen(9100, "127.0.0.1");'),
        },
        "references": ["https://prometheus.io/docs/operating/security/"],
    },
    "exposure.api_docs": {
        "summary": "The API's full documentation (Swagger/OpenAPI) is public, listing every endpoint and parameter.",
        "business_impact": "Speeds up attacks; may reveal internal or admin-only endpoints.",
        "steps": ["Disable API docs in production or put them behind authentication.",
                  "Make sure documented internal endpoints are protected."],
        "snippets": {
            "express": ('if (process.env.NODE_ENV !== "production") {\n'
                        '  app.use("/api-docs", swaggerUi.serve, swaggerUi.setup(spec));\n}'),
            "django": "# drf-spectacular: only route the schema view in DEBUG\nif settings.DEBUG:\n    urlpatterns += [path(\"api/schema/\", SpectacularAPIView.as_view())]",
            "flask": "# flasgger / flask-smorest: disable in production\napp.config[\"OPENAPI_URL_PREFIX\"] = None",
            "nginx": "location ~ ^/(api-docs|swagger|openapi) {\n    auth_basic \"API docs\";\n    auth_basic_user_file /etc/nginx/.htpasswd;\n}",
        },
        "references": [],
    },
    "exposure.admin": {
        "summary": "The admin login page is reachable by anyone.",
        "business_impact": "Target for password guessing and credential stuffing.",
        "steps": ["Restrict /admin to a VPN or office IP range.", "Enforce MFA and rate limiting on admin logins."],
        "snippets": {"nginx": "location /admin {\n    allow 203.0.113.0/24;  # office / VPN range\n    deny all;\n}",
                     "apache": "<Location \"/admin\">\n    Require ip 203.0.113.0/24\n</Location>"},
        "references": [],
    },
    "exposure.dir_listing": {
        "summary": "The server lists every file in this folder, so attackers can browse and download "
                   "files that were never linked.",
        "business_impact": "Leak of documents, backups, keys or customer files.",
        "steps": ["Disable automatic directory indexes.", "Remove files that should not be public."],
        "snippets": {
            "nginx": "autoindex off;",
            "apache": "<Directory /var/www/html>\n    Options -Indexes\n</Directory>",
            "express": ('// do not use serve-index for public folders\n'
                        'app.use("/ftp", express.static("ftp", { index: false }));'),
            "php": "# .htaccess\nOptions -Indexes",
            "django": "# never use django.views.static.serve(show_indexes=True) in production",
            "flask": "# serve only explicit files with send_from_directory(); never generate directory listings",
        },
        "references": ["https://cwe.mitre.org/data/definitions/548.html"],
    },
    "exposure.crossdomain": {
        "summary": "A legacy cross-domain policy allows any site to read data through old plugins.",
        "business_impact": "Low today, but signals outdated configuration.",
        "steps": ["Remove crossdomain.xml or restrict allow-access-from to trusted domains."],
        "snippets": {}, "references": [],
    },
    "exposure.robots": {
        "summary": "robots.txt publicly lists paths you wanted to hide.",
        "business_impact": "Reconnaissance aid; hiding is not access control.",
        "steps": ["Protect the listed paths with authentication instead of hiding them."],
        "snippets": {}, "references": [],
    },
    # --------------------------------------------------------------- TLS
    "tls.no_https": {
        "summary": "Traffic is not encrypted. Passwords and cookies can be read on the network.",
        "business_impact": "Credential theft, data tampering, browsers mark the site 'Not secure'.",
        "steps": ["Obtain a free certificate (Let's Encrypt / certbot).",
                  "Redirect all HTTP to HTTPS and enable HSTS."],
        "snippets": {
            "nginx": ("server {\n    listen 80;\n    server_name example.com;\n    return 301 https://$host$request_uri;\n}\n\n"
                      "server {\n    listen 443 ssl;\n    http2 on;\n    server_name example.com;\n"
                      "    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;\n"
                      "    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;\n"
                      "    ssl_protocols TLSv1.2 TLSv1.3;\n}"),
            "apache": ("<VirtualHost *:80>\n    ServerName example.com\n    Redirect permanent / https://example.com/\n</VirtualHost>"),
            "express": ('app.enable("trust proxy");\napp.use((req, res, next) => {\n'
                        '  if (req.secure) return next();\n  res.redirect(301, "https://" + req.headers.host + req.url);\n});'),
            "django": "# settings.py\nSECURE_SSL_REDIRECT = True\nSESSION_COOKIE_SECURE = True\nCSRF_COOKIE_SECURE = True",
            "flask": "# pip install flask-talisman\nfrom flask_talisman import Talisman\n\nTalisman(app, force_https=True)",
        },
        "references": ["https://letsencrypt.org/getting-started/"],
    },
    "tls.cert_invalid": {
        "summary": "The certificate is not trusted (self-signed, wrong host name or incomplete chain).",
        "business_impact": "Browser warnings drive users away and train them to ignore real attacks.",
        "steps": ["Use a certificate from a public CA for the exact host name.",
                  "Serve the full certificate chain (fullchain.pem)."],
        "snippets": {"nginx": "ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;\nssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;"},
        "references": [],
    },
    "tls.cert_expired": {
        "summary": "The TLS certificate has expired.",
        "business_impact": "Site shows a full-page security error; effectively offline for customers.",
        "steps": ["Renew the certificate now and automate renewal (certbot renew timer)."],
        "snippets": {"nginx": "# cron / systemd timer\ncertbot renew --quiet --deploy-hook \"systemctl reload nginx\""},
        "references": [],
    },
    "tls.cert_expiring": {
        "summary": "The TLS certificate expires within 30 days.",
        "business_impact": "Outage risk if renewal is missed.",
        "steps": ["Renew and automate renewal."],
        "snippets": {"nginx": "certbot renew --quiet --deploy-hook \"systemctl reload nginx\""},
        "references": [],
    },
    "tls.weak_cipher": {
        "summary": "The server uses an outdated encryption algorithm.",
        "business_impact": "Encrypted traffic could be decrypted by a capable attacker.",
        "steps": ["Allow only modern AEAD ciphers (Mozilla 'intermediate' profile)."],
        "snippets": {
            "nginx": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\nssl_prefer_server_ciphers off;",
            "apache": "SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305",
        },
        "references": ["https://ssl-config.mozilla.org/"],
    },
    "tls.legacy_protocol": {
        "summary": "Old TLS 1.0/1.1 protocols are still accepted.",
        "business_impact": "Fails PCI DSS; enables downgrade attacks.",
        "steps": ["Disable TLS 1.0 and 1.1; keep TLS 1.2 and 1.3."],
        "snippets": {"nginx": "ssl_protocols TLSv1.2 TLSv1.3;", "apache": "SSLProtocol -all +TLSv1.2 +TLSv1.3"},
        "references": ["https://datatracker.ietf.org/doc/html/rfc8996"],
    },
    # ------------------------------------------------- info / errors / ports
    "info.banner_server": {
        "summary": "The Server header reveals the exact web server version.",
        "business_impact": "Lets attackers match the version against known exploits in seconds.",
        "steps": ["Hide version numbers in server banners.", "Keep the software patched regardless."],
        "snippets": {
            "nginx": "server_tokens off;",
            "apache": "ServerTokens Prod\nServerSignature Off",
            "express": "// not applicable: Express does not send a Server header; check the reverse proxy",
            "flask": ("# run behind gunicorn + nginx in production, never the Werkzeug dev server\n"
                      "# gunicorn -w 4 -b 127.0.0.1:8000 app:app"),
            "php": "; php.ini\nexpose_php = Off",
        },
        "references": [],
    },
    "info.banner_x_powered_by": {
        "summary": "The X-Powered-By header reveals the framework or language version.",
        "business_impact": "Free reconnaissance for attackers.",
        "steps": ["Remove the X-Powered-By header."],
        "snippets": {
            "express": 'app.disable("x-powered-by");\n// or: app.use(require("helmet")());',
            "nextjs": "// next.config.js\nmodule.exports = {\n  poweredByHeader: false,\n};",
            "php": "; php.ini\nexpose_php = Off",
            "nginx": "proxy_hide_header X-Powered-By;\nfastcgi_hide_header X-Powered-By;",
            "apache": "Header always unset X-Powered-By",
            "flask": ('@app.after_request\ndef remove_powered_by(response):\n'
                      '    response.headers.pop("X-Powered-By", None)\n    return response'),
            "django": "# Django does not send X-Powered-By; check middleware or the reverse proxy",
        },
        "references": [],
    },
    "errors.stack_trace": {
        "summary": "Error pages show internal details such as stack traces, file paths and database errors.",
        "business_impact": "Gives attackers a map of the code and confirms injection points.",
        "steps": ["Show a generic error page to users.", "Log full details server-side only.",
                  "Turn off debug mode in production."],
        "snippets": {
            "express": ('app.use((err, req, res, next) => {\n  console.error(err);\n'
                        '  res.status(500).json({ error: "Internal server error" });\n});'),
            "flask": ('@app.errorhandler(Exception)\ndef handle_error(exc):\n    app.logger.exception(exc)\n'
                      '    return {"error": "Internal server error"}, 500\n\n# and never run with debug=True in production'),
            "django": "# settings.py\nDEBUG = False\nALLOWED_HOSTS = [\"example.com\"]",
            "php": "; php.ini\ndisplay_errors = Off\nlog_errors = On",
            "nextjs": "// app/error.js renders a generic message; never return err.stack from route handlers\nexport default function Error() {\n  return <p>Something went wrong.</p>;\n}",
            "nginx": "proxy_intercept_errors on;\nerror_page 500 502 503 504 /50x.html;",
            "apache": "ErrorDocument 500 /errors/500.html",
        },
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html"],
    },
    "errors.debugger": {
        "summary": "An interactive debugger is enabled; anyone who reaches it can run code on the server.",
        "business_impact": "Complete server compromise.",
        "steps": ["Disable debug mode immediately (FLASK_DEBUG=0).",
                  "Serve the app with a production WSGI server (gunicorn/uwsgi)."],
        "snippets": {"flask": 'if __name__ == "__main__":\n    app.run(debug=False)'},
        "references": ["https://werkzeug.palletsprojects.com/en/latest/debug/"],
    },
    "ports.risky_service": {
        "summary": "A database, cache or remote-admin service accepts connections from the network.",
        "business_impact": "Direct data theft or takeover if the service has weak or no authentication.",
        "steps": ["Bind the service to 127.0.0.1 or a private interface.",
                  "Block the port with a firewall / cloud security group.",
                  "Require strong authentication on the service."],
        "snippets": {
            "nginx": ("# Linux firewall example (ufw)\n# ufw deny 3306/tcp\n# ufw deny 6379/tcp\n"
                      "# Docker: publish ports only on localhost, e.g. \"127.0.0.1:5432:5432\""),
        },
        "references": [],
    },
    "ports.open": {
        "summary": "Extra network ports are open on the host.",
        "business_impact": "Each open port is additional attack surface.",
        "steps": ["Close or firewall every port that does not need to be public."],
        "snippets": {}, "references": [],
    },
}

# Shared snippets.
_A05 = "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"
_DEFAULT_REFS = {
    "exposure.": [_A05, "https://cwe.mitre.org/data/definitions/538.html"],
    "tls.": ["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
             "https://wiki.mozilla.org/Security/Server_Side_TLS",
             "https://cwe.mitre.org/data/definitions/295.html"],
    "info.": [_A05, "https://cwe.mitre.org/data/definitions/200.html"],
    "ports.": [_A05, "https://cwe.mitre.org/data/definitions/1327.html"],
}
KB["cookies.secure"]["snippets"] = KB["cookies.httponly"]["snippets"]
KB["cookies.samesite"]["snippets"] = KB["cookies.httponly"]["snippets"]
KB["cors.reflected_origin"]["snippets"] = KB["cors.reflected_credentials"]["snippets"]
KB["cors.wildcard"]["snippets"] = KB["cors.reflected_credentials"]["snippets"]
for _h in ("x_aspnet_version", "x_aspnetmvc_version", "x_generator"):
    KB[f"info.banner_{_h}"] = KB["info.banner_x_powered_by"]

GENERIC = {
    "summary": "A security weakness was detected.",
    "business_impact": "Could help an attacker compromise the application.",
    "steps": ["Review the evidence and apply the vendor's hardening guidance."],
    "snippets": {},
    "references": ["https://owasp.org/Top10/"],
}

TECH_TO_STACK = {
    "nginx": "nginx", "apache": "apache", "express": "express", "next.js": "nextjs",
    "django": "django", "flask": "flask", "flask/werkzeug": "flask", "php": "php",
    "owasp juice shop": "express", "dvwa": "php", "angular": "express",
}


for _cid, _entry in KB.items():
    if not _entry.get("references"):
        _entry["references"] = next((list(r) for pre, r in _DEFAULT_REFS.items() if _cid.startswith(pre)),
                                    [_A05])


def snippet_language(stack: str, code: str) -> str:
    """Language of one snippet. PHP-stack fixes are sometimes .htaccess or
    php.ini settings rather than PHP code, so look at the first line."""
    first = code.lstrip().splitlines()[0] if code.strip() else ""
    if stack == "php" and not code.lstrip().startswith("<?php"):
        if "php.ini" in first:
            return "ini"
        return "apache"
    return STACK_LABELS.get(stack, ("", "text"))[1]


def preferred_stacks(technologies: dict[str, str] | None) -> list[str]:
    """Order stack keys so the ones detected on the target come first."""
    found: list[str] = []
    for tech in (technologies or {}):
        key = TECH_TO_STACK.get(tech.lower())
        if key and key not in found:
            found.append(key)
    return found + [k for k in STACK_LABELS if k not in found]


def remediation_for(check_id: str, technologies: dict[str, str] | None = None) -> dict[str, Any]:
    entry = KB.get(check_id, GENERIC)
    order = preferred_stacks(technologies)
    snippets = [
        {"stack": k, "label": STACK_LABELS[k][0], "language": snippet_language(k, entry["snippets"][k]),
         "code": entry["snippets"][k]}
        for k in order if k in entry.get("snippets", {})
    ]
    found = [TECH_TO_STACK[t.lower()] for t in (technologies or {}) if t.lower() in TECH_TO_STACK]
    detected = found[0] if found else None
    return {
        "source": "knowledge-base",
        "summary": entry["summary"],
        "business_impact": entry["business_impact"],
        "steps": list(entry["steps"]),
        "snippets": snippets,
        "detected_stack": detected,
        "references": list(entry.get("references", [])),
    }
