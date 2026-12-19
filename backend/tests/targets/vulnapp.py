"""VulnShop: a tiny, DELIBERATELY VULNERABLE Flask app used as a test fixture
and benchmark target. Every planted flaw is listed in GROUND_TRUTH so the
benchmark can compute true/false positives and false negatives.

It also contains SAFE look-alike endpoints (/safe-search, /safe-product) that
must NOT be reported; they measure false positives.

NEVER deploy this app anywhere reachable from the internet.
Run:  python tests/targets/vulnapp.py --port 5001
"""

from __future__ import annotations

import argparse
import html
import sqlite3
import traceback

from flask import Flask, Response, make_response, request

app = Flask(__name__)

# check_id, path (or None for site-wide), parameter (or None)
GROUND_TRUTH = [
    ("sqli.error_based", "/search", "q"),
    ("sqli.error_based", "/product", "id"),
    ("xss.reflected", "/search", "q"),
    ("xss.reflected", "/greet", "name"),
    ("exposure.env", None, None),
    ("exposure.git", None, None),
    ("exposure.dir_listing", "/backup/", None),
    ("exposure.api_docs", None, None),
    ("exposure.backup", None, None),
    ("errors.stack_trace", None, None),
    ("cors.reflected_credentials", None, None),
    ("cookies.httponly", None, "sessionid"),
    ("cookies.samesite", None, "sessionid"),
    ("headers.csp_missing", None, None),
    ("headers.clickjacking", None, None),
    ("headers.nosniff_missing", None, None),
    ("headers.referrer_policy", None, None),
    ("info.banner_server", None, None),
    ("info.banner_x_powered_by", None, None),
]
# Endpoints that are implemented safely and must not be flagged.
SAFE_PARAMS = [("/safe-search", "q"), ("/safe-product", "id")]


def db() -> sqlite3.Connection:
    con = sqlite3.connect(":memory:")
    con.executescript("""
        CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL);
        INSERT INTO products (name, price) VALUES ('Apple Juice', 1.99), ('Orange Juice', 2.49),
                                                  ('Banana Smoothie', 3.10);
    """)
    return con


PAGE = """<!doctype html><html><head><title>{title} - VulnShop</title></head><body>
<nav><a href="/">Home</a> | <a href="/search?q=juice">Search</a> | <a href="/product?id=1">Product</a> |
<a href="/greet?name=guest">Greeting</a> | <a href="/safe-search?q=juice">Safe search</a> |
<a href="/safe-product?id=1">Safe product</a> | <a href="/about">About</a> | <a href="/api/user">API</a> |
<a href="/logout">Logout</a></nav>
<main>{body}</main></body></html>"""


VISITED: list[str] = []


@app.before_request
def record_visit() -> None:
    VISITED.append(request.path)


@app.after_request
def weak_headers(resp: Response) -> Response:
    resp.headers["X-Powered-By"] = "Flask/3.1 Python"
    return resp


@app.route("/")
def index():
    body = """<h1>Welcome to VulnShop</h1>
    <form action="/search" method="get"><input name="q" type="text"><button>Search</button></form>
    <form action="/greet" method="get"><input name="name" value="guest"><input type="submit" value="Go"></form>
    <form action="/login" method="post"><input name="username"><input name="password" type="password">
      <button>Login</button></form>"""
    resp = make_response(PAGE.format(title="Home", body=body))
    resp.set_cookie("sessionid", "demo-session-0001", httponly=False)  # missing HttpOnly/SameSite
    return resp


@app.route("/search")
def search():
    q = request.args.get("q", "")
    try:
        # VULNERABLE: string concatenation into SQL
        rows = db().execute(f"SELECT name, price FROM products WHERE name LIKE '%{q}%'").fetchall()
    except sqlite3.Error:
        return Response("<pre>" + traceback.format_exc() + "</pre>", status=500, mimetype="text/html")
    items = "".join(f"<li>{html.escape(n)} - ${p}</li>" for n, p in rows)
    # VULNERABLE: reflected without encoding
    return PAGE.format(title="Search", body=f"<h2>Results for {q}</h2><ul>{items}</ul>")


@app.route("/product")
def product():
    pid = request.args.get("id", "1")
    try:
        row = db().execute(f"SELECT name, price FROM products WHERE id = {pid}").fetchone()
    except sqlite3.Error as exc:
        return Response(f"<h1>Database error</h1><p>sqlite3.OperationalError: {html.escape(str(exc))}</p>",
                        status=500, mimetype="text/html")
    body = f"<h2>{html.escape(row[0])}</h2><p>${row[1]}</p>" if row else "<p>Not found</p>"
    return PAGE.format(title="Product", body=body)


@app.route("/greet")
def greet():
    name = request.args.get("name", "guest")
    return PAGE.format(title="Greeting", body=f'<p>Hello, <b>{name}</b>!</p>')


@app.route("/safe-search")
def safe_search():
    q = request.args.get("q", "")
    rows = db().execute("SELECT name, price FROM products WHERE name LIKE ?", (f"%{q}%",)).fetchall()
    items = "".join(f"<li>{html.escape(n)}</li>" for n, _ in rows)
    return PAGE.format(title="Safe search", body=f"<h2>Results for {html.escape(q)}</h2><ul>{items}</ul>")


@app.route("/safe-product")
def safe_product():
    pid = request.args.get("id", "1")
    row = db().execute("SELECT name, price FROM products WHERE id = ?", (pid,)).fetchone()
    body = f"<h2>{html.escape(row[0])}</h2>" if row else f"<p>No product {html.escape(pid)}</p>"
    return PAGE.format(title="Safe product", body=body)


@app.route("/login", methods=["POST"])
def login():
    return PAGE.format(title="Login", body="<p>Invalid credentials</p>"), 401


@app.route("/logout")
def logout():
    # A crawler that follows this would destroy the session: SecuriPulse must skip it.
    raise RuntimeError("logout must never be visited by the scanner")


@app.route("/about")
def about():
    return PAGE.format(title="About", body="<p>Demo shop for security testing.</p>")


@app.route("/api/user")
def api_user():
    resp = make_response({"id": 1, "email": "alice@vulnshop.test", "role": "customer"})
    origin = request.headers.get("Origin")
    if origin:  # VULNERABLE: reflects any origin with credentials
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


@app.route("/.env")
def dotenv():
    return Response("APP_ENV=production\nDB_PASSWORD=demo-only-not-a-real-secret\n"
                    "STRIPE_KEY=sk_test_demo_only\nJWT_SECRET=demo-only\n", mimetype="text/plain")


@app.route("/.git/HEAD")
def git_head():
    return Response("ref: refs/heads/main\n", mimetype="text/plain")


@app.route("/backup/")
def backup_listing():
    return ("<html><head><title>Index of /backup</title></head><body><h1>Index of /backup</h1>"
            '<a href="db.sql">db.sql</a></body></html>')


@app.route("/db.sql")
def dump():
    return Response("CREATE TABLE users (id INT, email TEXT, password_hash TEXT);\n"
                    "INSERT INTO users VALUES (1,'alice@vulnshop.test','demo');\n", mimetype="text/plain")


@app.route("/swagger.json")
def swagger():
    return {"openapi": "3.0.0", "info": {"title": "VulnShop API", "version": "1.0"},
            "paths": {"/api/user": {"get": {}}}}


@app.route("/error")
def error():
    return Response("<pre>" + "".join(traceback.format_stack()) + "</pre>"
                    "<p>Traceback (most recent call last): ...</p>", status=500, mimetype="text/html")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5001)
    args = parser.parse_args()
    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
