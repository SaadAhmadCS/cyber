"""SafeShop: the same shop as VulnShop, implemented securely.

Used to measure false positives: a correct scanner should report nothing of
Medium severity or higher here (plain HTTP is informational for lab targets).
Run:  python tests/targets/hardened.py --port 5002
"""

from __future__ import annotations

import argparse
import html
import sqlite3

from flask import Flask, Response, abort, make_response, request

app = Flask(__name__)

CSP = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"


def db() -> sqlite3.Connection:
    con = sqlite3.connect(":memory:")
    con.executescript("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL);"
                      "INSERT INTO products (name, price) VALUES ('Apple Juice', 1.99), ('Orange Juice', 2.49);")
    return con


PAGE = """<!doctype html><html><head><title>{title} - SafeShop</title></head><body>
<nav><a href="/">Home</a> | <a href="/search?q=juice">Search</a> | <a href="/product?id=1">Product</a> |
<a href="/greet?name=guest">Greeting</a> | <a href="/api/user">API</a></nav><main>{body}</main></body></html>"""


@app.after_request
def secure_headers(resp: Response) -> Response:
    resp.headers["Content-Security-Policy"] = CSP
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Server"] = "SafeShop"
    return resp


@app.errorhandler(Exception)
def generic_error(exc):
    code = getattr(exc, "code", 500)
    return PAGE.format(title="Error", body="<p>Something went wrong.</p>"), code if isinstance(code, int) else 500


@app.route("/")
def index():
    body = """<h1>SafeShop</h1><form action="/search" method="get"><input name="q"><button>Search</button></form>
    <form action="/greet" method="get"><input name="name" value="guest"><input type="submit" value="Go"></form>"""
    resp = make_response(PAGE.format(title="Home", body=body))
    resp.set_cookie("sessionid", "safe-session-0001", httponly=True, samesite="Lax")
    return resp


@app.route("/search")
def search():
    q = request.args.get("q", "")[:100]
    rows = db().execute("SELECT name FROM products WHERE name LIKE ?", (f"%{q}%",)).fetchall()
    items = "".join(f"<li>{html.escape(n)}</li>" for (n,) in rows)
    return PAGE.format(title="Search", body=f"<h2>Results for {html.escape(q)}</h2><ul>{items}</ul>")


@app.route("/product")
def product():
    pid = request.args.get("id", "1")
    if not pid.isdigit():
        abort(400)
    row = db().execute("SELECT name, price FROM products WHERE id = ?", (int(pid),)).fetchone()
    return PAGE.format(title="Product", body=f"<h2>{html.escape(row[0])}</h2>" if row else "<p>Not found</p>")


@app.route("/greet")
def greet():
    return PAGE.format(title="Greeting", body=f"<p>Hello, {html.escape(request.args.get('name', 'guest'))}!</p>")


@app.route("/api/user")
def api_user():
    resp = make_response({"id": 1, "role": "customer"})
    if request.headers.get("Origin") == "https://shop.example":
        resp.headers["Access-Control-Allow-Origin"] = "https://shop.example"
    return resp


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5002)
    args = parser.parse_args()
    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
