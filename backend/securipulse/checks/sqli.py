"""Error-based SQL injection detection (active, non-destructive).

Method, for every discovered parameter:

1. Baseline: send the original value and record which database error
   signatures (if any) already appear in the page.
2. Probe: append a single quote (``value'``). A new database error message
   (MySQL, PostgreSQL, SQLite, MSSQL, Oracle) means the quote broke the SQL
   statement, i.e. input is concatenated into SQL.
3. Confirmation: send two quotes (``value''``) - a correctly escaped quote. If
   the error disappears, the behaviour is caused by SQL string parsing and the
   finding is *confirmed*; if not, it is reported as *tentative*.

No UNION/stacked queries, no time delays, no data extraction, nothing that
modifies data.
"""

from __future__ import annotations

import asyncio
import re

from ..context import ScanContext
from ..cvss import V
from ..models import Finding
from ..utils import snippet
from .injection_common import describe, send, testable_points

NAME = "SQL injection"
A03 = "A03:2021 Injection"

DB_ERRORS: list[tuple[str, re.Pattern]] = [
    ("MySQL/MariaDB", re.compile(r"You have an error in your SQL syntax|mysql_fetch_|Warning: mysqli?_|"
                                 r"MySqlException|check the manual that corresponds to your (MySQL|MariaDB)", re.I)),
    ("PostgreSQL", re.compile(r"PG::SyntaxError|unterminated quoted string at or near|pg_query\(\)|"
                              r"PostgreSQL query failed|psycopg2\.errors|syntax error at or near", re.I)),
    ("SQLite", re.compile(r"SQLITE_ERROR|sqlite3\.OperationalError|SQLite3::SQLException|"
                          r"unrecognized token: |near \"[^\"]*\": syntax error", re.I)),
    ("Microsoft SQL Server", re.compile(r"Unclosed quotation mark after the character string|"
                                        r"Microsoft OLE DB Provider for SQL Server|SqlException|"
                                        r"Incorrect syntax near", re.I)),
    ("Oracle", re.compile(r"ORA-0(1756|0933|0921)|quoted string not properly terminated", re.I)),
    ("Generic SQL", re.compile(r"SQLSTATE\[|SQL syntax.*error|JDBCException|ODBC.*SQL", re.I)),
]


def _errors(text: str) -> dict[str, str]:
    found = {}
    for db, rx in DB_ERRORS:
        m = rx.search(text)
        if m:
            found[db] = m.group(0)
    return found


async def _test(ctx: ScanContext, point) -> None:
    original = point.params.get(point.param) or "1"
    base = await send(ctx, point, original)
    if base.status == 0:
        return
    baseline_errors = _errors(base.text)
    probe = await send(ctx, point, original + "'")
    if probe.status == 0:
        return
    new_errors = {db: m for db, m in _errors(probe.text).items() if db not in baseline_errors}
    if not new_errors:
        return
    confirm = await send(ctx, point, original + "''")
    still = {db for db in _errors(confirm.text) if db in new_errors}
    confirmed = not still
    db, match = next(iter(new_errors.items()))
    ctx.technologies.setdefault(db if db != "Generic SQL" else "SQL database", "")
    await ctx.add(Finding(
        "sqli.error_based", f"SQL Injection (error-based, {db})", A03, "CWE-89", point.url,
        f"Adding a single quote to '{point.param}' makes the server return a {db} syntax error, "
        "which shows that the input is concatenated directly into an SQL query. Attackers can use "
        "this to read or modify the whole database, bypass logins and sometimes run commands. "
        + ("A balanced pair of quotes makes the error disappear, which confirms the injection."
           if confirmed else "The error also appeared with balanced quotes, so this needs manual review."),
        evidence=snippet(probe.text, match, 140), parameter=point.param, cvss_vector=V["sqli"],
        confidence="confirmed" if confirmed else "tentative",
        request=f"{describe(point)} = {original + chr(39)!r} -> HTTP {probe.status}; "
                f"{original + chr(39) * 2!r} -> HTTP {confirm.status}"))


async def run(ctx: ScanContext) -> None:
    if not ctx.options.active_tests:
        return
    points = testable_points(ctx)
    sem = asyncio.Semaphore(4)

    async def guarded(p):
        async with sem:
            if not ctx.cancelled.is_set():
                await _test(ctx, p)

    await asyncio.gather(*(guarded(p) for p in points))
