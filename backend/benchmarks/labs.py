"""Lab helpers for the intentionally vulnerable demo targets.

DVWA needs its database created and a logged-in session before its
vulnerable pages are reachable. This helper does that with DVWA's documented
default lab credentials (admin / password) and returns the Cookie header to
pass to SecuriPulse for an *authenticated* scan. Use only against your own
local DVWA container.
"""

from __future__ import annotations

import re

import httpx

TOKEN_RE = re.compile(r"name=['\"]user_token['\"] value=['\"]([0-9a-f]+)['\"]")


def dvwa_session(base: str, security: str = "low", timeout: float = 15) -> str:
    base = base.rstrip("/")
    with httpx.Client(timeout=timeout, follow_redirects=True) as c:
        # 1) Create / reset the lab database (first start of the container).
        r = c.get(f"{base}/setup.php")
        m = TOKEN_RE.search(r.text)
        if m and "Database has been created" not in r.text:
            c.post(f"{base}/setup.php", data={"create_db": "Create / Reset Database", "user_token": m.group(1)})
        # 2) Log in with the lab's default credentials.
        r = c.get(f"{base}/login.php")
        m = TOKEN_RE.search(r.text)
        data = {"username": "admin", "password": "password", "Login": "Login"}
        if m:
            data["user_token"] = m.group(1)
        r = c.post(f"{base}/login.php", data=data)
        if "Logout" not in r.text and "logout.php" not in r.text:
            raise RuntimeError("DVWA login failed - is the container running and the DB created?")
        sid = c.cookies.get("PHPSESSID")
        return f"PHPSESSID={sid}; security={security}"


if __name__ == "__main__":
    import sys

    print(dvwa_session(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8081"))
