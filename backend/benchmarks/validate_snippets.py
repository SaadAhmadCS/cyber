"""Syntax-check every code snippet in the remediation knowledge base.

Python snippets are compiled; JavaScript/TypeScript snippets are checked with
``node --check`` when Node.js is installed (JSX snippets are skipped because
plain Node cannot parse JSX); PHP snippets with ``php -l`` when PHP is
installed. Configuration snippets (nginx, Apache, .htaccess)
have no offline parser here and are reported as "not machine-checked".

Usage:  python benchmarks/validate_snippets.py [--json out.json]
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from securipulse.remediation.knowledge_base import KB, snippet_language  # noqa: E402


def looks_like_jsx(code: str) -> bool:
    return "</" in code or "/>" in code or "<>" in code


def check_python(code: str) -> tuple[bool, str]:
    try:
        compile(code, "<snippet>", "exec")
        return True, ""
    except SyntaxError as exc:
        return False, f"{exc.msg} (line {exc.lineno})"


def check_js(code: str, node: str) -> tuple[bool, str]:
    ext = ".mjs" if ("import " in code or "export " in code) else ".js"
    with tempfile.NamedTemporaryFile("w", suffix=ext, delete=False) as fh:
        fh.write(code)
        path = fh.name
    try:
        r = subprocess.run([node, "--check", path], capture_output=True, text=True, timeout=20)
        return r.returncode == 0, r.stderr.strip().splitlines()[-1] if r.returncode else ""
    finally:
        Path(path).unlink(missing_ok=True)


def check_php(code: str, php: str) -> tuple[bool, str]:
    src = code if code.lstrip().startswith("<?php") else "<?php\n" + code
    r = subprocess.run([php, "-l"], input=src, capture_output=True, text=True, timeout=20)
    ok = r.returncode == 0
    return ok, "" if ok else (r.stderr or r.stdout).strip().splitlines()[0]


def validate() -> dict:
    node = shutil.which("node")
    php = shutil.which("php")
    seen: set[int] = set()
    rows = []
    for check_id, entry in KB.items():
        for stack, code in entry.get("snippets", {}).items():
            if id(code) in seen:
                continue
            seen.add(id(code))
            lang = snippet_language(stack, code)
            if lang == "python":
                ok, err = check_python(code)
                status = "valid" if ok else "invalid"
            elif lang in ("javascript", "typescript"):
                if looks_like_jsx(code):
                    status, err = "skipped-jsx", ""
                elif not node:
                    status, err = "skipped-no-node", ""
                else:
                    ok, err = check_js(code, node)
                    status = "valid" if ok else "invalid"
            elif lang == "php" and php:
                ok, err = check_php(code, php)
                status = "valid" if ok else "invalid"
            else:
                status, err = "not-machine-checked", ""
            rows.append({"check_id": check_id, "stack": stack, "language": lang,
                         "status": status, "error": err})
    totals: dict[str, int] = {}
    for r in rows:
        totals[r["status"]] = totals.get(r["status"], 0) + 1
    return {"totals": totals, "unique_snippets": len(rows), "rows": rows}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json")
    args = ap.parse_args()
    res = validate()
    print(f"Unique snippets: {res['unique_snippets']}")
    for k, v in sorted(res["totals"].items()):
        print(f"  {k:22} {v}")
    for r in res["rows"]:
        if r["status"] == "invalid":
            print(f"  INVALID {r['check_id']} [{r['stack']}]: {r['error']}")
    if args.json:
        Path(args.json).write_text(json.dumps(res, indent=2))
    return 1 if res["totals"].get("invalid") else 0


if __name__ == "__main__":
    sys.exit(main())
