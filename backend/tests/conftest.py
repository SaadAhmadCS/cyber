"""Shared fixtures: run the vulnerable and hardened Flask apps on free ports."""

from __future__ import annotations

import logging
import os
import sys
import threading
from pathlib import Path

import pytest
from werkzeug.serving import make_server

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

os.environ.setdefault("SECURIPULSE_DATA_DIR", str(ROOT / ".pytest-data"))
os.environ.setdefault("SECURIPULSE_RPS", "50")
os.environ.pop("GEMINI_API_KEY", None)
os.environ.pop("GOOGLE_API_KEY", None)
logging.getLogger("werkzeug").setLevel(logging.ERROR)


class ServerThread(threading.Thread):
    def __init__(self, app):
        super().__init__(daemon=True)
        self.server = make_server("127.0.0.1", 0, app, threaded=True)
        self.port = self.server.server_port

    def run(self):
        self.server.serve_forever()

    def stop(self):
        self.server.shutdown()


@pytest.fixture(scope="session")
def vulnapp_url():
    from tests.targets import vulnapp
    t = ServerThread(vulnapp.app)
    t.start()
    yield f"http://127.0.0.1:{t.port}"
    t.stop()


@pytest.fixture(scope="session")
def hardened_url():
    from tests.targets import hardened
    t = ServerThread(hardened.app)
    t.start()
    yield f"http://127.0.0.1:{t.port}"
    t.stop()


@pytest.fixture(scope="session")
def vuln_scan(vulnapp_url):
    """One full scan of the vulnerable app, shared by several tests."""
    import asyncio
    from securipulse.context import ScanOptions
    from securipulse.engine import run_scan
    return asyncio.run(run_scan(vulnapp_url, ScanOptions(port_scan=False)))
