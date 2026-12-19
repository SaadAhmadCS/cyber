"""REST API: guardrails, scan lifecycle, reports, compare and audit log."""

import time

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def client():
    from securipulse.api import app
    with TestClient(app) as c:
        yield c


def wait_done(client, scan_id, timeout=120):
    end = time.time() + timeout
    while time.time() < end:
        data = client.get(f"/api/scans/{scan_id}").json()
        if data["status"] in ("completed", "failed", "partial", "cancelled"):
            return data
        time.sleep(0.3)
    raise AssertionError("scan did not finish")


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_api_sends_security_headers(client):
    h = client.get("/api/health").headers
    assert h["x-content-type-options"] == "nosniff"
    assert "frame-ancestors" in h["content-security-policy"]


def test_authorization_checkbox_required(client, vulnapp_url):
    r = client.post("/api/scans", json={"target": vulnapp_url, "authorized": False})
    assert r.status_code == 400


def test_metadata_target_refused(client):
    r = client.post("/api/scans", json={"target": "http://169.254.169.254/", "authorized": True})
    assert r.status_code == 403


def test_full_scan_lifecycle(client, vulnapp_url, hardened_url):
    opts = {"port_scan": False}
    a = client.post("/api/scans", json={"target": vulnapp_url, "authorized": True, "options": opts})
    assert a.status_code == 202, a.text
    da = wait_done(client, a.json()["id"])
    assert da["status"] == "completed"
    assert da["summary"]["grade"] == "F" and len(da["findings"]) >= 15

    # live event stream replays history for a finished scan
    with client.stream("GET", f"/api/scans/{da['id']}/events") as s:
        body = "".join(chunk for chunk in s.iter_text())
    assert "event: phase" in body or '"type": "phase"' in body or "phase" in body

    pdf = client.get(f"/api/scans/{da['id']}/report.pdf")
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    js = client.get(f"/api/scans/{da['id']}/report.json").json()
    assert js["findings"]

    fid = da["findings"][0]["id"]
    ai = client.post(f"/api/findings/{fid}/ai").json()
    assert ai["source"] == "knowledge-base" and ai["steps"]

    b = client.post("/api/scans", json={"target": hardened_url, "authorized": True, "options": opts})
    db_ = wait_done(client, b.json()["id"])
    cmp_ = client.get("/api/compare", params={"a": da["id"], "b": db_["id"]}).json()
    assert len(cmp_["fixed"]) > 0 and cmp_["score_delta"] > 0

    ids = [s["id"] for s in client.get("/api/scans").json()]
    assert da["id"] in ids and db_["id"] in ids

    audit = client.get("/api/audit").json()
    actions = {e["action"] for e in audit}
    assert {"scan.requested", "scan.denied", "scan.completed"} <= actions
