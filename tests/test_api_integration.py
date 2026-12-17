"""End-to-end FastAPI integration and security resilience tests."""

import copy
import json
import os
import tempfile
from pathlib import Path
from fastapi.testclient import TestClient

from supplychainguard.api import create_app
from supplychainguard.config import PolicyThresholds, Settings
from supplychainguard.cloud_sync import CloudSyncClient


def _test_client(tmp_path: Path) -> TestClient:
    root = Path(__file__).resolve().parents[1]
    settings = Settings(
        project_root=root,
        db_path=tmp_path / "test.db",
        key_dir=tmp_path / "keys",
        cloud_archive_dir=tmp_path / "cloud",
        advisory_db_path=root / "data" / "advisories" / "offline_osv_db.json",
        web_dir=root / "web",
        samples_dir=root / "data" / "samples",
        policy=PolicyThresholds(),
    )
    return TestClient(create_app(settings))


def test_full_scan_sbom_attestation_and_tamper_flow(tmp_path: Path):
    client = _test_client(tmp_path)

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["X-Frame-Options"] == "DENY"

    # Submit vulnerable manifest
    resp = client.post(
        "/api/scans",
        json={
            "project_name": "pytest-service",
            "filename": "requirements.txt",
            "content": "pyyaml==5.3.1\nrequests==2.28.1\n",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    scan_id = data["summary"]["scan_id"]
    assert data["summary"]["policy_status"] == "FAIL"
    assert data["summary"]["attestation_verified"] is True

    # Download SBOM & attestation
    sbom_resp = client.get(f"/api/scans/{scan_id}/sbom")
    assert sbom_resp.status_code == 200
    sbom = sbom_resp.json()
    assert sbom["bomFormat"] == "CycloneDX"

    # Verify tampered SBOM fails cryptographic check via API
    tampered_sbom = copy.deepcopy(sbom)
    tampered_sbom["components"][0]["version"] = "0.0.0-hacked"
    verify_resp = client.post(
        "/api/attestations/verify",
        json={
            "envelope": data["attestation_envelope"],
            "sbom": tampered_sbom,
            "manifest_sha256": data["summary"]["manifest_sha256"],
        },
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is False
    assert verify_resp.json()["subject_digest_match"] is False


def test_demo_simulator_and_input_validation(tmp_path: Path):
    client = _test_client(tmp_path)

    sim = client.post("/api/demo/simulate?scenario=all")
    assert sim.status_code == 200
    assert sim.json()["count"] == 4

    # Invalid scenario rejected
    bad_sim = client.post("/api/demo/simulate?scenario=../../etc/passwd")
    assert bad_sim.status_code == 400

    # Malformed upload rejected cleanly
    bad_upload = client.post(
        "/api/scans/upload",
        files={"file": ("bad.bin", b"\xff\xfe\x00\x01", "application/octet-stream")},
    )
    assert bad_upload.status_code == 400


def test_content_security_policy_header_present(tmp_path: Path):
    """Every API response must include a Content-Security-Policy header (L-2)."""
    client = _test_client(tmp_path)
    health = client.get("/api/health")
    assert "content-security-policy" in health.headers
    csp = health.headers["content-security-policy"]
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "object-src 'none'" in csp


def test_policy_update_response_includes_ephemeral_warning(tmp_path: Path):
    """PUT /api/policy must include persistent=false and a note (M-4)."""
    client = _test_client(tmp_path)
    resp = client.put(
        "/api/policy",
        json={"max_critical": 1, "max_high": 3, "max_risk_score": 80.0, "fail_on_copyleft": False},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "updated"
    assert body["persistent"] is False
    assert "note" in body
    assert "SCG_MAX_CRITICAL" in body["note"]


def test_cloud_sync_local_write_failure_degrades_gracefully(tmp_path: Path):
    """A PermissionError on local archive write must NOT crash the scan pipeline (C-1)."""
    root = Path(__file__).resolve().parents[1]
    settings = Settings(
        project_root=root,
        db_path=tmp_path / "test.db",
        key_dir=tmp_path / "keys",
        cloud_archive_dir=tmp_path / "ro_cloud",
        advisory_db_path=root / "data" / "advisories" / "offline_osv_db.json",
        web_dir=root / "web",
        samples_dir=root / "data" / "samples",
    )
    # Create the archive dir as read-only so writes fail
    settings.cloud_archive_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(settings.cloud_archive_dir, 0o555)
    try:
        client = CloudSyncClient(settings)
        status = client.sync_bundle("scan-test", {"data": "test"})
        # Must return a CloudSyncStatus without raising
        assert status is not None
        assert status.synced is False
        assert status.provider == "local-mirror"
    finally:
        os.chmod(settings.cloud_archive_dir, 0o755)


def test_cli_verify_bad_json_returns_clean_error(tmp_path: Path):
    """supplychainguard verify with invalid JSON must print a clean error, not a traceback (L-1)."""
    import sys
    from io import StringIO
    from supplychainguard.cli import _cmd_verify
    import argparse

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json}")

    class Args:
        attestation = str(bad_json)
        sbom = None

    captured = StringIO()
    old_stderr = sys.stderr
    sys.stderr = captured
    try:
        exit_code = _cmd_verify(Args())
    finally:
        sys.stderr = old_stderr

    assert exit_code == 2
    err_output = captured.getvalue()
    assert "[ERROR]" in err_output
    assert "not valid JSON" in err_output.lower() or "json" in err_output.lower()
    # Must NOT contain raw Python traceback markers
    assert "Traceback" not in err_output
