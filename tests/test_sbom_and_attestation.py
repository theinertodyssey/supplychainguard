"""Unit tests for CycloneDX 1.5 SBOM generation and Ed25519 DSSE in-toto attestation."""

import copy
import os
import stat
from pathlib import Path

from supplychainguard.attestation import AttestationEngine, DSSE_PAYLOAD_TYPE, IN_TOTO_STATEMENT_TYPE, dsse_pae
from supplychainguard.models import PolicyStatus, SeveritySummary
from supplychainguard.parsers import parse_manifest
from supplychainguard.sbom import generate_cyclonedx_sbom, sha256_hex


def test_dsse_pae_format():
    pae = dsse_pae("application/vnd.in-toto+json", b'{"a":1}')
    assert pae == b'DSSEv1 28 application/vnd.in-toto+json 7 {"a":1}'


def test_sbom_and_intoto_tamper_detection(tmp_path: Path):
    _, fmt, nodes = parse_manifest("requirements.txt", "fastapi==0.115.6\n")
    sbom, sbom_sha = generate_cyclonedx_sbom("demo-app", fmt, nodes, [])
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert len(sbom["components"]) == 4  # fastapi + transitive starlette/pydantic/anyio

    att = AttestationEngine(key_dir=tmp_path / "keys")
    manifest_sha = sha256_hex(b"fastapi==0.115.6\n")
    envelope, statement = att.create_attestation(
        scan_id="scan-test001",
        project_name="demo-app",
        manifest_filename="requirements.txt",
        manifest_sha256=manifest_sha,
        sbom_sha256=sbom_sha,
        policy_status=PolicyStatus.PASS,
        overall_risk_score=0.0,
        severity_summary=SeveritySummary(),
        total_packages=len(nodes),
        direct_packages=1,
        transitive_packages=len(nodes) - 1,
    )

    assert envelope["payloadType"] == DSSE_PAYLOAD_TYPE
    assert statement["_type"] == IN_TOTO_STATEMENT_TYPE

    ok = att.verify_attestation(envelope, sbom=sbom, expected_manifest_sha256=manifest_sha)
    assert ok.valid is True
    assert ok.signature_valid is True
    assert ok.subject_digest_match is True

    # Tamper 1 field in SBOM -> digest verification MUST fail
    tampered_sbom = copy.deepcopy(sbom)
    tampered_sbom["components"][0]["version"] = "9.9.9-evil"
    bad_sbom = att.verify_attestation(envelope, sbom=tampered_sbom, expected_manifest_sha256=manifest_sha)
    assert bad_sbom.valid is False
    assert bad_sbom.signature_valid is True
    assert bad_sbom.subject_digest_match is False

    # Tamper DSSE signature -> signature verification MUST fail
    tampered_env = copy.deepcopy(envelope)
    tampered_env["signatures"][0]["sig"] = "AAAA" + tampered_env["signatures"][0]["sig"][4:]
    bad_sig = att.verify_attestation(tampered_env, sbom=sbom)
    assert bad_sig.valid is False
    assert bad_sig.signature_valid is False


def test_sbom_serial_number_is_deterministic():
    """Same project/timestamp/scan_id inputs must always produce the same serialNumber (L-3)."""
    _, fmt, nodes = parse_manifest("requirements.txt", "requests==2.31.0\n")
    sbom1, sha1 = generate_cyclonedx_sbom("my-app", fmt, nodes, [], created_at="2024-01-01T00:00:00+00:00", scan_id="scan-abc123")
    sbom2, sha2 = generate_cyclonedx_sbom("my-app", fmt, nodes, [], created_at="2024-01-01T00:00:00+00:00", scan_id="scan-abc123")
    # Both calls with the same inputs must produce identical SBOMs and digests
    assert sbom1["serialNumber"] == sbom2["serialNumber"]
    assert sha1 == sha2

    # Different scan_id must produce different serialNumber
    sbom3, sha3 = generate_cyclonedx_sbom("my-app", fmt, nodes, [], created_at="2024-01-01T00:00:00+00:00", scan_id="scan-different")
    assert sbom1["serialNumber"] != sbom3["serialNumber"]


def test_private_key_written_with_restricted_permissions(tmp_path: Path):
    """The Ed25519 private key file must be created with 0o600 permissions (C-2 TOCTOU fix)."""
    att = AttestationEngine(key_dir=tmp_path / "keys")
    priv_key_path = att.private_key_path
    assert priv_key_path.exists()
    mode = stat.S_IMODE(os.stat(priv_key_path).st_mode)
    # Must be 0o600 — owner read/write only; no group or world permissions
    assert mode == 0o600, f"Private key has unexpected permissions: {oct(mode)}"
