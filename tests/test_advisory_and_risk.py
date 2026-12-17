"""Unit tests for advisory version matching, CVSS scoring, and policy gate thresholds."""

from pathlib import Path

from supplychainguard.advisory import AdvisoryEngine, version_in_range
from supplychainguard.config import PolicyThresholds
from supplychainguard.models import PolicyStatus
from supplychainguard.parsers import parse_manifest
from supplychainguard.risk_engine import score_and_evaluate

ADVISORY_PATH = Path(__file__).resolve().parents[1] / "data" / "advisories" / "offline_osv_db.json"


def test_version_range_matching():
    assert version_in_range("5.3.1", "<5.4") is True
    assert version_in_range("5.4.1", "<5.4") is False
    assert version_in_range("1.26.5", ">=1.0.0,<1.26.17") is True


def test_benign_vs_vulnerable_scoring():
    engine = AdvisoryEngine(ADVISORY_PATH)
    policy = PolicyThresholds(max_critical=0, max_high=2, max_risk_score=70.0)

    _, _, clean_nodes = parse_manifest("requirements.txt", "fastapi==0.115.6\npydantic==2.10.3\n")
    engine.enrich_licenses(clean_nodes)
    clean_matches = engine.match_vulnerabilities(clean_nodes)
    _, clean_findings, _, clean_risk, clean_status, _ = score_and_evaluate(clean_nodes, clean_matches, policy)
    assert clean_findings == []
    assert clean_risk == 0.0
    assert clean_status == PolicyStatus.PASS

    _, _, vuln_nodes = parse_manifest("requirements.txt", "pyyaml==5.3.1\nrequests==2.28.1\n")
    engine.enrich_licenses(vuln_nodes)
    vuln_matches = engine.match_vulnerabilities(vuln_nodes)
    _, vuln_findings, sev, vuln_risk, vuln_status, reasons = score_and_evaluate(vuln_nodes, vuln_matches, policy)
    assert sev.critical >= 1
    assert vuln_risk > 70.0
    assert vuln_status == PolicyStatus.FAIL
    assert any("Critical CVEs" in r for r in reasons)
