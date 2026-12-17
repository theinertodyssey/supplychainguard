#!/usr/bin/env python3
"""One-command SupplyChainGuard live demo & tamper-attack simulator."""

from __future__ import annotations

import argparse
import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from supplychainguard.config import configure_logging, load_settings  # noqa: E402
from supplychainguard.scanner import SupplyChainScanner  # noqa: E402

SCENARIOS = [
    ("benign_requirements.txt", "fintech-ledger-api", "1. Benign Baseline (Pinned Clean App)"),
    ("vulnerable_requirements.txt", "legacy-customer-portal", "2. Vulnerable Python App (Direct + Transitive CVEs)"),
    ("edge_package_lock.json", "checkout-gateway-ui", "3. Node.js Lockfile v3 (Deep Transitives + GPL Risk)"),
    ("malicious_typosquat_requirements.txt", "ml-feature-pipeline", "4. Supply-Chain Attack (Typosquatting + RCE)"),
]


def main() -> int:
    parser = argparse.ArgumentParser(description="Simulate supply-chain scans and cryptographic tamper detection.")
    parser.add_argument("--no-persist", action="store_true", help="Run simulation without saving to SQLite.")
    args = parser.parse_args()

    settings = load_settings()
    configure_logging("WARNING")
    scanner = SupplyChainScanner(settings)

    print("=" * 72)
    print("  SupplyChainGuard — Live Supply-Chain & in-toto Attestation Simulator")
    print("=" * 72)

    last_record = None
    for fname, proj_name, label in SCENARIOS:
        fpath = settings.samples_dir / fname
        record = scanner.scan_content(
            project_name=proj_name,
            filename=fname,
            content=fpath.read_text(encoding="utf-8"),
            persist=not args.no_persist,
        )
        last_record = record
        s = record.summary
        print(f"\n[{label}]")
        print(f"  Scan ID     : {s.scan_id}")
        print(f"  Ecosystem   : {s.ecosystem.value} ({s.manifest_format})")
        print(f"  Packages    : {s.total_packages} ({s.direct_packages} direct, {s.transitive_packages} transitive)")
        print(f"  CVEs        : CRIT={s.severity_summary.critical} HIGH={s.severity_summary.high} MED={s.severity_summary.medium}")
        print(f"  Typosquats  : {s.typosquat_count} | Copyleft Licenses: {s.copyleft_count}")
        print(f"  Risk Score  : {s.overall_risk_score}/100 -> Policy Gate: {s.policy_status.value}")
        print(f"  SBOM Digest : sha256:{s.sbom_sha256[:24]}...")
        print(f"  in-toto Sig : {'VERIFIED' if s.attestation_verified else 'FAILED'} (key={settings.signer_key_id})")

    if last_record is not None:
        print("\n[5. Live Tamper Detection Simulation (MITM / Artifact Substitution)]")
        tampered_sbom = copy.deepcopy(last_record.sbom)
        tampered_sbom["components"][0]["version"] = "99.99.99-tampered"
        tamper_check = scanner.attestation.verify_attestation(
            envelope=last_record.attestation_envelope,
            sbom=tampered_sbom,
            expected_manifest_sha256=last_record.summary.manifest_sha256,
        )
        print(f"  Intact Verification   : valid={last_record.attestation_verification.valid}")
        print(f"  Tampered Verification : valid={tamper_check.valid} | digest_match={tamper_check.subject_digest_match}")
        for err in tamper_check.errors:
            print(f"  Alert Raised          : {err}")

    print("\nSimulation complete. Start the Web UI with: python -m supplychainguard serve")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
