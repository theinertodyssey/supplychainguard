"""Command-line interface for SupplyChainGuard (ideal for CI/CD & IBM Bob debugging)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import uvicorn

from supplychainguard.config import configure_logging, load_settings
from supplychainguard.models import PolicyStatus
from supplychainguard.parsers import ManifestParseError
from supplychainguard.scanner import SupplyChainScanner


def _cmd_scan(args: argparse.Namespace) -> int:
    settings = load_settings()
    configure_logging(settings.log_level)
    manifest_path = Path(args.manifest).resolve()
    if not manifest_path.is_file():
        print(f"[ERROR] Manifest file not found: {manifest_path}", file=sys.stderr)
        return 2

    scanner = SupplyChainScanner(settings)
    project = args.project or manifest_path.parent.name
    try:
        record = scanner.scan_content(
            project_name=project,
            filename=manifest_path.name,
            content=manifest_path.read_text(encoding="utf-8"),
            use_live_osv=args.live_osv,
            persist=not args.no_save,
        )
    except ManifestParseError as exc:
        print(f"[ERROR] Failed to parse manifest: {exc}", file=sys.stderr)
        return 2

    s = record.summary
    print("\n=== SupplyChainGuard Scan Report ===")
    print(f"Scan ID          : {s.scan_id}")
    print(f"Project          : {s.project_name} ({s.ecosystem.value} / {s.manifest_format})")
    print(f"Packages         : {s.total_packages} total ({s.direct_packages} direct, {s.transitive_packages} transitive)")
    print(f"Findings         : CRITICAL={s.severity_summary.critical} HIGH={s.severity_summary.high} MEDIUM={s.severity_summary.medium} LOW={s.severity_summary.low}")
    print(f"Typosquat Alerts : {s.typosquat_count}")
    print(f"Composite Risk   : {s.overall_risk_score} / 100")
    print(f"Policy Gate      : {s.policy_status.value}")
    for reason in s.policy_reasons:
        print(f"  - {reason}")
    print(f"SBOM SHA-256     : {s.sbom_sha256}")
    print(f"in-toto DSSE     : {'VERIFIED' if s.attestation_verified else 'FAILED'} (key={settings.signer_key_id})")
    print(f"Cloud Sync       : {s.cloud_sync.provider} -> {s.cloud_sync.location}")

    if record.findings:
        print("\nTop Findings:")
        for f in record.findings[:10]:
            path_str = " -> ".join(f.dependency_path)
            print(
                f"  [{f.severity.value:8s}] {f.advisory_id} | {f.package_name}@{f.installed_version} "
                f"(CVSS {f.cvss_score}, Risk {f.composite_risk_score}) | Path: {path_str}"
            )
            print(f"             Fix: {f.remediation_command}")

    if args.out_sbom:
        Path(args.out_sbom).write_text(json.dumps(record.sbom, indent=2), encoding="utf-8")
        print(f"\nSaved CycloneDX SBOM -> {args.out_sbom}")

    if args.out_attestation:
        Path(args.out_attestation).write_text(
            json.dumps(record.attestation_envelope, indent=2), encoding="utf-8"
        )
        print(f"Saved in-toto DSSE   -> {args.out_attestation}")

    if args.fail_on_policy and s.policy_status == PolicyStatus.FAIL:
        return 1
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    settings = load_settings()
    scanner = SupplyChainScanner(settings)
    env_path = Path(args.attestation)
    if not env_path.is_file():
        print(f"[ERROR] Attestation file not found: {env_path}", file=sys.stderr)
        return 2
    try:
        envelope = json.loads(env_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"[ERROR] Attestation file is not valid JSON: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"[ERROR] Cannot read attestation file: {exc}", file=sys.stderr)
        return 2
    sbom = None
    if args.sbom:
        sbom_path = Path(args.sbom)
        if not sbom_path.is_file():
            print(f"[ERROR] SBOM file not found: {sbom_path}", file=sys.stderr)
            return 2
        try:
            sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            print(f"[ERROR] SBOM file is not valid JSON: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"[ERROR] Cannot read SBOM file: {exc}", file=sys.stderr)
            return 2

    res = scanner.attestation.verify_attestation(envelope=envelope, sbom=sbom)
    print(json.dumps(res.model_dump(), indent=2))
    return 0 if res.valid else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    settings = load_settings()
    uvicorn.run(
        "supplychainguard.api:app",
        host=args.host or settings.host,
        port=args.port or settings.port,
        reload=args.reload,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="supplychainguard",
        description="SupplyChainGuard: SBOM Generator, Dependency CVE Mapper & in-toto DSSE Attestor",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a dependency manifest and generate signed SBOM")
    p_scan.add_argument("manifest", help="Path to requirements.txt, package.json, package-lock.json, or poetry.lock")
    p_scan.add_argument("-p", "--project", help="Logical project name")
    p_scan.add_argument("--live-osv", action="store_true", help="Also query live OSV.dev API")
    p_scan.add_argument("--out-sbom", help="Write CycloneDX 1.5 JSON SBOM to path")
    p_scan.add_argument("--out-attestation", help="Write DSSE in-toto attestation JSON to path")
    p_scan.add_argument("--no-save", action="store_true", help="Do not persist scan to SQLite/cloud")
    p_scan.add_argument("--fail-on-policy", action="store_true", help="Exit code 1 if policy gate fails")
    p_scan.set_defaults(func=_cmd_scan)

    p_verify = sub.add_parser("verify", help="Verify an in-toto DSSE attestation against an SBOM")
    p_verify.add_argument("attestation", help="Path to .intoto.json DSSE envelope")
    p_verify.add_argument("--sbom", help="Optional path to CycloneDX .cdx.json SBOM to check subject digest")
    p_verify.set_defaults(func=_cmd_verify)

    p_serve = sub.add_parser("serve", help="Run the FastAPI backend and Web UI dashboard")
    p_serve.add_argument("--host", help="Bind host (default from SCG_HOST)")
    p_serve.add_argument("--port", type=int, help="Bind port (default from SCG_PORT)")
    p_serve.add_argument("--reload", action="store_true", help="Enable hot reload for development")
    p_serve.set_defaults(func=_cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
