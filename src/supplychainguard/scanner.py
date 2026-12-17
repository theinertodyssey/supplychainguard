"""End-to-end scan pipeline orchestrator shared across API, CLI, and simulator."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from supplychainguard.advisory import AdvisoryEngine
from supplychainguard.attestation import AttestationEngine
from supplychainguard.cloud_sync import CloudSyncClient
from supplychainguard.config import Settings
from supplychainguard.models import CloudSyncStatus, ScanRecord, ScanSummary
from supplychainguard.parsers import parse_manifest
from supplychainguard.risk_engine import score_and_evaluate
from supplychainguard.sbom import generate_cyclonedx_sbom, sha256_hex
from supplychainguard.storage import ScanStore


class SupplyChainScanner:
    """Coordinates parsing, CVE matching, scoring, SBOM export, DSSE signing, and cloud sync."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.advisories = AdvisoryEngine(
            advisory_db_path=settings.advisory_db_path,
            enable_live_osv=settings.enable_live_osv,
            timeout=settings.osv_timeout_seconds,
        )
        self.attestation = AttestationEngine(
            key_dir=settings.key_dir,
            key_id=settings.signer_key_id,
            builder_id=settings.builder_id,
        )
        self.cloud = CloudSyncClient(settings)
        self.store = ScanStore(settings.db_path)

    def scan_content(
        self,
        project_name: str,
        filename: str,
        content: str,
        use_live_osv: bool = False,
        persist: bool = True,
    ) -> ScanRecord:
        """Execute full SBOM, risk scoring, and in-toto DSSE attestation pipeline."""
        scan_id = f"scan-{uuid.uuid4().hex[:12]}"
        created_at = datetime.now(timezone.utc).isoformat()
        manifest_sha256 = sha256_hex(content.encode("utf-8"))

        ecosystem, manifest_format, nodes = parse_manifest(filename, content)
        self.advisories.enrich_licenses(nodes)
        raw_matches = self.advisories.match_vulnerabilities(nodes, use_live_osv=use_live_osv)

        nodes, findings, sev_summary, overall_risk, policy_status, policy_reasons = (
            score_and_evaluate(nodes, raw_matches, self.settings.policy)
        )

        sbom, sbom_sha256 = generate_cyclonedx_sbom(
            project_name=project_name,
            manifest_format=manifest_format,
            nodes=nodes,
            findings=findings,
            created_at=created_at,
            scan_id=scan_id,
        )

        direct_count = sum(1 for n in nodes if n.direct)
        transitive_count = len(nodes) - direct_count
        typosquat_count = sum(1 for n in nodes if n.typosquat_suspect)
        copyleft_count = sum(1 for n in nodes if n.license_risk == "HIGH")

        envelope, statement = self.attestation.create_attestation(
            scan_id=scan_id,
            project_name=project_name,
            manifest_filename=filename,
            manifest_sha256=manifest_sha256,
            sbom_sha256=sbom_sha256,
            policy_status=policy_status,
            overall_risk_score=overall_risk,
            severity_summary=sev_summary,
            total_packages=len(nodes),
            direct_packages=direct_count,
            transitive_packages=transitive_count,
            created_at=created_at,
        )

        verification = self.attestation.verify_attestation(
            envelope=envelope,
            sbom=sbom,
            expected_manifest_sha256=manifest_sha256,
        )

        cloud_bundle = {
            "scan_id": scan_id,
            "project_name": project_name,
            "created_at": created_at,
            "policy_status": policy_status.value,
            "overall_risk_score": overall_risk,
            "sbom": sbom,
            "attestation_envelope": envelope,
        }
        if persist:
            cloud_status = self.cloud.sync_bundle(scan_id, cloud_bundle)
        else:
            cloud_status = CloudSyncStatus(
                provider="ephemeral",
                synced=False,
                details="Dry-run scan; cloud/local archive skipped.",
            )

        summary = ScanSummary(
            scan_id=scan_id,
            project_name=project_name,
            filename=filename,
            manifest_format=manifest_format,
            ecosystem=ecosystem,
            created_at=created_at,
            manifest_sha256=manifest_sha256,
            sbom_sha256=sbom_sha256,
            total_packages=len(nodes),
            direct_packages=direct_count,
            transitive_packages=transitive_count,
            overall_risk_score=overall_risk,
            policy_status=policy_status,
            policy_reasons=policy_reasons,
            severity_summary=sev_summary,
            typosquat_count=typosquat_count,
            copyleft_count=copyleft_count,
            attestation_verified=verification.valid,
            cloud_sync=cloud_status,
        )

        record = ScanRecord(
            summary=summary,
            dependencies=nodes,
            findings=findings,
            sbom=sbom,
            attestation_envelope=envelope,
            attestation_statement=statement,
            attestation_verification=verification,
        )

        if persist:
            self.store.save_scan(record)

        return record
