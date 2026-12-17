"""Pydantic domain models for dependencies, CVEs, SBOM, in-toto DSSE attestations, and scans."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field


class Ecosystem(str, Enum):
    PYPI = "PyPI"
    NPM = "npm"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class PolicyStatus(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"


class DependencyNode(BaseModel):
    """Represents a resolved direct or transitive software package."""

    name: str
    version: str
    ecosystem: Ecosystem
    purl: str
    direct: bool = True
    depth: int = Field(default=1, ge=1)
    parents: list[str] = Field(default_factory=list)
    license_id: str = "UNKNOWN"
    license_risk: str = "LOW"  # LOW | MEDIUM | HIGH
    typosquat_suspect: bool = False
    typosquat_reason: str | None = None
    package_risk_score: float = Field(default=0.0, ge=0.0, le=100.0)


class VulnerabilityFinding(BaseModel):
    """Enriched CVE/OSV finding mapped to dependency lineage, CWE, MITRE, and remediation."""

    finding_id: str
    advisory_id: str
    aliases: list[str] = Field(default_factory=list)
    package_name: str
    installed_version: str
    ecosystem: Ecosystem
    purl: str
    severity: Severity
    cvss_score: float = Field(ge=0.0, le=10.0)
    cvss_vector: str = ""
    cwe_ids: list[str] = Field(default_factory=list)
    mitre_technique: str = "T1195.001 - Compromise Software Dependencies"
    summary: str
    description: str = ""
    affected_range: str = ""
    fixed_version: str | None = None
    remediation_command: str = ""
    direct_dependency: bool = True
    depth: int = 1
    dependency_path: list[str] = Field(default_factory=list)
    kev_listed: bool = False
    composite_risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    source: str = "offline-osv"


class SeveritySummary(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    total: int = 0


class CloudSyncStatus(BaseModel):
    provider: str = "local-mirror"
    synced: bool = True
    location: str = ""
    synced_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    details: str = ""


class AttestationVerificationResult(BaseModel):
    valid: bool
    signature_valid: bool
    subject_digest_match: bool
    key_id: str = ""
    key_fingerprint_sha256: str = ""
    payload_type: str = ""
    statement_type: str = ""
    predicate_type: str = ""
    subjects_checked: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    verified_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ScanSummary(BaseModel):
    scan_id: str
    project_name: str
    filename: str
    manifest_format: str
    ecosystem: Ecosystem
    created_at: str
    manifest_sha256: str
    sbom_sha256: str
    total_packages: int
    direct_packages: int
    transitive_packages: int
    overall_risk_score: float
    policy_status: PolicyStatus
    policy_reasons: list[str] = Field(default_factory=list)
    severity_summary: SeveritySummary
    typosquat_count: int = 0
    copyleft_count: int = 0
    attestation_verified: bool = True
    cloud_sync: CloudSyncStatus


class ScanRecord(BaseModel):
    """Complete persisted scan artifact including graph, findings, CycloneDX SBOM, and in-toto DSSE."""

    summary: ScanSummary
    dependencies: list[DependencyNode]
    findings: list[VulnerabilityFinding]
    sbom: dict[str, Any]
    attestation_envelope: dict[str, Any]
    attestation_statement: dict[str, Any]
    attestation_verification: AttestationVerificationResult


class ScanRequest(BaseModel):
    project_name: str = Field(..., min_length=1, max_length=120)
    filename: str = Field(..., min_length=1, max_length=120)
    content: str = Field(..., min_length=1, max_length=2_000_000)
    use_live_osv: bool = False


class VerifyAttestationRequest(BaseModel):
    envelope: dict[str, Any]
    sbom: dict[str, Any] | None = None
    manifest_sha256: str | None = None
