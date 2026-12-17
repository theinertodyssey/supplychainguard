"""Standards-compliant CycloneDX 1.5 SBOM generator and canonical digest helpers."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

# UUID namespace for deterministic SBOM serial numbers derived from scan content.
# Using a fixed private namespace (UUID v5) means the same inputs always produce
# the same serialNumber, enabling reproducible builds and audit-trail comparisons.
_SCG_UUID_NAMESPACE = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")  # DNS namespace

from supplychainguard import __version__
from supplychainguard.models import DependencyNode, VulnerabilityFinding


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON encoding used for stable SHA-256 SBOM digests."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate_cyclonedx_sbom(
    project_name: str,
    manifest_format: str,
    nodes: list[DependencyNode],
    findings: list[VulnerabilityFinding],
    created_at: str | None = None,
    scan_id: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Generate a CycloneDX 1.5 JSON SBOM document and its canonical SHA-256 digest."""
    timestamp = created_at or datetime.now(timezone.utc).isoformat()
    root_ref = f"pkg:generic/{project_name.lower().replace(' ', '-')}@1.0.0"

    # Derive the serialNumber deterministically from (project_name, timestamp, scan_id)
    # so that re-generating an SBOM from stored inputs always yields the same UUID.
    # uuid.uuid4() was previously used, making every generation unique and breaking
    # reproducible build comparisons. UUIDv5 (name-based SHA-1) is content-addressed.
    serial_key = f"{project_name}|{timestamp}|{scan_id or ''}"
    serial_number = str(uuid.uuid5(_SCG_UUID_NAMESPACE, serial_key))

    components: list[dict[str, Any]] = []
    dep_map: dict[str, set[str]] = {root_ref: set()}

    node_by_name = {n.name: n for n in nodes}

    for node in nodes:
        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": node.purl,
            "name": node.name,
            "version": node.version,
            "purl": node.purl,
            "scope": "required",
            "properties": [
                {"name": "supplychainguard:direct", "value": str(node.direct).lower()},
                {"name": "supplychainguard:depth", "value": str(node.depth)},
                {"name": "supplychainguard:license_risk", "value": node.license_risk},
                {"name": "supplychainguard:typosquat_suspect", "value": str(node.typosquat_suspect).lower()},
            ],
        }
        if node.license_id and node.license_id != "UNKNOWN":
            comp["licenses"] = [{"license": {"id": node.license_id}}]
        components.append(comp)

        dep_map.setdefault(node.purl, set())
        if node.direct or "root" in node.parents:
            dep_map[root_ref].add(node.purl)
        for parent_name in node.parents:
            if parent_name == "root":
                continue
            parent_node = node_by_name.get(parent_name)
            if parent_node:
                dep_map.setdefault(parent_node.purl, set()).add(node.purl)

    dependencies = [
        {"ref": ref, "dependsOn": sorted(children)}
        for ref, children in dep_map.items()
    ]

    vulns: list[dict[str, Any]] = []
    for f in findings:
        vulns.append(
            {
                "id": f.advisory_id,
                "source": {"name": f.source},
                "ratings": [
                    {
                        "score": f.cvss_score,
                        "severity": f.severity.value.lower(),
                        "method": "CVSSv31",
                        "vector": f.cvss_vector,
                    }
                ],
                "cwes": [
                    int(c.replace("CWE-", ""))
                    for c in f.cwe_ids
                    if c.startswith("CWE-") and c.replace("CWE-", "").isdigit()
                ],
                "description": f.summary,
                "recommendation": f.remediation_command,
                "affects": [{"ref": f.purl}],
            }
        )

    sbom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial_number}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "SupplyChainGuard",
                        "version": __version__,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": project_name,
                "version": "1.0.0",
                "properties": [
                    {"name": "supplychainguard:manifest_format", "value": manifest_format}
                ],
            },
        },
        "components": components,
        "dependencies": dependencies,
        "vulnerabilities": vulns,
    }

    sbom_digest = sha256_hex(canonical_json_bytes(sbom))
    return sbom, sbom_digest
