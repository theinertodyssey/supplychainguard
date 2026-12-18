"""Hybrid vulnerability & license intelligence engine (Offline OSV DB + optional live OSV.dev)."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import requests
from packaging.version import InvalidVersion, Version

from supplychainguard.models import DependencyNode, Ecosystem, Severity

logger = logging.getLogger("supplychainguard.advisory")

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"


def _parse_version(raw: str) -> Version | tuple[int, ...]:
    cleaned = raw.strip().lstrip("v^~>=<! ")
    try:
        return Version(cleaned)
    except InvalidVersion:
        nums = [int(x) for x in cleaned.split(".") if x.isdigit()]
        return tuple(nums) if nums else (0,)


def _cmp_versions(a: str, b: str) -> int:
    va = _parse_version(a)
    vb = _parse_version(b)
    if type(va) is not type(vb):
        va = tuple(va.release) if isinstance(va, Version) else va
        vb = tuple(vb.release) if isinstance(vb, Version) else vb
    if va < vb:
        return -1
    if va > vb:
        return 1
    return 0


def version_in_range(version: str, spec: str) -> bool:
    """Evaluate comma-separated version constraints like '>=1.0.0,<2.3.1' or '<4.17.21'."""
    if not spec or spec.strip() == "*":
        return True
    clauses = [c.strip() for c in spec.split(",") if c.strip()]
    for clause in clauses:
        if clause.startswith(">="):
            if _cmp_versions(version, clause[2:]) < 0:
                return False
        elif clause.startswith("<="):
            if _cmp_versions(version, clause[2:]) > 0:
                return False
        elif clause.startswith("=="):
            if _cmp_versions(version, clause[2:]) != 0:
                return False
        elif clause.startswith(">"):
            if _cmp_versions(version, clause[1:]) <= 0:
                return False
        elif clause.startswith("<"):
            if _cmp_versions(version, clause[1:]) >= 0:
                return False
        else:
            if _cmp_versions(version, clause) != 0:
                return False
    return True


def severity_from_cvss(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


class AdvisoryEngine:
    """Matches parsed dependency nodes against offline advisory records and optional live OSV."""

    def __init__(self, advisory_db_path: Path, enable_live_osv: bool = False, timeout: int = 8) -> None:
        self.advisory_db_path = advisory_db_path
        self.enable_live_osv = enable_live_osv
        self.timeout = timeout
        self._db: dict[str, Any] = self._load_db()

    def _load_db(self) -> dict[str, Any]:
        if not self.advisory_db_path.is_file():
            logger.warning("Offline advisory DB missing at %s; using empty DB.", self.advisory_db_path)
            return {"licenses": {}, "advisories": []}
        try:
            return json.loads(self.advisory_db_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.error("Failed loading advisory DB: %s", exc)
            return {"licenses": {}, "advisories": []}

    def enrich_licenses(self, nodes: list[DependencyNode]) -> None:
        """Populate SPDX license metadata and license compliance risk."""
        license_map: dict[str, str] = self._db.get("licenses", {})
        copyleft_tokens = ("GPL", "AGPL", "SSPL")
        for node in nodes:
            if node.license_id == "UNKNOWN":
                key = f"{node.ecosystem.value}:{node.name}"
                node.license_id = license_map.get(key, "MIT" if node.ecosystem == Ecosystem.PYPI else "UNKNOWN")
            upper_lic = node.license_id.upper()
            if any(tok in upper_lic for tok in copyleft_tokens) and "LGPL" not in upper_lic:
                node.license_risk = "HIGH"
            elif upper_lic == "UNKNOWN" or "LGPL" in upper_lic:
                node.license_risk = "MEDIUM"
            else:
                node.license_risk = "LOW"

    def match_vulnerabilities(
        self, nodes: list[DependencyNode], use_live_osv: bool = False
    ) -> list[tuple[DependencyNode, dict[str, Any]]]:
        """Return matched (DependencyNode, advisory_dict) pairs."""
        matches: list[tuple[DependencyNode, dict[str, Any]]] = []
        seen_keys: set[tuple[str, str, str]] = set()
        advisories: list[dict[str, Any]] = self._db.get("advisories", [])

        for node in nodes:
            for adv in advisories:
                if adv.get("ecosystem") != node.ecosystem.value:
                    continue
                if adv.get("package", "").lower() != node.name.lower():
                    continue
                if version_in_range(node.version, adv.get("affected_range", "")):
                    key = (node.name, node.version, adv["id"])
                    if key not in seen_keys:
                        seen_keys.add(key)
                        adv_copy = dict(adv)
                        adv_copy.setdefault("source", "offline-osv")
                        matches.append((node, adv_copy))

        if use_live_osv or self.enable_live_osv:
            live_matches = self._query_live_osv(nodes)
            for node, adv in live_matches:
                key = (node.name, node.version, adv["id"])
                if key not in seen_keys:
                    seen_keys.add(key)
                    matches.append((node, adv))

        return matches

    def _query_live_osv(self, nodes: list[DependencyNode]) -> list[tuple[DependencyNode, dict[str, Any]]]:
        """Query OSV.dev batch endpoint safely; failures degrade gracefully to offline mode."""
        if not nodes:
            return []
        queries = [
            {
                "package": {"name": n.name, "ecosystem": n.ecosystem.value},
                "version": n.version,
            }
            for n in nodes
        ]
        try:
            resp = requests.post(OSV_BATCH_URL, json={"queries": queries}, timeout=self.timeout)
            resp.raise_for_status()
            results = resp.json().get("results", [])
        except Exception as exc:
            logger.info("Live OSV lookup skipped/unavailable (%s); using offline intelligence.", exc)
            return []

        live_matches: list[tuple[DependencyNode, dict[str, Any]]] = []
        sev_label_scores = {"CRITICAL": 9.5, "HIGH": 7.8, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 3.1}
        for node, entry in zip(nodes, results):
            for vuln in entry.get("vulns", [])[:5]:
                vuln_id = vuln.get("id", "OSV-UNKNOWN")
                cvss_score = 7.5
                cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"

                for sev_entry in vuln.get("severity", []):
                    raw_vector = str(sev_entry.get("score", ""))
                    if raw_vector.startswith("CVSS:"):
                        cvss_vector = raw_vector
                        try:
                            parsed_score = float(sev_entry.get("base_score", 0) or 0)
                            if parsed_score > 0:
                                cvss_score = parsed_score
                                break
                        except (ValueError, TypeError):
                            pass
                        # Derive conservative base score from CVSS v3 impact metrics when base_score is omitted
                        if "C:H/I:H/A:H" in raw_vector and "AV:N" in raw_vector and "PR:N" in raw_vector:
                            cvss_score = 9.8
                        elif "C:H/I:H" in raw_vector or "I:H/A:H" in raw_vector:
                            cvss_score = 8.2
                        break
                else:
                    db_sev = str((vuln.get("database_specific") or {}).get("severity", "")).upper()
                    if db_sev in sev_label_scores:
                        cvss_score = sev_label_scores[db_sev]

                live_matches.append(
                    (
                        node,
                        {
                            "id": vuln_id,
                            "aliases": vuln.get("aliases", []),
                            "package": node.name,
                            "ecosystem": node.ecosystem.value,
                            "cvss_score": cvss_score,
                            "cvss_vector": cvss_vector,
                            "cwe_ids": ["CWE-1104"],
                            "mitre_technique": "T1195.001 - Compromise Software Dependencies",
                            "summary": vuln.get("summary") or f"Live OSV advisory {vuln_id}",
                            "description": vuln.get("details", "")[:400],
                            "affected_range": f"=={node.version}",
                            "fixed_version": None,
                            "kev_listed": False,
                            "source": "live-osv.dev",
                        },
                    )
                )
        return live_matches
