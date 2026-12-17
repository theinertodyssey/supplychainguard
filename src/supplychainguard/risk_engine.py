"""Composite supply-chain risk scoring, remediation planner, and CI/CD policy gate."""

from __future__ import annotations

from typing import Any

from supplychainguard.advisory import severity_from_cvss
from supplychainguard.config import PolicyThresholds
from supplychainguard.models import (
    DependencyNode,
    Ecosystem,
    PolicyStatus,
    Severity,
    SeveritySummary,
    VulnerabilityFinding,
)


def build_dependency_path(node: DependencyNode, all_nodes: dict[str, DependencyNode]) -> list[str]:
    """Reconstruct a readable lineage path from 'root' down to the vulnerable package."""
    if node.direct:
        return ["root", f"{node.name}@{node.version}"]
    visited = {node.name}
    chain = [f"{node.name}@{node.version}"]
    curr_parents = list(node.parents)
    while curr_parents:
        parent = curr_parents[0]
        if parent == "root":
            break
        if parent in visited:
            break
        visited.add(parent)
        p_node = all_nodes.get(parent)
        if p_node:
            chain.append(f"{p_node.name}@{p_node.version}")
            if p_node.direct:
                break
            curr_parents = list(p_node.parents)
        else:
            chain.append(parent)
            break
    chain.append("root")
    chain.reverse()
    return chain


def build_remediation_command(ecosystem: Ecosystem, pkg_name: str, fixed_version: str | None) -> str:
    if ecosystem == Ecosystem.PYPI:
        if fixed_version:
            return f"pip install --upgrade \"{pkg_name}>={fixed_version}\""
        return f"pip install --upgrade {pkg_name}  # verify latest non-vulnerable release"
    if fixed_version:
        return f"npm install {pkg_name}@^{fixed_version}"
    return f"npm audit fix --package-lock-only  # review {pkg_name}"


def compute_finding_risk(
    cvss: float, direct: bool, depth: int, kev_listed: bool, typosquat: bool
) -> float:
    """Compute 0-100 risk score weighing CVSS, exploitability (KEV), and graph exposure."""
    base = cvss * 8.0  # max 80
    exposure_bonus = 10.0 if direct else max(2.0, 8.0 - (depth - 1) * 2.0)
    kev_bonus = 12.0 if kev_listed else 0.0
    typo_bonus = 15.0 if typosquat else 0.0
    return round(min(100.0, base + exposure_bonus + kev_bonus + typo_bonus), 1)


def score_and_evaluate(
    nodes: list[DependencyNode],
    raw_matches: list[tuple[DependencyNode, dict[str, Any]]],
    policy: PolicyThresholds,
) -> tuple[
    list[DependencyNode],
    list[VulnerabilityFinding],
    SeveritySummary,
    float,
    PolicyStatus,
    list[str],
]:
    """Produce enriched findings, per-package scores, project score, and policy gate status."""
    node_lookup = {n.name: n for n in nodes}
    findings: list[VulnerabilityFinding] = []
    pkg_max_risk: dict[str, float] = {}

    for idx, (node, adv) in enumerate(raw_matches, 1):
        cvss = float(adv.get("cvss_score", 5.0))
        sev = severity_from_cvss(cvss)
        kev = bool(adv.get("kev_listed", False))
        fixed_ver = adv.get("fixed_version")
        dep_path = build_dependency_path(node, node_lookup)
        comp_risk = compute_finding_risk(
            cvss=cvss,
            direct=node.direct,
            depth=node.depth,
            kev_listed=kev,
            typosquat=node.typosquat_suspect,
        )
        pkg_max_risk[node.name] = max(pkg_max_risk.get(node.name, 0.0), comp_risk)

        findings.append(
            VulnerabilityFinding(
                finding_id=f"SCG-{idx:04d}",
                advisory_id=str(adv["id"]),
                aliases=list(adv.get("aliases", [])),
                package_name=node.name,
                installed_version=node.version,
                ecosystem=node.ecosystem,
                purl=node.purl,
                severity=sev,
                cvss_score=cvss,
                cvss_vector=str(adv.get("cvss_vector", "")),
                cwe_ids=list(adv.get("cwe_ids", [])),
                mitre_technique=str(
                    adv.get("mitre_technique", "T1195.001 - Compromise Software Dependencies")
                ),
                summary=str(adv.get("summary", "")),
                description=str(adv.get("description", "")),
                affected_range=str(adv.get("affected_range", "")),
                fixed_version=fixed_ver,
                remediation_command=build_remediation_command(node.ecosystem, node.name, fixed_ver),
                direct_dependency=node.direct,
                depth=node.depth,
                dependency_path=dep_path,
                kev_listed=kev,
                composite_risk_score=comp_risk,
                source=str(adv.get("source", "offline-osv")),
            )
        )

    # Assign per-node risk even if no CVE matched (typosquat / copyleft license)
    for node in nodes:
        score = pkg_max_risk.get(node.name, 0.0)
        if node.typosquat_suspect:
            score = max(score, 78.0)
        elif node.license_risk == "HIGH":
            score = max(score, 35.0)
        elif node.license_risk == "MEDIUM":
            score = max(score, 12.0)
        node.package_risk_score = round(score, 1)

    findings.sort(key=lambda f: (f.composite_risk_score, f.cvss_score), reverse=True)

    counts = {
        Severity.CRITICAL: sum(1 for f in findings if f.severity == Severity.CRITICAL),
        Severity.HIGH: sum(1 for f in findings if f.severity == Severity.HIGH),
        Severity.MEDIUM: sum(1 for f in findings if f.severity == Severity.MEDIUM),
        Severity.LOW: sum(1 for f in findings if f.severity == Severity.LOW),
    }
    sev_summary = SeveritySummary(
        critical=counts[Severity.CRITICAL],
        high=counts[Severity.HIGH],
        medium=counts[Severity.MEDIUM],
        low=counts[Severity.LOW],
        total=len(findings),
    )

    typosquat_count = sum(1 for n in nodes if n.typosquat_suspect)
    copyleft_count = sum(1 for n in nodes if n.license_risk == "HIGH")

    # Project-level composite risk score (0-100): weighted peak + breadth penalty
    if not findings and typosquat_count == 0:
        overall_risk = round(min(25.0, copyleft_count * 8.0), 1)
    else:
        peak = max([f.composite_risk_score for f in findings] + ([78.0] if typosquat_count else [0.0]))
        breadth_penalty = min(
            20.0,
            counts[Severity.CRITICAL] * 6.0
            + counts[Severity.HIGH] * 3.0
            + counts[Severity.MEDIUM] * 1.0
            + typosquat_count * 7.0,
        )
        overall_risk = round(min(100.0, peak * 0.8 + breadth_penalty), 1)

    # Policy gate evaluation
    reasons: list[str] = []
    status = PolicyStatus.PASS

    if counts[Severity.CRITICAL] > policy.max_critical:
        status = PolicyStatus.FAIL
        reasons.append(
            f"Critical CVEs ({counts[Severity.CRITICAL]}) exceed max threshold ({policy.max_critical})."
        )
    if counts[Severity.HIGH] > policy.max_high:
        status = PolicyStatus.FAIL
        reasons.append(
            f"High CVEs ({counts[Severity.HIGH]}) exceed max threshold ({policy.max_high})."
        )
    if overall_risk > policy.max_risk_score:
        status = PolicyStatus.FAIL
        reasons.append(
            f"Overall risk score ({overall_risk}) exceeds threshold ({policy.max_risk_score})."
        )
    if typosquat_count > 0:
        status = PolicyStatus.FAIL
        reasons.append(f"Detected {typosquat_count} potential typosquatted package(s).")
    if policy.fail_on_copyleft and copyleft_count > 0:
        status = PolicyStatus.FAIL
        reasons.append(f"Detected {copyleft_count} high-risk copyleft license(s).")

    if status == PolicyStatus.PASS:
        if counts[Severity.HIGH] > 0 or counts[Severity.MEDIUM] > 0 or copyleft_count > 0:
            status = PolicyStatus.WARN
            reasons.append("No blocking critical threshold breached, but medium/high or license risks require review.")
        else:
            reasons.append("All supply-chain security policy checks passed.")

    return nodes, findings, sev_summary, overall_risk, status, reasons
