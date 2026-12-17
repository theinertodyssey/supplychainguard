"""Multi-ecosystem manifest and lockfile parsers with transitive graph & typosquat detection."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from supplychainguard.models import DependencyNode, Ecosystem

# Canonical high-value packages used for Levenshtein-based typosquatting heuristics
POPULAR_PYPI_PACKAGES = {
    "requests", "flask", "django", "fastapi", "urllib3", "cryptography",
    "pyjwt", "pyyaml", "jinja2", "numpy", "pandas", "pillow", "sqlalchemy",
    "pydantic", "uvicorn", "boto3", "certifi", "werkzeug", "setuptools", "scipy",
}

POPULAR_NPM_PACKAGES = {
    "express", "lodash", "axios", "react", "next", "jsonwebtoken", "minimist",
    "chalk", "semver", "debug", "commander", "moment", "underscore", "qs",
    "dotenv", "webpack", "eslint", "typescript", "uuid", "tar",
}

# Known Python transitive relationships for standard requirements.txt files when no lockfile exists
KNOWN_PYPI_TRANSITIVES: dict[str, list[tuple[str, str]]] = {
    "requests": [("urllib3", "1.26.5"), ("certifi", "2023.7.22"), ("idna", "3.4"), ("charset-normalizer", "3.3.2")],
    "flask": [("werkzeug", "2.2.2"), ("jinja2", "3.1.2"), ("itsdangerous", "2.1.2"), ("click", "8.1.7")],
    "fastapi": [("starlette", "0.27.0"), ("pydantic", "2.4.2"), ("anyio", "3.7.1")],
    "django": [("sqlparse", "0.4.3"), ("asgiref", "3.7.2")],
    "boto3": [("botocore", "1.31.64"), ("jmespath", "1.0.1"), ("urllib3", "1.26.5")],
    "ibm-cos-sdk": [("ibm-cos-sdk-core", "2.13.4"), ("requests", "2.31.0"), ("urllib3", "1.26.18")],
}

REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]+\])?\s*(?:(===|==|~=|>=|<=|>|<)\s*([^\s;#]+))?"
)


class ManifestParseError(ValueError):
    """Raised when an uploaded manifest is malformed or unsupported."""


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def check_typosquat(name: str, ecosystem: Ecosystem) -> tuple[bool, str | None]:
    """Flag package names that are 1-2 edits away from popular packages (T1195.002)."""
    normalized = name.lower().replace("_", "-")
    popular = POPULAR_PYPI_PACKAGES if ecosystem == Ecosystem.PYPI else POPULAR_NPM_PACKAGES
    if normalized in popular:
        return False, None
    for target in sorted(popular):
        dist = _levenshtein(normalized, target)
        # Length > 4 avoids noisy short-name collisions
        if dist == 1 or (dist == 2 and len(target) >= 7):
            return True, f"Edit distance {dist} from popular package '{target}'"
    return False, None


def make_purl(ecosystem: Ecosystem, name: str, version: str) -> str:
    clean_ver = version.lstrip("v^~>=<! ") or "0.0.0"
    if ecosystem == Ecosystem.PYPI:
        return f"pkg:pypi/{name.lower()}@{clean_ver}"
    return f"pkg:npm/{name.lower()}@{clean_ver}"


def _clean_version(raw: str | None) -> str:
    if not raw:
        return "0.0.0"
    cleaned = raw.strip().lstrip("^~>=<!=v ")
    # Take first version if range like "1.2.3 || 2.0.0" or ">=1.0,<2.0"
    cleaned = re.split(r"[\s,|]+", cleaned)[0]
    return cleaned or "0.0.0"


def parse_manifest(filename: str, content: str) -> tuple[Ecosystem, str, list[DependencyNode]]:
    """Parse supported Python or Node.js dependency manifests into a dependency graph."""
    if not content or not content.strip():
        raise ManifestParseError("Manifest content is empty.")

    lower_name = Path(filename).name.lower()

    if lower_name.endswith("package-lock.json") or '"lockfileVersion"' in content:
        return Ecosystem.NPM, "package-lock.json", _parse_package_lock(content)
    if lower_name.endswith("package.json"):
        return Ecosystem.NPM, "package.json", _parse_package_json(content)
    if lower_name.endswith("poetry.lock") or "[[package]]" in content:
        return Ecosystem.PYPI, "poetry.lock", _parse_poetry_lock(content)
    if lower_name.endswith(".txt") or "requirements" in lower_name:
        return Ecosystem.PYPI, "requirements.txt", _parse_requirements_txt(content)

    # Heuristic fallback if filename is generic
    stripped = content.lstrip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(content)
            # Explicit parentheses fix an operator-precedence bug: `and` binds
            # tighter than `or`, so without parens the isinstance() guard only
            # applied to the `"dependencies" in obj` branch, not the full condition.
            if (
                "lockfileVersion" in obj
                or "packages" in obj
                or (
                    "dependencies" in obj
                    and isinstance(next(iter(obj.get("dependencies", {}).values()), None), dict)
                )
            ):
                return Ecosystem.NPM, "package-lock.json", _parse_package_lock(content)
            return Ecosystem.NPM, "package.json", _parse_package_json(content)
        except json.JSONDecodeError as exc:
            raise ManifestParseError(f"Invalid JSON manifest: {exc}") from exc

    return Ecosystem.PYPI, "requirements.txt", _parse_requirements_txt(content)


def _parse_requirements_txt(content: str) -> list[DependencyNode]:
    nodes: dict[str, DependencyNode] = {}
    direct_names: list[tuple[str, str]] = []

    for line_no, raw_line in enumerate(content.splitlines(), 1):
        line = raw_line.strip()
        # Skip blank lines, comments, recursive includes (-r/-c), long options (--),
        # and editable installs (-e git+https://...) which are valid pip syntax but
        # reference external VCS sources rather than a versioned package registry entry.
        if (
            not line
            or line.startswith("#")
            or line.startswith("-r")
            or line.startswith("-c")
            or line.startswith("--")
            or line.startswith("-e ")
            or line.startswith("git+")
            or line.startswith("http://")
            or line.startswith("https://")
        ):
            continue
        # Strip inline comment
        line_no_comment = line.split("#", 1)[0].strip()
        if not line_no_comment:
            continue
        match = REQ_LINE_RE.match(line_no_comment)
        if not match:
            raise ManifestParseError(f"Invalid requirement syntax at line {line_no}: {raw_line}")
        pkg_name = match.group(1).lower()
        ver = _clean_version(match.group(3))
        suspect, reason = check_typosquat(pkg_name, Ecosystem.PYPI)
        nodes[pkg_name] = DependencyNode(
            name=pkg_name,
            version=ver,
            ecosystem=Ecosystem.PYPI,
            purl=make_purl(Ecosystem.PYPI, pkg_name, ver),
            direct=True,
            depth=1,
            parents=["root"],
            typosquat_suspect=suspect,
            typosquat_reason=reason,
        )
        direct_names.append((pkg_name, ver))

    if not nodes:
        raise ManifestParseError("No dependencies found in requirements.txt.")

    # Infer well-known transitive edges if not explicitly pinned in requirements.txt
    for parent_name, _ in direct_names:
        for trans_name, trans_ver in KNOWN_PYPI_TRANSITIVES.get(parent_name, []):
            if trans_name in nodes:
                if parent_name not in nodes[trans_name].parents and not nodes[trans_name].direct:
                    nodes[trans_name].parents.append(parent_name)
                continue
            suspect, reason = check_typosquat(trans_name, Ecosystem.PYPI)
            nodes[trans_name] = DependencyNode(
                name=trans_name,
                version=trans_ver,
                ecosystem=Ecosystem.PYPI,
                purl=make_purl(Ecosystem.PYPI, trans_name, trans_ver),
                direct=False,
                depth=2,
                parents=[parent_name],
                typosquat_suspect=suspect,
                typosquat_reason=reason,
            )

    return list(nodes.values())


def _parse_package_json(content: str) -> list[DependencyNode]:
    try:
        data: dict[str, Any] = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ManifestParseError(f"Malformed package.json: {exc}") from exc

    if not isinstance(data, dict):
        raise ManifestParseError("package.json root must be a JSON object.")

    nodes: list[DependencyNode] = []
    seen: set[str] = set()
    for section in ("dependencies", "devDependencies"):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            raise ManifestParseError(f"'{section}' in package.json must be an object.")
        for raw_name, raw_ver in deps.items():
            name = str(raw_name).lower()
            if name in seen:
                continue
            seen.add(name)
            ver = _clean_version(str(raw_ver))
            suspect, reason = check_typosquat(name, Ecosystem.NPM)
            nodes.append(
                DependencyNode(
                    name=name,
                    version=ver,
                    ecosystem=Ecosystem.NPM,
                    purl=make_purl(Ecosystem.NPM, name, ver),
                    direct=True,
                    depth=1,
                    parents=["root"],
                    typosquat_suspect=suspect,
                    typosquat_reason=reason,
                )
            )

    if not nodes:
        raise ManifestParseError("No dependencies found in package.json.")
    return nodes


def _parse_package_lock(content: str) -> list[DependencyNode]:
    try:
        data: dict[str, Any] = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ManifestParseError(f"Malformed package-lock.json: {exc}") from exc

    if not isinstance(data, dict):
        raise ManifestParseError("package-lock.json root must be a JSON object.")

    nodes: dict[str, DependencyNode] = {}
    packages = data.get("packages")

    # Lockfile v2 / v3 format ("packages": {"": {...}, "node_modules/foo": {...}})
    if isinstance(packages, dict) and packages:
        root_meta = packages.get("", {})
        direct_deps = set((root_meta.get("dependencies") or {}).keys()) | set(
            (root_meta.get("devDependencies") or {}).keys()
        )
        direct_deps = {d.lower() for d in direct_deps}

        for pkg_path, meta in packages.items():
            if pkg_path == "" or not isinstance(meta, dict):
                continue
            # e.g. "node_modules/express/node_modules/qs" -> segments ["express", "qs"]
            parts = [p for p in pkg_path.split("node_modules/") if p]
            if not parts:
                continue
            name = parts[-1].rstrip("/").lower()
            ver = _clean_version(str(meta.get("version", "0.0.0")))
            depth = len(parts)
            is_direct = name in direct_deps and depth == 1
            parents = ["root"] if is_direct else ([parts[-2].rstrip("/").lower()] if len(parts) >= 2 else ["root"])
            license_id = str(meta.get("license") or "UNKNOWN")
            key = f"{name}@{ver}"
            suspect, reason = check_typosquat(name, Ecosystem.NPM)

            if key in nodes:
                for p in parents:
                    if p not in nodes[key].parents:
                        nodes[key].parents.append(p)
                continue

            nodes[key] = DependencyNode(
                name=name,
                version=ver,
                ecosystem=Ecosystem.NPM,
                purl=make_purl(Ecosystem.NPM, name, ver),
                direct=is_direct,
                depth=depth,
                parents=parents,
                license_id=license_id,
                typosquat_suspect=suspect,
                typosquat_reason=reason,
            )

        # Link parent -> child dependencies declared in package entries when flat-hoisted
        pkg_by_name = {n.name: n for n in nodes.values()}
        for pkg_path, meta in packages.items():
            if pkg_path == "" or not isinstance(meta, dict):
                continue
            parts = [p for p in pkg_path.split("node_modules/") if p]
            if not parts:
                continue
            parent_name = parts[-1].rstrip("/").lower()
            for child_name in (meta.get("dependencies") or {}).keys():
                child_l = child_name.lower()
                child_node = pkg_by_name.get(child_l)
                if child_node and not child_node.direct:
                    if parent_name not in child_node.parents:
                        child_node.parents.append(parent_name)
                    if child_node.depth <= 1:
                        child_node.depth = 2

    # Lockfile v1 fallback ("dependencies": {"pkg": {"version": "...", "dependencies": {...}}})
    elif isinstance(data.get("dependencies"), dict):
        def _walk_v1(dep_map: dict[str, Any], depth: int, parent: str) -> None:
            for raw_name, meta in dep_map.items():
                if not isinstance(meta, dict):
                    continue
                name = raw_name.lower()
                ver = _clean_version(str(meta.get("version", "0.0.0")))
                key = f"{name}@{ver}"
                suspect, reason = check_typosquat(name, Ecosystem.NPM)
                if key not in nodes:
                    nodes[key] = DependencyNode(
                        name=name,
                        version=ver,
                        ecosystem=Ecosystem.NPM,
                        purl=make_purl(Ecosystem.NPM, name, ver),
                        direct=(depth == 1),
                        depth=depth,
                        parents=[parent],
                        typosquat_suspect=suspect,
                        typosquat_reason=reason,
                    )
                elif parent not in nodes[key].parents:
                    nodes[key].parents.append(parent)
                if isinstance(meta.get("dependencies"), dict):
                    _walk_v1(meta["dependencies"], depth + 1, name)

        _walk_v1(data["dependencies"], 1, "root")

    if not nodes:
        raise ManifestParseError("No dependencies parsed from package-lock.json.")
    return list(nodes.values())


def _parse_poetry_lock(content: str) -> list[DependencyNode]:
    blocks = content.split("[[package]]")
    raw_pkgs: list[dict[str, Any]] = []
    for block in blocks[1:]:
        name_m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', block)
        ver_m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', block)
        cat_m = re.search(r'(?m)^category\s*=\s*"([^"]+)"', block)
        if not name_m or not ver_m:
            continue
        deps_section = re.search(r"\[package\.dependencies\]\s*([\s\S]*?)(?:\n\[|\Z)", block)
        children: list[str] = []
        if deps_section:
            for line in deps_section.group(1).splitlines():
                if "=" in line and not line.strip().startswith("#"):
                    children.append(line.split("=", 1)[0].strip().lower())
        raw_pkgs.append(
            {
                "name": name_m.group(1).lower(),
                "version": _clean_version(ver_m.group(1)),
                "category": cat_m.group(1) if cat_m else "main",
                "children": children,
            }
        )

    if not raw_pkgs:
        raise ManifestParseError("No [[package]] entries found in poetry.lock.")

    all_children = {c for p in raw_pkgs for c in p["children"]}
    nodes: dict[str, DependencyNode] = {}
    for p in raw_pkgs:
        name = p["name"]
        is_direct = name not in all_children
        suspect, reason = check_typosquat(name, Ecosystem.PYPI)
        nodes[name] = DependencyNode(
            name=name,
            version=p["version"],
            ecosystem=Ecosystem.PYPI,
            purl=make_purl(Ecosystem.PYPI, name, p["version"]),
            direct=is_direct,
            depth=1 if is_direct else 2,
            parents=["root"] if is_direct else [],
            typosquat_suspect=suspect,
            typosquat_reason=reason,
        )

    for p in raw_pkgs:
        for child in p["children"]:
            if child in nodes and p["name"] not in nodes[child].parents:
                nodes[child].parents.append(p["name"])

    return list(nodes.values())
