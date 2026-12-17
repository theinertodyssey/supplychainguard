"""Unit tests for multi-ecosystem manifest parsing, dependency graphs, and typosquat heuristics."""

import json
import pytest

from supplychainguard.models import Ecosystem
from supplychainguard.parsers import ManifestParseError, check_typosquat, parse_manifest


def test_parse_requirements_txt_direct_and_transitive():
    content = """
    # Sample app
    flask==2.2.2
    requests>=2.28.1
    """
    eco, fmt, nodes = parse_manifest("requirements.txt", content)
    assert eco == Ecosystem.PYPI
    assert fmt == "requirements.txt"
    by_name = {n.name: n for n in nodes}
    assert by_name["flask"].direct is True
    assert by_name["flask"].version == "2.2.2"
    assert by_name["urllib3"].direct is False
    assert "requests" in by_name["urllib3"].parents


def test_parse_package_lock_v3_nested_graph():
    lock = {
        "name": "demo-ui",
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"express": "^4.18.2"}},
            "node_modules/express": {"version": "4.18.2", "license": "MIT"},
            "node_modules/express/node_modules/qs": {"version": "6.5.2", "license": "BSD-3-Clause"},
        },
    }
    eco, fmt, nodes = parse_manifest("package-lock.json", json.dumps(lock))
    assert eco == Ecosystem.NPM
    assert fmt == "package-lock.json"
    by_name = {n.name: n for n in nodes}
    assert by_name["express"].direct is True
    assert by_name["qs"].direct is False
    assert by_name["qs"].depth == 2
    assert "express" in by_name["qs"].parents


def test_typosquat_detection():
    suspect, reason = check_typosquat("reqeusts", Ecosystem.PYPI)
    assert suspect is True
    assert "requests" in (reason or "")

    clean, _ = check_typosquat("requests", Ecosystem.PYPI)
    assert clean is False


def test_malformed_manifest_raises():
    with pytest.raises(ManifestParseError):
        parse_manifest("requirements.txt", "   \n  # only comments\n")

    with pytest.raises(ManifestParseError):
        parse_manifest("package.json", "{not valid json")


def test_editable_installs_and_url_lines_are_skipped():
    """Editable installs (-e) and URL/VCS lines must not raise ManifestParseError (M-2)."""
    content = (
        "-e git+https://github.com/example/mypkg.git#egg=mypkg\n"
        "https://example.com/pkg.whl\n"
        "git+https://github.com/example/other.git\n"
        "--index-url https://pypi.org/simple\n"
        "requests==2.31.0\n"
    )
    eco, fmt, nodes = parse_manifest("requirements.txt", content)
    names = {n.name for n in nodes}
    assert "requests" in names
    # None of the skipped lines should appear as packages
    assert "mypkg" not in names


def test_json_heuristic_operator_precedence(tmp_path):
    """package.json with a 'packages' key must not be mis-classified as package-lock (L-4)."""
    pkg_json = {
        "name": "my-app",
        "packages": {"lodash": "^4.17.21"},  # unusual but valid custom field
        "dependencies": {"express": "^4.18.0"},
    }
    # The heuristic must not treat this as a lockfile just because "packages" is present
    # when the values are strings (not lockfile-style objects)
    # This exercises the parenthesized isinstance guard
    eco, fmt, nodes = parse_manifest("package.json", json.dumps(pkg_json))
    assert eco == Ecosystem.NPM
    names = {n.name for n in nodes}
    assert "express" in names
