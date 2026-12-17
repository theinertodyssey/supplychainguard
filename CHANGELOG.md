# Changelog

## [1.0.0] - 2026-12-17
### Added
- Multi-ecosystem dependency graph parser (`requirements.txt`, `package.json`, `package-lock.json` v1/v2/v3, `poetry.lock`).
- Levenshtein typosquatting detector (`T1195.002`) and SPDX license compliance analyzer.
- Hybrid CVE/GHSA intelligence engine combining offline OSV dataset (`data/advisories/offline_osv_db.json`) and optional live `api.osv.dev` batch queries.
- Composite risk scoring engine and configurable CI/CD policy gate (`PASS` / `WARN` / `FAIL`).
- Standards-compliant **CycloneDX 1.5** JSON SBOM exporter.
- **in-toto Statement v1 + DSSEv1 Ed25519** cryptographic attestation signer, verifier, and live SBOM tamper-detection demo.
- **IBM Cloud** integration adapter (IBM Cloudant & IBM Cloud Object Storage) with offline-safe local mirror fallback.
- Dark AppSec Web UI dashboard, CLI (`supplychainguard`), one-command simulator, Docker configs, CI workflow, and pytest suite.
