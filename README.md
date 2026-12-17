# SupplyChainGuard

**Automated SBOM Generator, Transitive Dependency CVE Risk Mapper & in-toto DSSE Attestation Platform**

![Python 3.12](https://img.shields.io/badge/Python-3.12-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-REST%20%2B%20WebUI-009688)
![SBOM CycloneDX 1.5](https://img.shields.io/badge/SBOM-CycloneDX%201.5-informational)
![in-toto DSSE Ed25519](https://img.shields.io/badge/Attestation-in--toto%20DSSE%20Ed25519-success)
![License MIT](https://img.shields.io/badge/License-MIT-green)

> **30-Second Elevator Pitch:** Modern applications inherit most of their codebase from open-source dependencies, yet standard package lists hide transitive vulnerabilities, typosquatted packages, and unsigned SBOMs. **SupplyChainGuard** parses Python and Node.js manifests into dependency graphs, maps CVEs and copyleft licenses, exports CycloneDX 1.5 SBOMs, signs provenance with genuine **Ed25519 DSSE in-toto v1 attestations** to detect artifact tampering, and syncs audit bundles to **IBM Cloud**.

---

## Executive Summary & Scope

### Problem Statement
Software teams and students frequently ship applications using dependency manifests (`requirements.txt`, `package.json`, `package-lock.json`, `poetry.lock`) without visibility into transitive packages, active exploitability (CISA KEV), typosquatting attacks, or cryptographic proof that generated SBOMs have not been tampered with in CI/CD pipelines.

### Target Users
* **AppSec & DevSecOps Engineers:** Enforce automated supply-chain policy gates (`PASS` / `WARN` / `FAIL`) in CI/CD.
* **SOC & Threat Analysts:** Triage direct vs. transitive exposure with CWE and MITRE ATT&CK mappings.
* **Developers & Students:** Generate CycloneDX SBOMs, remediate vulnerable packages, and verify artifact provenance.

### v1 Scope vs. Roadmap
* **Included in v1:** Python (`requirements.txt`, `poetry.lock`) & Node.js (`package.json`, `package-lock.json` v1/v2/v3) parsing, Levenshtein typosquatting heuristics, offline + optional live OSV.dev advisory matching, composite risk scoring, CycloneDX 1.5 JSON export, Ed25519 DSSEv1 `in-toto Statement v1` signing/verification & tamper detection, IBM Cloudant / COS sync (with local mirror fallback), dark AppSec Web UI, CLI, Docker, and pytest suite.
* **Future Roadmap (v2.0):** Go (`go.mod`) and Rust (`Cargo.lock`) parsers, container layer scanning, and hardware KMS / Sigstore OIDC keyless signing.

---

## Key Features
* **Transitive Dependency Graph & Lineage:** Reconstructs `root -> parent -> child` paths so analysts see *why* a vulnerable transitive package is present.
* **Genuine in-toto v1 + DSSEv1 Ed25519 Attestation:** Signs canonical SHA-256 digests of both the input manifest (`materials`) and generated CycloneDX 1.5 SBOM (`products`), detecting 1-byte tampering immediately.
* **Typosquatting & License Risk Detection:** Flags suspicious package names (`T1195.002`) and high-risk copyleft licenses (`GPL-3.0-only`).
* **Hybrid Advisory Intelligence:** Works **100% offline out-of-the-box** via `data/advisories/offline_osv_db.json`, with optional live `api.osv.dev` batch enrichment.
* **IBM Cloud Integration:** Syncs scan bundles to **IBM Cloudant** or **IBM Cloud Object Storage** when configured, falling back safely to `data/cloud_archive/`.

---

## System Architecture

```mermaid
flowchart LR
    UI["Web UI & CLI"] --> API["FastAPI Backend"]
    API --> PARSE["Manifest & Dependency Graph Parser"]
    PARSE --> ADV["Hybrid Advisory Engine<br/>(Offline DB + Optional OSV.dev)"]
    ADV --> RISK["Composite Risk & Policy Gate"]
    RISK --> SBOM["CycloneDX 1.5 SBOM"]
    SBOM --> ATT["in-toto v1 + DSSE Ed25519 Signer"]
    ATT --> DB[("SQLite Store")]
    ATT --> CLOUD["IBM Cloud Sync<br/>(Cloudant / COS / Local Mirror)"]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full ASCII diagram and sequence diagram, and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for STRIDE, MITRE ATT&CK, OWASP, and NIST CSF 2.0 mappings.

---

## Tech Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| Backend API | FastAPI + Pydantic v2 + Uvicorn | Type-safe REST API, validation, OpenAPI docs |
| Cryptography | `cryptography` (Ed25519) + DSSEv1 PAE | Authentic `in-toto Statement v1` signing & tamper detection |
| Packaging & Matching | `packaging` + custom SemVer comparator | PEP 440 & SemVer version range evaluation |
| Persistence | SQLite (parameterized) + IBM Cloud REST | Local scan store + IBM Cloudant / COS sync |
| Web UI | Self-contained HTML5 / CSS / Vanilla JS | Zero-build dark AppSec triage dashboard |
| Testing & CI | `pytest` + `httpx` + GitHub Actions + Docker | Automated unit, integration & security tests |

---

## Repository Structure

```text
cyber/
├── src/supplychainguard/
│   ├── config.py          # Environment-driven config & logging
│   ├── models.py          # Pydantic schemas (SBOM, Findings, DSSE, ScanRecord)
│   ├── parsers.py         # Multi-ecosystem graph parser & typosquatting heuristics
│   ├── advisory.py        # Offline + optional live OSV.dev matcher & license enricher
│   ├── risk_engine.py     # Composite risk scorer, remediation & CI/CD policy gate
│   ├── sbom.py            # CycloneDX 1.5 JSON exporter & canonical SHA-256
│   ├── attestation.py     # Ed25519 key manager, DSSEv1 PAE & in-toto v1 verifier
│   ├── cloud_sync.py      # IBM Cloudant / IBM COS uploader + local mirror fallback
│   ├── storage.py         # Parameterized SQLite persistence layer
│   ├── scanner.py         # End-to-end scan orchestrator
│   ├── api.py             # FastAPI REST endpoints & security headers
│   └── cli.py             # CLI commands (scan, verify, serve)
├── web/                   # Dark AppSec Web UI (index.html, styles.css, app.js)
├── data/
│   ├── advisories/        # Offline OSV/CVE & SPDX license intelligence JSON
│   └── samples/           # Benign, vulnerable, Node lockfile v3 & typosquat samples
├── scripts/
│   ├── demo_simulator.py  # One-command scenario & tamper-attack simulator
│   └── setup.sh           # Automated venv setup & test runner
├── tests/                 # Unit, cryptographic, integration & security tests
├── docs/                  # Architecture, Threat Model, Setup, Demo Guide, Screenshots
├── .github/workflows/     # GitHub Actions CI pipeline
├── Dockerfile             # Non-root container image with healthcheck
├── docker-compose.yml     # Local container orchestration
├── .env.example           # Safe environment variable template
└── README.md
```

---

## Quickstart

### Option 1: Local Virtual Environment
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
cp .env.example .env
python -m supplychainguard serve
```
Open **http://127.0.0.1:8000** in your browser and click **Run Demo Scenarios**.

### Option 2: Docker
```bash
docker compose up --build
```

---

## Usage Examples

### CLI Scan & Policy Gate
```bash
python -m supplychainguard scan data/samples/vulnerable_requirements.txt \
  --project legacy-portal \
  --out-sbom /tmp/portal.cdx.json \
  --out-attestation /tmp/portal.intoto.json \
  --fail-on-policy
```

### Verify Cryptographic Attestation
```bash
python -m supplychainguard verify /tmp/portal.intoto.json --sbom /tmp/portal.cdx.json
```

### One-Command Demo & Tamper Simulator
```bash
python scripts/demo_simulator.py --no-persist
```

---

## Automated Testing
```bash
pytest
```
Covers manifest parsing, nested lockfiles, typosquatting heuristics, SemVer/PEP 440 advisory matching, CycloneDX 1.5 structure, Ed25519 DSSE PAE tamper detection, and FastAPI integration endpoints.

---

## Documentation & Demo Pack
* [Architecture & Diagrams](docs/ARCHITECTURE.md)
* [Threat Model & Framework Mapping](docs/THREAT_MODEL.md)
* [Setup, IBM Bob & IBM Cloud Runbook](docs/SETUP.md)
* [7-Minute Demo Script, Evaluator Q&A & PPT Outline](docs/DEMO_GUIDE.md)
* [Screenshots Guide](docs/screenshots/README.md)

---

## GitHub Publishing Checklist
1. Verify `.env` and `.keys/` are untracked (`git status` should never list them).
2. Push to your **Public** GitHub repository:
   ```bash
   git init
   git add .
   git commit -m "feat: initial release of SupplyChainGuard v1.0.0"
   git branch -M main
   git remote add origin https://github.com/<your-username>/supplychainguard.git
   git push -u origin main
   ```
3. **Recommended GitHub Topics:** `cybersecurity`, `sbom`, `cyclonedx`, `in-toto`, `supply-chain-security`, `devsecops`, `fastapi`, `appsec`

### Resume & Portfolio Highlights
* Built **SupplyChainGuard**, an AppSec supply-chain scanner parsing Python/npm dependency graphs, matching OSV/CVE advisories with CVSS/KEV risk scoring, and exporting CycloneDX 1.5 SBOMs.
* Implemented genuine **in-toto Statement v1 & DSSEv1 Ed25519** cryptographic attestations binding input manifest digests to output SBOMs to detect artifact tampering.
* Engineered a FastAPI REST backend, self-contained dark SOC/AppSec dashboard, SQLite persistence, IBM Cloud sync adapter, Docker container, and automated `pytest` CI pipeline.

---

## Ethical Use & Legal Disclaimer
This tool is designed strictly for **defensive application security, authorized software supply-chain auditing, and educational lab demonstrations**. Only scan manifests and repositories you own or are authorized to evaluate.
