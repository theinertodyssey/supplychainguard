<div align="center">
  <img src="resource/security-svgrepo-com.svg" alt="SupplyChainGuard Logo" width="76" height="76" />
  <h1>SupplyChainGuard</h1>
  <p><strong>Automated SBOM Generator, Transitive Dependency CVE Risk Mapper &amp; in-toto DSSE Attestation Platform</strong></p>

  <p>
    <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12" />
    <img src="https://img.shields.io/badge/FastAPI-REST%20%2B%20Web%20UI-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" />
    <img src="https://img.shields.io/badge/SBOM-CycloneDX%201.5-0EA5E9?style=flat-square" alt="CycloneDX 1.5" />
    <img src="https://img.shields.io/badge/Attestation-in--toto%20v1%20%2B%20DSSE%20Ed25519-22C55E?style=flat-square" alt="in-toto DSSE Ed25519" />
    <img src="https://img.shields.io/badge/Tests-18%20Passing-success?style=flat-square" alt="Tests Passing" />
    <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" />
  </p>
</div>

---

## Overview

Modern applications inherit most of their codebase from open-source packages, yet raw manifest files hide **transitive vulnerabilities**, **typosquatted dependencies**, **copyleft license risks**, and **unsigned SBOMs** that attackers can tamper with during CI/CD builds.

**SupplyChainGuard** provides an end-to-end software supply-chain security pipeline:
* **Parses** Python (`requirements.txt`, `poetry.lock`) and Node.js (`package.json`, `package-lock.json` v1–v3) manifests into full direct + transitive dependency graphs.
* **Detects** CVEs/GHSAs (offline advisory DB + optional live `api.osv.dev`), CISA KEV flags, Levenshtein-distance typosquatting (`T1195.002`), and SPDX copyleft license exposure (`GPL-3.0-only`).
* **Scores & Gates** builds (`PASS` / `WARN` / `FAIL`) using composite risk scoring and configurable CI/CD thresholds.
* **Generates & Signs** deterministic **CycloneDX 1.5** SBOMs wrapped in genuine **Ed25519 DSSEv1 `in-toto Statement v1`** attestations—detecting even 1-byte SBOM tampering immediately.
* **Syncs** signed audit bundles to **IBM Cloud** (Cloudant / Cloud Object Storage) with an offline-safe local mirror fallback.

---

## Web UI & Live Tamper-Detection Showcase

### 1. Overview & Triage Command Center
Composite risk gauge (`0–100`), direct vs. transitive exposure ratio bar, SVG severity donut + click-to-filter bars, CI/CD policy gate verdict, and priority remediation queue.

![Overview and Triage Dashboard](docs/screenshots/01-dashboard-overview.png)

### 2. Custom Manifest Upload & Curated Attack Scenarios
Drag-and-drop or paste your own manifests (`requirements.txt`, `poetry.lock`, `package.json`, `package-lock.json`) or launch 4 realistic supply-chain scenarios in one click.

![New Scan and Demo Scenarios](docs/screenshots/02-new-scan-scenarios.png)

### 3. Interactive Dependency Attack-Path Graph & CVE Explorer
Visualizes `Root Application → Direct Dependencies → Transitive Dependencies` with dynamic SVG lineage connectors, clickable nodes, search/filters, and slide-over CWE / MITRE ATT&CK / remediation drawers.

![Dependency Graph and CVE Explorer](docs/screenshots/03-dependency-graph-cves.png)

### 4. in-toto v1 + DSSEv1 Ed25519 Provenance & Tamper Detection
Displays the cryptographic chain (`Input Material SHA-256 → Ed25519 Signer → CycloneDX SBOM SHA-256`). Simulating a single modified package version in the SBOM immediately triggers an integrity breach alert.

![in-toto DSSE Tamper Detection](docs/screenshots/04-intoto-tamper-detection.png)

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
    ATT --> DB[("SQLite Store (WAL)")]
    ATT --> CLOUD["IBM Cloud Sync<br/>(Cloudant / COS / Local Mirror)"]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the ASCII pipeline and sequence diagram, and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for STRIDE, MITRE ATT&CK, OWASP Top 10, NIST CSF 2.0, and false-positive/negative analysis.

---

## Tech Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Backend API** | Python 3.12, FastAPI, Pydantic v2, Uvicorn | Type-safe REST endpoints, OpenAPI docs (`/docs`), security headers (CSP, `DENY`, `nosniff`) |
| **Cryptography** | `cryptography` (Ed25519) + DSSEv1 PAE | Authentic `in-toto Statement v1` signing & tamper verification |
| **Parsing & Matching** | `packaging` + custom SemVer/PEP 440 matcher | Version-range evaluation & Levenshtein typosquat heuristics |
| **Persistence & Cloud** | SQLite (WAL mode, parameterized) + IBM Cloud REST | Concurrent local scan store + IBM Cloudant / COS sync |
| **Web Dashboard** | Self-contained HTML5 / CSS3 / Vanilla JS + SVG | Zero-build dark AppSec dashboard compliant with strict CSP |
| **DevSecOps & QA** | `pytest` (18 tests), Docker (non-root), GitHub Actions | Automated unit, cryptographic, API, and input-validation CI |

---

## Quickstart

### Option 1: Local Virtual Environment (Recommended)
```bash
git clone https://github.com/theinertodyssey/supplychainguard.git
cd supplychainguard
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
cp .env.example .env
python -m supplychainguard serve
```
Open **http://127.0.0.1:8000** and click **Run 4 Demo Scenarios**, or switch to **New Scan** to upload your own manifest (ready-to-test custom files are provided in [data/upload_test_files/](data/upload_test_files/)).

### Option 2: Docker Compose
```bash
cp .env.example .env
docker compose up --build
```
Access **http://127.0.0.1:8000** (`GET /api/health` for container healthcheck).

---

## CLI, Simulator & REST API

### CLI Commands
```bash
# Scan a manifest, export CycloneDX 1.5 SBOM + in-toto DSSE envelope, and enforce CI gate
python -m supplychainguard scan data/samples/vulnerable_requirements.txt \
  --project legacy-portal \
  --out-sbom /tmp/portal.cdx.json \
  --out-attestation /tmp/portal.intoto.json \
  --fail-on-policy

# Verify cryptographic DSSE signature and SBOM subject SHA-256 digest
python -m supplychainguard verify /tmp/portal.intoto.json --sbom /tmp/portal.cdx.json

# Run the one-command 4-scenario + tamper-detection simulator
python scripts/demo_simulator.py --no-persist
```

### Key REST API Endpoints

| Method & Path | Description |
| :--- | :--- |
| `GET /api/health` | Service health & active Ed25519 key fingerprint |
| `POST /api/scans` | Scan JSON manifest payload and persist SBOM + DSSE attestation |
| `POST /api/scans/upload` | Multipart file upload (2 MiB cap, UTF-8 validated) |
| `GET /api/scans/{scan_id}/sbom` | Download CycloneDX 1.5 `.cdx.json` SBOM |
| `GET /api/scans/{scan_id}/attestation` | Download `.intoto.json` DSSE envelope + decoded statement + PEM |
| `POST /api/attestations/verify` | Verify Ed25519 DSSE signature & canonical SBOM SHA-256 digest |
| `POST /api/demo/simulate` | Execute one or all 4 curated supply-chain attack scenarios |
| `PUT /api/policy` | Update runtime CI/CD policy gate thresholds |

---

## Repository Structure

```text
supplychainguard/
├── src/supplychainguard/      # Core engine (parsers, advisory, risk, sbom, attestation, cloud, API, CLI)
├── web/                       # Self-contained dark AppSec Web UI (HTML/CSS/JS + SVG logo)
├── resource/                  # Brand vector assets (security-svgrepo-com.svg)
├── data/
│   ├── advisories/            # Offline OSV/CVE & SPDX license intelligence DB
│   ├── samples/               # 4 built-in demo & supply-chain attack scenarios
│   └── upload_test_files/     # 3 custom files for manual Web UI upload testing
├── scripts/                   # Demo simulator & automated setup script
├── tests/                     # 18 pytest unit, crypto, API & security integration tests
├── docs/                      # Architecture, Threat Model, Setup, Demo Guide & Screenshots
├── .github/workflows/ci.yml   # GitHub Actions CI pipeline
├── Dockerfile & docker-compose.yml
└── .env.example
```

---

## Automated Testing

```bash
pytest
```
All **18 automated tests** cover:
* Direct/transitive parsing (`requirements.txt`, `poetry.lock`, `package.json`, `package-lock.json` v1–v3), `-e`/VCS line skipping, and JSON heuristic edge cases.
* SemVer/PEP 440 advisory version-range matching, composite risk scoring, and policy gate failure rules.
* Deterministic UUIDv5 CycloneDX 1.5 SBOM generation, atomic `0o600` Ed25519 key permissions, `DSSEv1` PAE signing, and 1-byte SBOM/signature tamper detection.
* FastAPI integration flows, CSP headers, upload validation, path-traversal guards, and graceful IBM Cloud local-mirror fallback.

---

## Documentation Pack
* [System Architecture & Sequence Diagrams](docs/ARCHITECTURE.md)
* [Threat Model, STRIDE & Framework Mapping](docs/THREAT_MODEL.md)
* [Setup, IBM Bob & IBM Cloud Runbook](docs/SETUP.md)
* [7-Minute Live Demo Script, Q&A & PPT Outline](docs/DEMO_GUIDE.md)
* [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

---

## Ethical Use & Legal Disclaimer
This project is built strictly for **defensive application security, authorized software supply-chain auditing, and educational lab demonstrations**. Only scan manifests and repositories you own or are explicitly authorized to evaluate.
