# System Architecture & Data Flow

## End-to-End ASCII Pipeline

```text
+-------------------------------------------------------------------------+
| 1. INPUTS / MANIFEST SOURCES                                            |
|    requirements.txt | package.json | package-lock.json | poetry.lock    |
+-----------------------------------+-------------------------------------+
                                    |  SHA-256 Digest (materials)
                                    v
+-------------------------------------------------------------------------+
| 2. PARSING, GRAPH & HEURISTICS (src/supplychainguard/parsers.py)        |
|    - Direct vs. Transitive Dependency Tree (depth & parent lineage)     |
|    - Levenshtein Edit-Distance Typosquatting Check (T1195.002)          |
+-----------------------------------+-------------------------------------+
                                    |
                                    v
+-------------------------------------------------------------------------+
| 3. HYBRID VULNERABILITY & LICENSE ENGINE (advisory.py + risk_engine.py) |
|    - Offline OSV/CVE Dataset (data/advisories/offline_osv_db.json)      |
|    - Optional Live OSV.dev Batch API (api.osv.dev/v1/querybatch)        |
|    - Composite Risk Score (CVSS + KEV + Exposure + License) & Policy    |
+-----------------------------------+-------------------------------------+
                                    |
             +----------------------+----------------------+
             |                                             |
             v                                             v
+-------------------------------+       +---------------------------------+
| 4A. CYCLONEDX 1.5 SBOM        |       | 4B. IN-TOTO v1 + DSSEv1 SIGNER  |
|     (sbom.py)                 |------>|     (attestation.py)            |
|     - Canonical JSON SHA-256  |       |     - Ed25519 PAE Signature     |
|     - Components + PURLs      |       |     - Links manifest -> SBOM    |
+---------------+---------------+       +----------------+----------------+
                |                                        |
                +-------------------+--------------------+
                                    |
             +----------------------+----------------------+
             |                                             |
             v                                             v
+-------------------------------+       +---------------------------------+
| 5A. SQLITE STORAGE            |       | 5B. IBM CLOUD SYNC              |
|     (storage.py)              |       |     (cloud_sync.py)             |
|     - Parameterized Queries   |       |     - IBM Cloudant / IBM COS    |
+---------------+---------------+       |     - Safe Local Mirror Fallback|
                |                       +---------------------------------+
                v
+-------------------------------------------------------------------------+
| 6. FASTAPI REST API + DARK APPSEC WEB UI + CLI                          |
|    - Triage Dashboard, Lineage Drawer, Live Tamper-Verification Demo    |
+-------------------------------------------------------------------------+
```

## Mermaid System Architecture

```mermaid
flowchart LR
    U["Developer / CI / Evaluator"] --> UI["Web UI & CLI"]
    UI --> API["FastAPI REST API"]
    API --> PARSE["Manifest & Graph Parser"]
    PARSE --> ADV["Hybrid Advisory Engine<br/>(Offline DB + Optional OSV.dev)"]
    ADV --> RISK["Composite Risk & Policy Gate"]
    RISK --> SBOM["CycloneDX 1.5 SBOM"]
    SBOM --> ATT["in-toto v1 + DSSE Ed25519 Signer"]
    ATT --> DB[("SQLite Store")]
    ATT --> CLOUD["IBM Cloud Sync<br/>(Cloudant / COS / Local Mirror)"]
```

## Scan & Tamper-Verification Sequence

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant API as FastAPI / Scanner
    participant Adv as Advisory Engine
    participant Att as in-toto Ed25519 Engine
    participant Cloud as IBM Cloud / Mirror

    User->>API: POST /api/scans (manifest content)
    API->>API: Compute manifest SHA-256 & parse graph
    API->>Adv: Match packages vs OSV/CVE & licenses
    Adv-->>API: Findings + fixed versions
    API->>API: Compute composite risk & CycloneDX 1.5 SBOM
    API->>Att: Sign in-toto v1 Statement (DSSEv1 PAE)
    Att-->>API: Signed envelope + initial verification
    API->>Cloud: Archive SBOM + .intoto.json bundle
    API-->>User: 201 ScanRecord (PASS/WARN/FAIL + VERIFIED)

    User->>API: POST /api/attestations/verify (tampered SBOM)
    API->>Att: Recompute canonical SBOM SHA-256 & check Ed25519
    Att-->>User: valid=false (subject_digest_match=false)
```

## Tech Stack Justification
- **Python 3.12 + FastAPI + Pydantic v2:** Rapid type-safe schema validation, interactive OpenAPI docs (`/docs`), and zero-friction debugging inside **IBM Bob**.
- **cryptography (Ed25519):** Industry-standard asymmetric signing for authentic DSSEv1 PAE envelopes without external KMS lock-in.
- **SQLite:** Zero-setup local relational persistence with parameterized queries.
- **Self-Contained HTML5/CSS/Vanilla JS:** Zero Node.js build step required; runs reliably offline on any laptop or container during live demos.
