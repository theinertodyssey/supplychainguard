# Threat Model, Security Frameworks & Noise Analysis

## 1. Attack Surface & STRIDE Analysis

| Component / Trust Boundary | Threat (STRIDE) | Potential Attack Vector | Mitigation in SupplyChainGuard |
| :--- | :--- | :--- | :--- |
| Manifest Upload Endpoint (`/api/scans/upload`) | **D**enial of Service / Injection | Multi-megabyte binary payload or path traversal filenames (`../../etc/passwd`) | 2 MiB hard read cap (`MAX_UPLOAD_BYTES`), strict UTF-8 check, `Path(name).name` sanitization |
| Sample Loader (`/api/demo/simulate`) | **I**nformation Disclosure | Arbitrary file read via `scenario` parameter | Allowlist check against `SAMPLE_DESCRIPTIONS` + `resolve()` prefix check inside `data/samples/` |
| SBOM & Provenance Artifacts | **T**ampering / **R**epudiation | Attacker modifies SBOM JSON in transit or CI artifacts to hide a vulnerable component | **DSSEv1 PAE Ed25519 signature** over **in-toto Statement v1** binding `manifest_sha256` and `sbom_sha256` |
| Web UI Findings Table | **T**ampering (Stored XSS) | Malicious package summary or advisory text containing `<script>` tags | All dynamic values escaped via `escapeHtml()` before DOM insertion; `X-Content-Type-Options: nosniff` |
| SQLite Storage (`storage.py`) | **E**levation / SQL Injection | Crafted `project_name` or `scan_id` containing SQL syntax | Strictly parameterized `?` queries |
| Local Signing Key (`.keys/`) | **I**nformation Disclosure | Accidental Git commit or world-readable private key | `.keys/` excluded in `.gitignore`; private key created with `0600` permissions |

## 2. Security Framework Mapping

| Framework | Control / Identifier | How SupplyChainGuard Addresses It |
| :--- | :--- | :--- |
| **MITRE ATT&CK** | `T1195.001` (Compromise Software Dependencies) | Parses transitive trees, matches OSV/CVE advisories, and outputs exact upgrade paths |
| **MITRE ATT&CK** | `T1195.002` (Compromise Software Supply Chain) | Levenshtein edit-distance detector flags suspicious typosquatted package names |
| **MITRE ATT&CK** | `T1565` (Data Manipulation) | Cryptographic in-toto DSSE attestation detects 1-byte SBOM tampering |
| **OWASP Top 10 (2021)** | `A06:2021` — Vulnerable and Outdated Components | Automated SCA scanning across PyPI & npm ecosystems |
| **OWASP Top 10 (2021)** | `A08:2021` — Software and Data Integrity Failures | Ed25519 DSSE signing & subject SHA-256 verification |
| **NIST CSF 2.0** | `ID.AM-02`, `ID.RA-01`, `GV.SC-05` | Asset/SBOM inventory (CycloneDX 1.5), vulnerability identification, supply-chain integrity |
| **CWE Coverage** | `CWE-502`, `CWE-1321`, `CWE-22`, `CWE-347`, `CWE-79`, `CWE-1333` | Advisories explicitly tagged with CWE IDs and CVSS v3.1 vectors |

## 3. Assumptions, Limitations & False Positive / Negative Analysis

* **Requirements.txt Transitive Limitation:** Plain `requirements.txt` files without frozen lockfiles do not list transitive dependencies natively. SupplyChainGuard uses a curated transitive hint map (`KNOWN_PYPI_TRANSITIVES`) for common frameworks (`requests`, `flask`, `fastapi`, `django`, `boto3`, `ibm-cos-sdk`) and recommends lockfiles (`poetry.lock`, `package-lock.json`) for complete transitive coverage.
* **False Positives (Static Reachability):** A package may contain a CVE even if the vulnerable function is never invoked by the application. Composite scoring weights `direct` exposure higher than deep `transitive` exposure to help triage real risk first.
* **False Negatives (Offline Mode & Typosquatting):** Offline mode relies on `data/advisories/offline_osv_db.json`; enabling `SCG_ENABLE_LIVE_OSV=true` expands coverage to live OSV.dev. Levenshtein distance (`<= 2`) minimizes false alarms on short names by requiring `len >= 7` for distance-2 matches, though brand-new malicious package names unrelated to popular packages require registry behavior checks.
