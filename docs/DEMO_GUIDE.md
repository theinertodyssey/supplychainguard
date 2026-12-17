# Live Demo Kit, Q&A Prep & PPT Outline

## Pre-Demo Checklist (10 Minutes Before)
1. Activate `.venv` and run `pytest` (confirm 100% passing).
2. Clear stale demo scans (`DELETE /api/scans` or click **Reset State** in the top bar) so the dashboard starts clean.
3. Keep `http://127.0.0.1:8000` open in one browser window (110% zoom for readability) and IBM Bob / terminal open side-by-side.
4. Keep `SCG_ENABLE_LIVE_OSV=false` unless testing live internet connectivity beforehand.

---

## 7-Minute Live Demo Script

| Time | Scene / Action | Exact Click or Command | Talking Points |
| :--- | :--- | :--- | :--- |
| **0:00–1:00** | Problem & Architecture | Show `README.md` / `Overview` tab | "Modern apps inherit 70–80% of code from transitive dependencies. SupplyChainGuard generates a CycloneDX 1.5 SBOM, maps CVEs through dependency paths, and cryptographically signs the scan using an Ed25519 in-toto DSSE attestation." |
| **1:00–2:30** | Run 4 Scenarios | Click **Run Demo Scenarios** | "With one click we evaluate 4 realistic pipelines: a clean FinTech service (`PASS`), a legacy Python app with transitive `urllib3` CVEs (`FAIL`), a Node.js v3 lockfile with nested prototype pollution + GPL-3.0 risk, and a typosquatted ML pipeline." |
| **2:30–4:00** | Triage & Lineage | Switch to **Dependencies & CVEs** tab -> click a finding row | "Notice we don't just flag `urllib3`—we show the exact lineage `root -> requests -> urllib3`, map it to `CWE-200` and MITRE `T1539`, and give the exact upgrade command." |
| **4:00–5:30** | in-toto Tamper Test | Open **SBOM & in-toto Proof** tab -> click **Verify**, then **Simulate SBOM Tampering** | "First, Ed25519 DSSE verification passes because the SHA-256 subject digest matches. When an attacker modifies even one package version inside the SBOM, verification immediately fails with a cryptographic integrity breach alert." |
| **5:30–6:30** | Policy & IBM Cloud | Open **Policy & IBM Cloud** tab | "All bundles sync to IBM Cloud (Cloudant/COS) or our local cloud mirror, and CI gates can fail builds automatically via CLI `--fail-on-policy`." |
| **6:30–7:00** | CLI / IBM Bob Proof | Run `python scripts/demo_simulator.py --no-persist` in terminal | Show clean CLI summary & exit codes for CI/CD integration. |

---

## Backup Plan
If the browser or FastAPI server stalls during the presentation:
1. Run `python scripts/demo_simulator.py --no-persist` directly in the terminal—it exercises the entire parser, risk engine, SBOM generator, in-toto signer, and tamper detector in < 1 second with zero network calls.

---

## Evaluator Q&A Prep (10 Questions)

1. **Why add in-toto DSSE metadata on top of an SBOM?**
   An SBOM alone is unsigned JSON—an attacker or compromised build step could edit a vulnerable version number inside the SBOM. Wrapping an `in-toto Statement v1` inside a DSSEv1 envelope signed with Ed25519 binds the input manifest SHA-256 (`materials`) to the output CycloneDX SBOM SHA-256 (`products`), making any tampering detectable.
2. **How does DSSE PAE prevent canonicalization/signature-confusion attacks?**
   DSSE Pre-Authentication Encoding prepends explicit byte lengths for both `payloadType` and `payload` (`DSSEv1 <len> <type> <len> <body>`), ensuring an attacker cannot reinterpret payload boundaries.
3. **What happens if the demo environment has no internet?**
   `AdvisoryEngine` defaults to `data/advisories/offline_osv_db.json` and `CloudSyncClient` falls back to `data/cloud_archive/`, so 100% of features work offline.
4. **How do you distinguish direct vs. transitive vulnerabilities?**
   For `package-lock.json` and `poetry.lock`, the parser walks parent-child references (`depth >= 2`). For `requirements.txt`, it uses direct pins plus known transitive mappings, then reconstructs `root -> parent -> child` lineage paths.
5. **How do you avoid false positives in typosquatting detection?**
   We normalize `_` and `-`, skip exact matches in the known-good package list, require Levenshtein distance `1` for short names and only allow distance `2` when target length `>= 7`.
6. **How is the composite risk score calculated?**
   `compute_finding_risk()` combines CVSS v3 base score (`*8`), direct vs. transitive exposure weight, CISA KEV status (`+12`), and typosquat flags (`+15`), capped at `100.0`.
7. **How does this fit into CI/CD pipelines?**
   `python -m supplychainguard scan requirements.txt --fail-on-policy` returns exit code `1` whenever Critical/High thresholds, risk score, or typosquatting checks fail.
8. **How is IBM Cloud integrated securely?**
   Credentials are never hardcoded; `CloudSyncClient` reads `IBM_CLOUDANT_*` or `IBM_CLOUD_COS_*` from environment variables, authenticates via IBM IAM OAuth or AWS4 HMAC-SHA256, and logs sync state.
9. **What security controls protect the web application itself?**
   2 MiB upload limit, UTF-8 validation, path-traversal normalization, parameterized SQLite queries, `escapeHtml()` XSS protection in JS, and security headers (`nosniff`, `DENY`, `no-referrer`).
10. **What would v2.0 add?**
    Support for Go (`go.mod`), Rust (`Cargo.lock`), container image layer scanning, and hardware-backed KMS signing (IBM Key Protect / Sigstore Cosign).

---

## PPT Slide Deck Outline (Aligned with ICT Academy Handbook)

- **Slide 1 (Student Profile):** Name, Registered Email ID, College Name, Programme Track.
- **Slide 2 (Title & Problem Statement):** *SupplyChainGuard: Automated SBOM Generator, Transitive CVE Risk Mapper & in-toto DSSE Attestor* — problem statement & why software supply-chain security matters.
- **Slide 3 (System Architecture & Tech Stack):** Architecture flow diagram (Parser -> Hybrid Advisory -> CycloneDX 1.5 -> Ed25519 DSSE -> IBM Cloud).
- **Slide 4 (IBM Bob Proof — Code & Setup):** Screenshot of project modules open in IBM Bob IDE.
- **Slide 5 (IBM Bob Proof — Debugging & Tests):** Screenshot of `pytest` passing and breakpoint/debugging inside IBM Bob.
- **Slide 6 (IBM Bob Proof — CLI & Simulator Execution):** Screenshot of `demo_simulator.py` running in IBM Bob terminal.
- **Slide 7 (Project Outcome — Web Dashboard & Lineage):** Screenshots of Overview KPIs, Policy Gate (`PASS` vs `FAIL`), and CVE Lineage Drawer.
- **Slide 8 (Project Outcome — in-toto Tamper Detection & IBM Cloud):** Screenshot of valid vs. tampered DSSE verification + IBM Cloud sync status.
- **Slide 9 (GitHub Link & Conclusion):** Accessible **Public** GitHub Repository URL + key takeaways.
