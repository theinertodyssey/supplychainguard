# Security Policy

## Supported Versions
| Version | Supported |
| :--- | :--- |
| 1.0.x | Yes |

## Self-Hardening Controls Implemented
SupplyChainGuard applies defense-in-depth controls to its own execution surface:
1. **Zero Hardcoded Secrets:** All configuration, signing key IDs, and optional IBM Cloud credentials are loaded from environment variables (`.env` is gitignored).
2. **Restrictive Key Permissions:** Auto-generated Ed25519 private keys under `.keys/` are written with `0600` POSIX permissions.
3. **Parameterized SQL:** All SQLite reads/writes in `src/supplychainguard/storage.py` use bound `?` parameters.
4. **Upload & Path Traversal Guards:** File uploads are capped at 2 MiB and validated as UTF-8; sample resolution normalizes paths inside `data/samples/`.
5. **Security Headers & XSS Escaping:** FastAPI injects `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`; all rendered findings in `web/app.js` pass through `escapeHtml()`.

## Responsible Disclosure
This project is built for defensive AppSec analysis and authorized educational labs. If you discover a vulnerability in SupplyChainGuard, please open a private security advisory or contact the repository maintainer before public disclosure.
