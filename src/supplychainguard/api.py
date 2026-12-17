"""FastAPI application exposing REST endpoints and serving the SupplyChainGuard Web UI."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from supplychainguard import __version__
from supplychainguard.config import PolicyThresholds, Settings, configure_logging, load_settings
from supplychainguard.models import (
    AttestationVerificationResult,
    ScanRecord,
    ScanRequest,
    ScanSummary,
    VerifyAttestationRequest,
)
from supplychainguard.parsers import ManifestParseError
from supplychainguard.scanner import SupplyChainScanner

logger = logging.getLogger("supplychainguard.api")

MAX_UPLOAD_BYTES = 2 * 1024 * 1024  # 2 MiB upload cap to prevent memory exhaustion

SAMPLE_DESCRIPTIONS: dict[str, dict[str, str]] = {
    "benign_requirements.txt": {
        "title": "Clean FinTech API (Python)",
        "category": "Benign Baseline",
        "project_name": "fintech-ledger-api",
        "description": "Pinned, patched Python dependencies passing all policy gates.",
    },
    "vulnerable_requirements.txt": {
        "title": "Legacy Web Portal (Python)",
        "category": "Vulnerable / Transitive CVEs",
        "project_name": "legacy-customer-portal",
        "description": "Contains outdated Flask/Jinja2/Requests/PyYAML with direct & transitive Critical/High CVEs.",
    },
    "edge_package_lock.json": {
        "title": "E-Commerce Checkout (Node.js Lockfile v3)",
        "category": "Deep Transitive + Copyleft License",
        "project_name": "checkout-gateway-ui",
        "description": "npm package-lock.json with nested transitive prototype pollution CVEs and GPL-3.0 risk.",
    },
    "malicious_typosquat_requirements.txt": {
        "title": "Compromised ML Pipeline (Typosquatting)",
        "category": "Supply-Chain Attack Scenario",
        "project_name": "ml-feature-pipeline",
        "description": "Simulates typosquatted packages (reqeusts, urllib4, djanga) + critical RCE CVEs.",
    },
}


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or load_settings()
    configure_logging(cfg.log_level)
    scanner = SupplyChainScanner(cfg)

    app = FastAPI(
        title="SupplyChainGuard API",
        version=__version__,
        description="Automated SBOM Generator, Transitive CVE Risk Mapper & in-toto DSSE Attestation Platform",
    )
    app.state.settings = cfg
    app.state.scanner = scanner

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        # Defense-in-depth: restrict script sources so an XSS payload cannot
        # load external resources even if escapeHtml is bypassed client-side.
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; "
            "img-src 'self' data:; "
            "object-src 'none'; "
            "frame-ancestors 'none'"
        )
        return response

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "app": cfg.app_name,
            "version": __version__,
            "key_id": cfg.signer_key_id,
            "public_key_fingerprint": scanner.attestation.public_key_fingerprint(),
        }

    @app.get("/api/config/status")
    def config_status() -> dict[str, Any]:
        return {
            "app_name": cfg.app_name,
            "env": cfg.env,
            "enable_live_osv": cfg.enable_live_osv,
            "builder_id": cfg.builder_id,
            "signer_key_id": cfg.signer_key_id,
            "public_key_fingerprint": scanner.attestation.public_key_fingerprint(),
            "public_key_pem": scanner.attestation.public_key_pem(),
            "ibm_cloud_configured": cfg.ibm_cloud_configured,
            "ibm_cloud_target": (
                "ibm-cloudant"
                if (cfg.ibm_cloudant_url and cfg.ibm_cloudant_api_key)
                else ("ibm-cos" if cfg.ibm_cos_bucket else "local-mirror")
            ),
            "policy": cfg.policy.model_dump(),
        }

    @app.put("/api/policy")
    def update_policy(policy: PolicyThresholds) -> dict[str, Any]:
        cfg.policy = policy
        scanner.settings.policy = policy
        # Policy updates are in-memory only. The updated thresholds apply to all
        # subsequent scans in this process lifetime but are reset on restart.
        # For permanent configuration set SCG_MAX_CRITICAL / SCG_MAX_HIGH /
        # SCG_MAX_RISK_SCORE / SCG_FAIL_ON_COPYLEFT environment variables.
        return {
            "status": "updated",
            "policy": cfg.policy.model_dump(),
            "persistent": False,
            "note": (
                "Policy is in-memory only and resets on restart. "
                "Set SCG_MAX_CRITICAL, SCG_MAX_HIGH, SCG_MAX_RISK_SCORE, "
                "and SCG_FAIL_ON_COPYLEFT environment variables for permanent config."
            ),
        }

    @app.get("/api/scans", response_model=list[ScanSummary])
    def list_scans(limit: int = 50) -> list[ScanSummary]:
        bounded = max(1, min(limit, 200))
        return scanner.store.list_scans(limit=bounded)

    @app.post("/api/scans", response_model=ScanRecord, status_code=201)
    def create_scan(req: ScanRequest) -> ScanRecord:
        try:
            return scanner.scan_content(
                project_name=req.project_name.strip(),
                filename=Path(req.filename).name,
                content=req.content,
                use_live_osv=req.use_live_osv,
                persist=True,
            )
        except ManifestParseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/scans/upload", response_model=ScanRecord, status_code=201)
    async def upload_scan(
        file: UploadFile = File(...),
        project_name: str = Form("uploaded-service"),
        use_live_osv: bool = Form(False),
    ) -> ScanRecord:
        raw = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(raw) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Uploaded manifest exceeds 2 MiB limit.")
        try:
            content = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HTTPException(status_code=400, detail="Manifest file must be valid UTF-8 text.") from exc

        safe_filename = Path(file.filename or "requirements.txt").name
        try:
            return scanner.scan_content(
                project_name=project_name.strip() or "uploaded-service",
                filename=safe_filename,
                content=content,
                use_live_osv=use_live_osv,
                persist=True,
            )
        except ManifestParseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/scans/{scan_id}", response_model=ScanRecord)
    def get_scan(scan_id: str) -> ScanRecord:
        rec = scanner.store.get_scan(scan_id)
        if not rec:
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
        return rec

    @app.delete("/api/scans/{scan_id}")
    def delete_scan(scan_id: str) -> dict[str, Any]:
        deleted = scanner.store.delete_scan(scan_id)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
        return {"deleted": True, "scan_id": scan_id}

    @app.delete("/api/scans")
    def clear_scans() -> dict[str, Any]:
        count = scanner.store.clear_all()
        return {"cleared": count}

    @app.get("/api/scans/{scan_id}/sbom")
    def download_sbom(scan_id: str) -> JSONResponse:
        rec = scanner.store.get_scan(scan_id)
        if not rec:
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
        return JSONResponse(
            content=rec.sbom,
            headers={"Content-Disposition": f'attachment; filename="{scan_id}.cdx.json"'},
        )

    @app.get("/api/scans/{scan_id}/attestation")
    def download_attestation(scan_id: str) -> JSONResponse:
        rec = scanner.store.get_scan(scan_id)
        if not rec:
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
        return JSONResponse(
            content={
                "envelope": rec.attestation_envelope,
                "decoded_statement": rec.attestation_statement,
                "public_key_pem": scanner.attestation.public_key_pem(),
            },
            headers={"Content-Disposition": f'attachment; filename="{scan_id}.intoto.json"'},
        )

    @app.post("/api/attestations/verify", response_model=AttestationVerificationResult)
    def verify_attestation(req: VerifyAttestationRequest) -> AttestationVerificationResult:
        return scanner.attestation.verify_attestation(
            envelope=req.envelope,
            sbom=req.sbom,
            expected_manifest_sha256=req.manifest_sha256,
        )

    @app.get("/api/samples")
    def list_samples() -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        if not cfg.samples_dir.is_dir():
            return items
        for fname, meta in SAMPLE_DESCRIPTIONS.items():
            fpath = cfg.samples_dir / fname
            if fpath.is_file():
                items.append(
                    {
                        "filename": fname,
                        "content": fpath.read_text(encoding="utf-8"),
                        **meta,
                    }
                )
        return items

    @app.post("/api/demo/simulate")
    def run_demo_simulation(scenario: str = "all") -> dict[str, Any]:
        """Run one or all synthetic demo scenarios safely for live demonstrations."""
        if scenario == "all":
            targets = list(SAMPLE_DESCRIPTIONS.keys())
        elif scenario in SAMPLE_DESCRIPTIONS:
            targets = [scenario]
        else:
            raise HTTPException(status_code=400, detail=f"Unknown scenario '{scenario}'.")

        created: list[ScanSummary] = []
        for fname in targets:
            # Resolve strictly inside samples_dir to prevent path traversal
            candidate = (cfg.samples_dir / Path(fname).name).resolve()
            if not str(candidate).startswith(str(cfg.samples_dir.resolve())) or not candidate.is_file():
                continue
            meta = SAMPLE_DESCRIPTIONS[fname]
            rec = scanner.scan_content(
                project_name=meta["project_name"],
                filename=fname,
                content=candidate.read_text(encoding="utf-8"),
                use_live_osv=False,
                persist=True,
            )
            created.append(rec.summary)
        return {"count": len(created), "scans": [s.model_dump() for s in created]}

    if cfg.web_dir.is_dir():
        @app.get("/")
        def serve_index() -> FileResponse:
            return FileResponse(cfg.web_dir / "index.html")

        app.mount("/static", StaticFiles(directory=str(cfg.web_dir)), name="static")

    return app


# Lazily created application instance for 'supplychainguard.api:app' entry point.
# Using a module-level variable avoids double-initialization when uvicorn imports
# this module AND the CLI creates its own app via create_app(settings).
_app: FastAPI | None = None


def _get_app() -> FastAPI:
    """Return the shared module-level application, creating it on first access."""
    global _app
    if _app is None:
        _app = create_app()
    return _app


# Proxy object so 'uvicorn supplychainguard.api:app' works without eager init.
# FastAPI dispatches requests through __call__, so a thin wrapper is sufficient.
class _LazyApp:
    """Defers create_app() until the first incoming request."""

    def __init__(self) -> None:
        self._inner: FastAPI | None = None

    def _ensure(self) -> FastAPI:
        if self._inner is None:
            self._inner = create_app()
        return self._inner

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:  # type: ignore[override]
        await self._ensure()(scope, receive, send)


app: Any = _LazyApp()
