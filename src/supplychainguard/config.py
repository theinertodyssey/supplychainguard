"""Environment-driven configuration loader and structured logging setup."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from pydantic import BaseModel, Field


def _load_dotenv_if_present(env_path: Path) -> None:
    """Load key=value pairs from .env without overriding already-set process env vars."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


def find_project_root() -> Path:
    """Resolve the repository root cleanly regardless of current working directory."""
    env_root = os.getenv("SCG_ROOT")
    if env_root:
        return Path(env_root).resolve()
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "pyproject.toml").is_file() or (parent / "data").is_dir():
            return parent
    return Path.cwd().resolve()


class PolicyThresholds(BaseModel):
    """Configurable CI/CD supply-chain security gate thresholds."""

    max_critical: int = Field(default=0, ge=0)
    max_high: int = Field(default=2, ge=0)
    max_risk_score: float = Field(default=70.0, ge=0.0, le=100.0)
    fail_on_copyleft: bool = Field(default=False)


class Settings(BaseModel):
    """Runtime settings sourced exclusively from environment variables."""

    app_name: str = "SupplyChainGuard"
    env: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    log_level: str = "INFO"

    project_root: Path
    db_path: Path
    key_dir: Path
    cloud_archive_dir: Path
    advisory_db_path: Path
    web_dir: Path
    samples_dir: Path

    enable_live_osv: bool = False
    osv_timeout_seconds: int = 8

    builder_id: str = "https://supplychainguard.local/builder/v1"
    signer_key_id: str = "scg-ed25519-local"

    policy: PolicyThresholds = Field(default_factory=PolicyThresholds)

    # Optional IBM Cloud credentials (loaded via env vars only; never hardcoded)
    ibm_cos_endpoint: str = ""
    ibm_cos_bucket: str = ""
    ibm_cos_access_key: str = ""
    ibm_cos_secret_key: str = ""
    ibm_cloudant_url: str = ""
    ibm_cloudant_api_key: str = ""
    ibm_cloudant_db: str = "supplychainguard_reports"

    @property
    def ibm_cloud_configured(self) -> bool:
        cos_ok = bool(
            self.ibm_cos_endpoint
            and self.ibm_cos_bucket
            and self.ibm_cos_access_key
            and self.ibm_cos_secret_key
        )
        cloudant_ok = bool(self.ibm_cloudant_url and self.ibm_cloudant_api_key)
        return cos_ok or cloudant_ok


def _resolve_path(root: Path, raw_path: str) -> Path:
    p = Path(raw_path)
    return p if p.is_absolute() else (root / p).resolve()


def load_settings() -> Settings:
    """Build Settings from environment and ensure required runtime directories exist."""
    root = find_project_root()
    _load_dotenv_if_present(root / ".env")

    settings = Settings(
        app_name=os.getenv("SCG_APP_NAME", "SupplyChainGuard"),
        env=os.getenv("SCG_ENV", "development"),
        host=os.getenv("SCG_HOST", "127.0.0.1"),
        port=_env_int("SCG_PORT", 8000),
        log_level=os.getenv("SCG_LOG_LEVEL", "INFO").upper(),
        project_root=root,
        db_path=_resolve_path(root, os.getenv("SCG_DB_PATH", "data/supplychainguard.db")),
        key_dir=_resolve_path(root, os.getenv("SCG_KEY_DIR", ".keys")),
        cloud_archive_dir=_resolve_path(
            root, os.getenv("SCG_CLOUD_ARCHIVE_DIR", "data/cloud_archive")
        ),
        advisory_db_path=_resolve_path(
            root, os.getenv("SCG_ADVISORY_DB_PATH", "data/advisories/offline_osv_db.json")
        ),
        web_dir=(root / "web").resolve(),
        samples_dir=(root / "data" / "samples").resolve(),
        enable_live_osv=_env_bool("SCG_ENABLE_LIVE_OSV", False),
        osv_timeout_seconds=_env_int("SCG_OSV_TIMEOUT_SECONDS", 8),
        builder_id=os.getenv("SCG_BUILDER_ID", "https://supplychainguard.local/builder/v1"),
        signer_key_id=os.getenv("SCG_SIGNER_KEY_ID", "scg-ed25519-local"),
        policy=PolicyThresholds(
            max_critical=_env_int("SCG_MAX_CRITICAL", 0),
            max_high=_env_int("SCG_MAX_HIGH", 2),
            max_risk_score=_env_float("SCG_MAX_RISK_SCORE", 70.0),
            fail_on_copyleft=_env_bool("SCG_FAIL_ON_COPYLEFT", False),
        ),
        ibm_cos_endpoint=os.getenv("IBM_CLOUD_COS_ENDPOINT", "").strip(),
        ibm_cos_bucket=os.getenv("IBM_CLOUD_COS_BUCKET", "").strip(),
        ibm_cos_access_key=os.getenv("IBM_CLOUD_COS_ACCESS_KEY", "").strip(),
        ibm_cos_secret_key=os.getenv("IBM_CLOUD_COS_SECRET_KEY", "").strip(),
        ibm_cloudant_url=os.getenv("IBM_CLOUDANT_URL", "").strip(),
        ibm_cloudant_api_key=os.getenv("IBM_CLOUDANT_API_KEY", "").strip(),
        ibm_cloudant_db=os.getenv("IBM_CLOUDANT_DB", "supplychainguard_reports").strip(),
    )

    settings.db_path.parent.mkdir(parents=True, exist_ok=True)
    settings.key_dir.mkdir(parents=True, exist_ok=True)
    settings.cloud_archive_dir.mkdir(parents=True, exist_ok=True)
    return settings


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure structured, readable logging for API, CLI, and IBM Bob debugging."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    return logging.getLogger("supplychainguard")
