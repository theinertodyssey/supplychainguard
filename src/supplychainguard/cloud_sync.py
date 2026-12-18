"""IBM Cloud integration layer (Cloudant & Cloud Object Storage) with safe local-mirror fallback."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests

from supplychainguard.config import Settings
from supplychainguard.models import CloudSyncStatus

logger = logging.getLogger("supplychainguard.cloud")


class CloudSyncClient:
    """Persists SBOMs and in-toto DSSE attestations to IBM Cloud or a local mirror."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def sync_bundle(self, scan_id: str, bundle: dict[str, Any]) -> CloudSyncStatus:
        """Archive scan report, CycloneDX SBOM, and DSSE attestation bundle."""
        # Always write a local deterministic archive copy for offline resilience.
        # Wrapped in try/except so a disk-full or permission error degrades gracefully
        # rather than crashing the entire scan pipeline with an unhandled OSError.
        payload_bytes = json.dumps(bundle, indent=2).encode("utf-8")
        local_file: Path | None = None
        try:
            local_dir = self.settings.cloud_archive_dir / scan_id
            local_dir.mkdir(parents=True, exist_ok=True)
            local_file = local_dir / "bundle.intoto.json"
            local_file.write_bytes(payload_bytes)
        except OSError as exc:
            logger.warning("Local archive write failed for %s: %s", scan_id, exc)
            local_file = None

        # 1. Try IBM Cloudant if configured
        if self.settings.ibm_cloudant_url and self.settings.ibm_cloudant_api_key:
            cloudant_status = self._push_to_ibm_cloudant(scan_id, bundle)
            if cloudant_status.synced:
                return cloudant_status

        # 2. Try IBM Cloud Object Storage (S3 HMAC SigV4) if configured
        if (
            self.settings.ibm_cos_endpoint
            and self.settings.ibm_cos_bucket
            and self.settings.ibm_cos_access_key
            and self.settings.ibm_cos_secret_key
        ):
            cos_status = self._push_to_ibm_cos(scan_id, payload_bytes)
            if cos_status.synced:
                return cos_status

        if local_file is not None:
            try:
                display_loc = str(local_file.relative_to(self.settings.project_root))
            except ValueError:
                display_loc = str(local_file)
            return CloudSyncStatus(
                provider="local-mirror",
                synced=True,
                location=display_loc,
                details="IBM Cloud credentials not configured; archived safely in local cloud mirror.",
            )

        return CloudSyncStatus(
            provider="local-mirror",
            synced=False,
            details="IBM Cloud not configured and local archive write failed; scan results in memory only.",
        )

    def _get_ibm_iam_token(self, api_key: str) -> str:
        resp = requests.post(
            "https://iam.cloud.ibm.com/identity/token",
            data={
                "grant_type": "urn:ibm:params:oauth:grant-type:apikey",
                "apikey": api_key,
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=10,
        )
        resp.raise_for_status()
        return str(resp.json()["access_token"])

    def _push_to_ibm_cloudant(self, scan_id: str, bundle: dict[str, Any]) -> CloudSyncStatus:
        try:
            token = self._get_ibm_iam_token(self.settings.ibm_cloudant_api_key)
            base_url = self.settings.ibm_cloudant_url.rstrip("/")
            db_name = self.settings.ibm_cloudant_db
            doc = {"_id": scan_id, **bundle}
            resp = requests.post(
                f"{base_url}/{db_name}",
                json=doc,
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                timeout=10,
            )
            resp.raise_for_status()
            return CloudSyncStatus(
                provider="ibm-cloudant",
                synced=True,
                location=f"{base_url}/{db_name}/{scan_id}",
                details="Synced SBOM + in-toto DSSE attestation to IBM Cloudant.",
            )
        except Exception as exc:
            logger.warning("IBM Cloudant sync failed (%s); falling back to local mirror.", exc)
            return CloudSyncStatus(
                provider="local-mirror",
                synced=False,
                details=f"IBM Cloudant unreachable ({exc}); local mirror retained.",
            )

    def _push_to_ibm_cos(self, scan_id: str, payload_bytes: bytes) -> CloudSyncStatus:
        """Upload bundle via AWS Signature V4 compatible with IBM Cloud Object Storage."""
        try:
            endpoint = self.settings.ibm_cos_endpoint.rstrip("/")
            parsed = urlparse(endpoint)
            host = parsed.netloc
            bucket = self.settings.ibm_cos_bucket
            object_key = f"scans/{scan_id}/bundle.intoto.json"
            canonical_uri = f"/{bucket}/{object_key}"
            host_parts = host.split(".")
            region = host_parts[1] if len(host_parts) >= 3 and host_parts[0] == "s3" else "us-south"
            service = "s3"

            now = datetime.now(timezone.utc)
            amz_date = now.strftime("%Y%m%dT%H%M%SZ")
            date_stamp = now.strftime("%Y%m%d")
            payload_hash = hashlib.sha256(payload_bytes).hexdigest()

            canonical_headers = (
                f"host:{host}\n"
                f"x-amz-content-sha256:{payload_hash}\n"
                f"x-amz-date:{amz_date}\n"
            )
            signed_headers = "host;x-amz-content-sha256;x-amz-date"
            canonical_request = "\n".join(
                ["PUT", canonical_uri, "", canonical_headers, signed_headers, payload_hash]
            )
            credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
            string_to_sign = "\n".join(
                [
                    "AWS4-HMAC-SHA256",
                    amz_date,
                    credential_scope,
                    hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
                ]
            )

            def _sign(key: bytes, msg: str) -> bytes:
                return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

            k_date = _sign(("AWS4" + self.settings.ibm_cos_secret_key).encode("utf-8"), date_stamp)
            k_region = _sign(k_date, region)
            k_service = _sign(k_region, service)
            k_signing = _sign(k_service, "aws4_request")
            signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

            auth_header = (
                f"AWS4-HMAC-SHA256 Credential={self.settings.ibm_cos_access_key}/{credential_scope}, "
                f"SignedHeaders={signed_headers}, Signature={signature}"
            )
            resp = requests.put(
                f"{endpoint}{canonical_uri}",
                data=payload_bytes,
                headers={
                    "Authorization": auth_header,
                    "x-amz-date": amz_date,
                    "x-amz-content-sha256": payload_hash,
                    "Content-Type": "application/json",
                },
                timeout=10,
            )
            resp.raise_for_status()
            return CloudSyncStatus(
                provider="ibm-cos",
                synced=True,
                location=f"{endpoint}{canonical_uri}",
                details="Uploaded CycloneDX SBOM & in-toto DSSE attestation to IBM Cloud Object Storage.",
            )
        except Exception as exc:
            logger.warning("IBM COS upload failed (%s); falling back to local mirror.", exc)
            return CloudSyncStatus(
                provider="local-mirror",
                synced=False,
                details=f"IBM COS unreachable ({exc}); local mirror retained.",
            )
