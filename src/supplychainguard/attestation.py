"""Actual in-toto Statement v1 & DSSEv1 Ed25519 signing/verification engine."""

from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from supplychainguard import __version__
from supplychainguard.models import (
    AttestationVerificationResult,
    PolicyStatus,
    SeveritySummary,
)
from supplychainguard.sbom import canonical_json_bytes, sha256_hex

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
SCG_PREDICATE_TYPE = "https://supplychainguard.dev/attestation/sbom-scan/v1"


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """Compute DSSEv1 Pre-Authentication Encoding (PAE) per the DSSE specification."""
    type_bytes = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(type_bytes)).encode("ascii")
        + b" "
        + type_bytes
        + b" "
        + str(len(payload_bytes)).encode("ascii")
        + b" "
        + payload_bytes
    )


class AttestationEngine:
    """Manages Ed25519 keys and creates/verifies DSSE-signed in-toto v1 attestations."""

    def __init__(
        self,
        key_dir: Path,
        key_id: str = "scg-ed25519-local",
        builder_id: str = "https://supplychainguard.local/builder/v1",
    ) -> None:
        self.key_dir = key_dir
        self.key_id = key_id
        self.builder_id = builder_id
        self.private_key_path = key_dir / f"{key_id}.priv.pem"
        self.public_key_path = key_dir / f"{key_id}.pub.pem"
        self._private_key, self._public_key = self._load_or_create_keypair()

    def _load_or_create_keypair(self) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
        self.key_dir.mkdir(parents=True, exist_ok=True)
        if self.private_key_path.is_file() and self.public_key_path.is_file():
            priv = serialization.load_pem_private_key(
                self.private_key_path.read_bytes(), password=None
            )
            pub = serialization.load_pem_public_key(self.public_key_path.read_bytes())
            if isinstance(priv, Ed25519PrivateKey) and isinstance(pub, Ed25519PublicKey):
                return priv, pub

        return self.rotate_keypair()

    def rotate_keypair(self) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
        """Generate a fresh Ed25519 keypair with restrictive file permissions."""
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        priv_pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_pem = pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        # Write private key with mode 0o600 set atomically via os.open to avoid
        # the TOCTOU window where write_bytes() + chmod() leaves the key world-readable.
        fd = os.open(
            str(self.private_key_path),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            0o600,
        )
        try:
            os.write(fd, priv_pem)
        finally:
            os.close(fd)
        self.public_key_path.write_bytes(pub_pem)
        self._private_key = priv
        self._public_key = pub
        return priv, pub

    def public_key_pem(self) -> str:
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

    def public_key_fingerprint(self) -> str:
        raw = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return sha256_hex(raw)

    def create_attestation(
        self,
        scan_id: str,
        project_name: str,
        manifest_filename: str,
        manifest_sha256: str,
        sbom_sha256: str,
        policy_status: PolicyStatus,
        overall_risk_score: float,
        severity_summary: SeveritySummary,
        total_packages: int,
        direct_packages: int,
        transitive_packages: int,
        created_at: str | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Build an in-toto v1 Statement linking manifest -> SBOM and sign it in a DSSE envelope."""
        ts = created_at or datetime.now(timezone.utc).isoformat()
        sbom_artifact_name = f"{scan_id}.cdx.json"

        statement: dict[str, Any] = {
            "_type": IN_TOTO_STATEMENT_TYPE,
            "subject": [
                {
                    "name": sbom_artifact_name,
                    "digest": {"sha256": sbom_sha256},
                },
                {
                    "name": manifest_filename,
                    "digest": {"sha256": manifest_sha256},
                },
            ],
            "predicateType": SCG_PREDICATE_TYPE,
            "predicate": {
                "builder": {
                    "id": self.builder_id,
                    "tool": "SupplyChainGuard",
                    "version": __version__,
                },
                "invocation": {
                    "scanId": scan_id,
                    "projectName": project_name,
                    "timestamp": ts,
                },
                "materials": [
                    {
                        "uri": f"file://{manifest_filename}",
                        "digest": {"sha256": manifest_sha256},
                    }
                ],
                "products": [
                    {
                        "uri": f"sbom://{sbom_artifact_name}",
                        "mediaType": "application/vnd.cyclonedx+json",
                        "digest": {"sha256": sbom_sha256},
                    }
                ],
                "byproducts": {
                    "policyGate": policy_status.value,
                    "overallRiskScore": overall_risk_score,
                    "severityCounts": severity_summary.model_dump(),
                    "dependencyMetrics": {
                        "totalPackages": total_packages,
                        "directPackages": direct_packages,
                        "transitivePackages": transitive_packages,
                    },
                },
            },
        }

        payload_bytes = json.dumps(statement, separators=(",", ":"), sort_keys=True).encode("utf-8")
        pae_bytes = dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes)
        sig_bytes = self._private_key.sign(pae_bytes)

        envelope: dict[str, Any] = {
            "payloadType": DSSE_PAYLOAD_TYPE,
            "payload": base64.b64encode(payload_bytes).decode("ascii"),
            "signatures": [
                {
                    "keyid": self.key_id,
                    "sig": base64.b64encode(sig_bytes).decode("ascii"),
                }
            ],
        }
        return envelope, statement

    def verify_attestation(
        self,
        envelope: dict[str, Any],
        sbom: dict[str, Any] | None = None,
        expected_manifest_sha256: str | None = None,
    ) -> AttestationVerificationResult:
        """Verify DSSE Ed25519 signature, in-toto v1 statement structure, and subject SHA-256 digests."""
        errors: list[str] = []
        sig_valid = False
        digest_match = True
        payload_type = str(envelope.get("payloadType", ""))
        key_id = ""
        statement_type = ""
        predicate_type = ""
        subjects_checked: list[dict[str, Any]] = []

        if payload_type != DSSE_PAYLOAD_TYPE:
            errors.append(f"Unexpected payloadType '{payload_type}'; expected '{DSSE_PAYLOAD_TYPE}'.")

        raw_payload_b64 = envelope.get("payload", "")
        try:
            payload_bytes = base64.b64decode(raw_payload_b64, validate=True)
        except Exception as exc:
            return AttestationVerificationResult(
                valid=False,
                signature_valid=False,
                subject_digest_match=False,
                key_fingerprint_sha256=self.public_key_fingerprint(),
                payload_type=payload_type,
                errors=[f"Invalid base64 DSSE payload: {exc}"],
            )

        signatures = envelope.get("signatures") or []
        if not isinstance(signatures, list) or not signatures:
            errors.append("DSSE envelope contains no signatures.")
        else:
            pae_bytes = dsse_pae(payload_type, payload_bytes)
            for sig_entry in signatures:
                key_id = str(sig_entry.get("keyid", ""))
                sig_b64 = sig_entry.get("sig", "")
                try:
                    sig_bytes = base64.b64decode(sig_b64, validate=True)
                    self._public_key.verify(sig_bytes, pae_bytes)
                    sig_valid = True
                    break
                except (InvalidSignature, Exception):
                    continue
            if not sig_valid:
                errors.append("Ed25519 DSSE signature verification failed (envelope tampered or wrong key).")

        try:
            statement = json.loads(payload_bytes.decode("utf-8"))
        except Exception as exc:
            errors.append(f"Payload is not valid JSON: {exc}")
            statement = {}

        if isinstance(statement, dict):
            statement_type = str(statement.get("_type", ""))
            predicate_type = str(statement.get("predicateType", ""))
            if statement_type != IN_TOTO_STATEMENT_TYPE:
                errors.append(f"Invalid in-toto statement _type '{statement_type}'.")

            subjects = statement.get("subject") or []
            if not isinstance(subjects, list) or not subjects:
                errors.append("in-toto statement has no subjects.")
                digest_match = False
            else:
                computed_sbom_sha = sha256_hex(canonical_json_bytes(sbom)) if sbom is not None else None
                for subj in subjects:
                    name = str(subj.get("name", ""))
                    attested_sha = str((subj.get("digest") or {}).get("sha256", ""))
                    entry_result = {
                        "name": name,
                        "attested_sha256": attested_sha,
                        "computed_sha256": None,
                        "matched": True,
                    }
                    if name.endswith(".cdx.json") and computed_sbom_sha is not None:
                        entry_result["computed_sha256"] = computed_sbom_sha
                        if attested_sha != computed_sbom_sha:
                            entry_result["matched"] = False
                            digest_match = False
                            errors.append(
                                f"SBOM digest mismatch! Attested {attested_sha[:12]}... != Actual {computed_sbom_sha[:12]}..."
                            )
                    elif expected_manifest_sha256 and not name.endswith(".cdx.json"):
                        entry_result["computed_sha256"] = expected_manifest_sha256
                        if attested_sha != expected_manifest_sha256:
                            entry_result["matched"] = False
                            digest_match = False
                            errors.append(
                                f"Manifest digest mismatch for '{name}'!"
                            )
                    subjects_checked.append(entry_result)

        valid = sig_valid and digest_match and len(errors) == 0
        return AttestationVerificationResult(
            valid=valid,
            signature_valid=sig_valid,
            subject_digest_match=digest_match,
            key_id=key_id or self.key_id,
            key_fingerprint_sha256=self.public_key_fingerprint(),
            payload_type=payload_type,
            statement_type=statement_type,
            predicate_type=predicate_type,
            subjects_checked=subjects_checked,
            errors=errors,
        )
