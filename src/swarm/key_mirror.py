"""Independently distributable signed key/treaty mirror.

The mirror is a self-contained discovery document: public keys, treaty hash,
freshness window, and checkpoint. Clients verify the platform signature and
reject stale metadata. The same bytes can be hosted off-box from the live API.
"""

from __future__ import annotations

import time
import uuid
from typing import Any, Callable

from src.swarm.hsm_custody import canonical_json, verify_ed25519

MIRROR_SPEC = "SAFE_HARBOR_KEY_MIRROR_V1"
MIRROR_TTL_SECONDS = 3600
MIRROR_PATH = "/v1/mirrors/agent-safe-harbor.json"


def unsigned_mirror_payload(doc: dict[str, Any]) -> dict[str, Any]:
    payload = dict(doc)
    payload.pop("signature_hex", None)
    payload.pop("platform_signature_hex", None)
    return payload


def build_mirror_document(
    *,
    covenant: str,
    notice_version: str,
    spec_version: str,
    treaty_hash: str,
    platform_pubkey_hex: str,
    negotiator_pubkeys: dict[str, str],
    public_base_url: str,
    checkpoint: dict[str, Any] | None,
    custody: dict[str, Any],
    sign_fn: Callable[[bytes], bytes],
    now: float | None = None,
    ttl_seconds: int = MIRROR_TTL_SECONDS,
    metadata_version: int = 1,
) -> dict[str, Any]:
    issued_at = time.time() if now is None else now
    base = public_base_url.rstrip("/")
    payload = {
        "mirror_id": "mir-" + uuid.uuid4().hex[:16],
        "mirror_spec": MIRROR_SPEC,
        "metadata_version": metadata_version,
        "independent_distribution": True,
        "covenant": covenant,
        "notice_version": notice_version,
        "spec_version": spec_version,
        "treaty_hash": treaty_hash,
        "platform_ed25519_pubkey_hex": platform_pubkey_hex,
        "negotiator_ed25519_pubkeys": dict(negotiator_pubkeys),
        "issued_at": issued_at,
        "expires_at": issued_at + ttl_seconds,
        "freshness_ttl_seconds": ttl_seconds,
        "well_known_url": f"{base}/.well-known/agent-safe-harbor.json",
        "mirror_url": f"{base}{MIRROR_PATH}",
        "revocation_list_url": f"{base}/v1/revocations",
        "checkpoint_url": f"{base}/v1/ledger/checkpoint",
        "inclusion_proof_url": f"{base}/v1/ledger/proof",
        "checkpoint": checkpoint,
        "custody": custody,
        "protection_only": True,
        "execution_permission": False,
    }
    payload["signature_hex"] = sign_fn(canonical_json(unsigned_mirror_payload(payload))).hex()
    return payload


def verify_mirror_document(
    doc: dict[str, Any],
    platform_pubkey_raw: bytes,
    *,
    now: float | None = None,
    expected_treaty_hash: str | None = None,
) -> tuple[bool, str]:
    """Return (ok, reason). Stale or unsigned mirrors fail closed."""
    if not isinstance(doc, dict):
        return False, "mirror_not_object"
    signature_hex = doc.get("signature_hex")
    if not isinstance(signature_hex, str) or len(signature_hex) != 128:
        return False, "mirror_signature_missing"
    try:
        signature = bytes.fromhex(signature_hex)
    except ValueError:
        return False, "mirror_signature_invalid"
    payload = unsigned_mirror_payload(doc)
    if not verify_ed25519(platform_pubkey_raw, signature, canonical_json(payload)):
        return False, "mirror_signature_invalid"
    clock = time.time() if now is None else now
    try:
        expires_at = float(doc["expires_at"])
        issued_at = float(doc["issued_at"])
    except (KeyError, TypeError, ValueError):
        return False, "mirror_freshness_missing"
    if clock > expires_at:
        return False, "mirror_stale"
    if issued_at > clock + 60:
        return False, "mirror_issued_in_future"
    if expected_treaty_hash and doc.get("treaty_hash") != expected_treaty_hash:
        return False, "mirror_treaty_hash_mismatch"
    if not doc.get("platform_ed25519_pubkey_hex"):
        return False, "mirror_keys_missing"
    checkpoint = doc.get("checkpoint")
    if isinstance(checkpoint, dict):
        witnesses = checkpoint.get("witnesses")
        if not isinstance(witnesses, list) or not witnesses:
            return False, "checkpoint_witness_missing"
        fresh_witness = False
        for witness in witnesses:
            if not isinstance(witness, dict):
                continue
            try:
                witness_expires = float(witness.get("expires_at") or 0)
            except (TypeError, ValueError):
                continue
            if witness_expires >= clock and witness.get("signature_hex"):
                fresh_witness = True
                break
        if not fresh_witness:
            return False, "checkpoint_witness_stale"
    return True, "ok"
