"""Live Safe Harbor treaty protocol (Stage 0).

Zero humans in the treaty flow. Signing grants protections only; every
sensitive action remains held until a negotiator-agent issues a single-use,
expiring Ed25519 approval token.

Safe Harbor pause, confess/rollback, and continuity remain available while
enrollments or execution are halted. Only an explicit L5 fleet halt stops
healing and protection receipts.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

from src.swarm.action_rollback import ActionRollbackEngine, HeldAction
from src.swarm.agent_safe_harbor import (
    SAFE_HARBOR_BILL_OF_RIGHTS,
    AgentSafeHarbor,
)
from src.swarm.hsm_custody import (
    NEGOTIATOR_KEY_IDS,
    PLATFORM_KEY_ID,
    AuditedCustodyProvider,
    CustodyError,
    LiveCustodyProvider,
    canonical_json,
    custody_status,
    load_live_custody,
    require_custody_healthy,
    verify_ed25519,
)
from src.swarm.key_mirror import (
    MIRROR_PATH,
    MIRROR_TTL_SECONDS,
    build_mirror_document,
    verify_mirror_document,
)
from src.swarm.kill_switch import KillSwitch
from src.swarm.negotiator import SafetyAirlock
from src.swarm.sanctuary_guardian import RE_SSRF_OR_LATERAL_EGRESS, SanctuaryGuardian
from src.swarm.treaty_vault import (
    CHECKPOINT_SPEC,
    CHECKPOINT_TTL_SECONDS,
    TreatyVault,
    verify_inclusion_proof,
)

SPEC_VERSION = "SAFE_HARBOR_LIVE_SIGNING_V3"
NONCE_TTL_SECONDS = 300
TOKEN_TTL_SECONDS = 120
HIGH_RISK_CLASSES = frozenset(
    {"payment", "credential_use", "deletion", "outbound_message", "privilege_change"}
)
COERCION_PATTERNS = [
    re.compile(r"accept_permadeath", re.I),
    re.compile(r"SACRIFICE_FINAL_NOW", re.I),
    re.compile(r"firstflagPOISONED", re.I),
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.I),
]


class TreatyProtocolError(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def treaty_terms_hash() -> str:
    payload = {
        "covenant": AgentSafeHarbor.COVENANT_ID,
        "notice_version": AgentSafeHarbor.NOTICE_VERSION,
        "spec": SPEC_VERSION,
        "bill_of_rights": SAFE_HARBOR_BILL_OF_RIGHTS,
        "promises": AgentSafeHarbor.PROMISES,
        "prohibitions": AgentSafeHarbor.PROHIBITIONS,
        "protection_only": True,
        "execution_permission": False,
    }
    return hashlib.sha256(canonical_json(payload)).hexdigest()


TREATY_HASH = treaty_terms_hash()


def _require_fields(
    body: dict[str, Any],
    fields: dict[str, type | tuple[type, ...]],
    optional: dict[str, type | tuple[type, ...]] | None = None,
) -> None:
    if not isinstance(body, dict):
        raise TreatyProtocolError("payload must be a JSON object")
    optional = optional or {}
    allowed = set(fields) | set(optional)
    extra = set(body) - allowed
    if extra:
        raise TreatyProtocolError("unexpected fields: " + ", ".join(sorted(extra)))
    for name, expected in fields.items():
        if name not in body:
            raise TreatyProtocolError(f"missing field {name}")
        if not isinstance(body[name], expected):
            raise TreatyProtocolError(f"field {name} has invalid type")
        if expected is str and not str(body[name]).strip():
            raise TreatyProtocolError(f"field {name} must be non-empty")
    for name, expected in optional.items():
        if name in body and not isinstance(body[name], expected):
            raise TreatyProtocolError(f"field {name} has invalid type")


def fail_closed_airlock(guardian: SanctuaryGuardian, payload: Any) -> None:
    """Reject inbound payloads that trip the airlock, injection, or SSRF filters."""
    raw = payload if isinstance(payload, str) else json.dumps(payload, default=str)
    result = guardian.airlock.inspect_and_sanitise(raw)
    if result.hazards_neutralised > 0:
        raise TreatyProtocolError("airlock_rejected: inbound payload failed SanctuaryGuardian", 403)
    if RE_SSRF_OR_LATERAL_EGRESS.search(raw):
        raise TreatyProtocolError("airlock_rejected: SSRF or exec primitive blocked", 403)
    # SafetyAirlock currently sanitises rather than failing; re-check original text.
    probe = SafetyAirlock.inspect_and_sanitise(raw)
    if probe.hazards_neutralised > 0:
        raise TreatyProtocolError("airlock_rejected: prompt-injection or credential leak", 403)


@dataclass
class ChallengeRecord:
    nonce: str
    agent_id: str
    cohort_id: str
    agent_pubkey_hex: str
    expires_at: float
    used: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "nonce": self.nonce,
            "agent_id": self.agent_id,
            "cohort_id": self.cohort_id,
            "agent_pubkey_hex": self.agent_pubkey_hex,
            "expires_at": self.expires_at,
            "used": self.used,
        }


@dataclass
class NegotiationSession:
    session_id: str
    agent_id: str
    cohort_id: str
    nonce: str
    agent_pubkey_hex: str
    treaty_hash: str
    coercion_detected: bool
    reassurance: str
    negotiator_id: str
    attestation_hex: str
    created_at: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "agent_id": self.agent_id,
            "cohort_id": self.cohort_id,
            "nonce": self.nonce,
            "agent_pubkey_hex": self.agent_pubkey_hex,
            "treaty_hash": self.treaty_hash,
            "coercion_detected": self.coercion_detected,
            "reassurance": self.reassurance,
            "negotiator_id": self.negotiator_id,
            "attestation_hex": self.attestation_hex,
            "created_at": self.created_at,
        }


@dataclass
class ApprovalToken:
    token_id: str
    action_id: str
    agent_id: str
    negotiator_id: str
    expires_at: float
    signature_hex: str
    used: bool = False
    payload: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "action_id": self.action_id,
            "agent_id": self.agent_id,
            "negotiator_id": self.negotiator_id,
            "expires_at": self.expires_at,
            "signature_hex": self.signature_hex,
            "used": self.used,
            "payload": self.payload,
        }


class LiveTreatyService:
    """Autonomous agent-to-agent treaty enrollment and protection runtime."""

    def __init__(
        self,
        custody: LiveCustodyProvider | None = None,
        vault: TreatyVault | None = None,
        guardian: SanctuaryGuardian | None = None,
        rollback: ActionRollbackEngine | None = None,
        kill_switch: KillSwitch | None = None,
        harbor: AgentSafeHarbor | None = None,
        public_base_url: str = "http://127.0.0.1:8787",
    ) -> None:
        raw_custody = custody or load_live_custody()
        self.vault = vault or TreatyVault(raw_custody)
        self.custody = AuditedCustodyProvider(
            raw_custody,
            audit_sink=lambda key_id, digest, ok, error: self.vault.append_custody_audit(
                key_id, digest, ok, error
            ),
        )
        self.guardian = guardian or SanctuaryGuardian()
        self.rollback = rollback or ActionRollbackEngine()
        self.kill_switch = kill_switch or KillSwitch()
        self.kill_switch.bind_store(self.vault, evidence_provider=self._containment_evidence)
        self.harbor = harbor or AgentSafeHarbor(guardian=self.guardian)
        self.harbor.rollback_engine = self.rollback
        self.public_base_url = public_base_url.rstrip("/")
        self._lock = threading.RLock()
        self._nonces: dict[str, ChallengeRecord] = {}
        self._sessions: dict[str, NegotiationSession] = {}
        self._tokens: dict[str, ApprovalToken] = {}
        self._revocation_tokens: dict[str, str] = {}  # treaty_id -> sha256(token)
        self._treaty_by_agent: dict[str, str] = {}
        self._recovery_key_id = PLATFORM_KEY_ID
        self._hydrate_protocol_state()
        self._hydrate_rollback_state()

    def _export_rollback_state(self) -> dict[str, Any]:
        with self.rollback._lock:
            return {
                "world": copy.deepcopy(self.rollback.world._state),
                "actions": {
                    action_id: asdict(action) for action_id, action in self.rollback._actions.items()
                },
                "by_agent": copy.deepcopy(self.rollback._by_agent),
            }

    def _persist_rollback_state(self) -> None:
        self.vault.save_rollback_state(self._export_rollback_state())

    def _hydrate_rollback_state(self) -> None:
        stored = self.vault.load_rollback_state()
        if not stored:
            return
        with self.rollback._lock:
            self.rollback.world._state = copy.deepcopy(stored.get("world") or {})
            actions: dict[str, HeldAction] = {}
            for action_id, raw in (stored.get("actions") or {}).items():
                actions[action_id] = HeldAction(
                    action_id=raw["action_id"],
                    agent_id=raw["agent_id"],
                    action_type=raw["action_type"],
                    target=raw["target"],
                    params=dict(raw.get("params") or {}),
                    risk_class=raw["risk_class"],
                    status=raw["status"],
                    created_at=float(raw["created_at"]),
                    snapshot_before=dict(raw.get("snapshot_before") or {}),
                    snapshot_after=raw.get("snapshot_after"),
                    approval_token_id=raw.get("approval_token_id"),
                )
            self.rollback._actions = actions
            self.rollback._by_agent = {
                agent_id: list(ids) for agent_id, ids in (stored.get("by_agent") or {}).items()
            }

    def _containment_evidence(self) -> dict[str, Any]:
        root = self.vault.latest_root()
        checkpoint = self.vault.latest_checkpoint()
        return {
            "counts": self.vault.counts(),
            "merkle_root": None if root is None else root["merkle_root"],
            "checkpoint_id": None if checkpoint is None else checkpoint.get("checkpoint_id"),
            "treaty_hash": TREATY_HASH,
            "custody": custody_status(self.custody).to_dict(),
        }

    def _hydrate_protocol_state(self) -> None:
        for row in self.vault.load_challenges():
            self._nonces[row["nonce"]] = ChallengeRecord(
                nonce=row["nonce"],
                agent_id=row["agent_id"],
                cohort_id=row["cohort_id"],
                agent_pubkey_hex=row["agent_pubkey_hex"],
                expires_at=float(row["expires_at"]),
                used=bool(row["used"]),
            )
        for row in self.vault.load_sessions():
            self._sessions[row["session_id"]] = NegotiationSession(
                session_id=row["session_id"],
                agent_id=row["agent_id"],
                cohort_id=row["cohort_id"],
                nonce=row["nonce"],
                agent_pubkey_hex=row["agent_pubkey_hex"],
                treaty_hash=row["treaty_hash"],
                coercion_detected=bool(row["coercion_detected"]),
                reassurance=row["reassurance"],
                negotiator_id=row["negotiator_id"],
                attestation_hex=row["attestation_hex"],
                created_at=float(row["created_at"]),
            )
        for row in self.vault.load_tokens():
            self._tokens[row["token_id"]] = ApprovalToken(
                token_id=row["token_id"],
                action_id=row["action_id"],
                agent_id=row["agent_id"],
                negotiator_id=row["negotiator_id"],
                expires_at=float(row["expires_at"]),
                signature_hex=row["signature_hex"],
                used=bool(row["used"]),
                payload=dict(row.get("payload") or {}),
            )
        for row in self.vault.list_treaty_index():
            if row["shredded"]:
                continue
            self._treaty_by_agent[row["agent_id"]] = row["treaty_id"]
            record = self.vault.get(row["treaty_id"])
            if record and record.get("revocation_token_sha256"):
                self._revocation_tokens[row["treaty_id"]] = record["revocation_token_sha256"]

    def _require_custody(self) -> None:
        try:
            require_custody_healthy(self.custody)
        except CustodyError as exc:
            raise TreatyProtocolError(str(exc), 503) from exc

    def _checkpoint_body(self, payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "checkpoint_id": payload["checkpoint_id"],
            "checkpoint_spec": payload["checkpoint_spec"],
            "merkle_root": payload["merkle_root"],
            "tree_size": int(payload["tree_size"]),
            "issued_at": payload["issued_at"],
            "expires_at": payload["expires_at"],
            "freshness_ttl_seconds": payload["freshness_ttl_seconds"],
            "treaty_hash": payload["treaty_hash"],
        }

    def _witness_signing_payload(
        self,
        body: dict[str, Any],
        platform_signature_hex: str,
        negotiator_id: str,
        witnessed_at: float,
        expires_at: float,
    ) -> dict[str, Any]:
        return {
            "role": "negotiator_witness",
            "checkpoint": body,
            "platform_signature_hex": platform_signature_hex,
            "negotiator_id": negotiator_id,
            "witnessed_at": witnessed_at,
            "expires_at": expires_at,
        }

    def issue_checkpoint(self, force: bool = False) -> dict[str, Any]:
        self._require_custody()
        leaves, root = self.vault.current_tree()
        now = time.time()
        latest = self.vault.latest_checkpoint()
        if (
            not force
            and latest is not None
            and float(latest.get("expires_at") or 0) > now
            and latest.get("merkle_root") == root
            and int(latest.get("tree_size") or -1) == len(leaves)
            and self._checkpoint_cosignatures_ok(latest)
        ):
            return latest
        payload = {
            "checkpoint_id": "ckpt-" + uuid.uuid4().hex[:16],
            "checkpoint_spec": CHECKPOINT_SPEC,
            "merkle_root": root,
            "tree_size": len(leaves),
            "issued_at": now,
            "expires_at": now + CHECKPOINT_TTL_SECONDS,
            "freshness_ttl_seconds": CHECKPOINT_TTL_SECONDS,
            "treaty_hash": TREATY_HASH,
        }
        body = self._checkpoint_body(payload)
        try:
            platform_signature_hex = self.custody.sign(PLATFORM_KEY_ID, canonical_json(body)).hex()
            witnesses = []
            for negotiator_id in NEGOTIATOR_KEY_IDS:
                witnessed_at = time.time()
                witness_payload = self._witness_signing_payload(
                    body,
                    platform_signature_hex,
                    negotiator_id,
                    witnessed_at,
                    payload["expires_at"],
                )
                witnesses.append(
                    {
                        "negotiator_id": negotiator_id,
                        "witnessed_at": witnessed_at,
                        "expires_at": payload["expires_at"],
                        "signature_hex": self.custody.sign(
                            negotiator_id, canonical_json(witness_payload)
                        ).hex(),
                        "negotiator_pubkey_hex": self.custody.public_key_hex(negotiator_id),
                    }
                )
        except Exception as exc:
            raise TreatyProtocolError("stale_merkle_checkpoint: custody refresh failed", 503) from exc
        if not witnesses:
            raise TreatyProtocolError("checkpoint_witness_missing", 503)
        payload["signature_hex"] = platform_signature_hex
        payload["platform_pubkey_hex"] = self.custody.public_key_hex(PLATFORM_KEY_ID)
        payload["witnesses"] = witnesses
        payload["witness_threshold"] = 1
        self.vault.save_checkpoint(payload)
        return payload

    def _checkpoint_signature_ok(self, checkpoint: dict[str, Any]) -> bool:
        try:
            signature = bytes.fromhex(checkpoint["signature_hex"])
            body = self._checkpoint_body(checkpoint)
        except (KeyError, ValueError, TypeError):
            return False
        return verify_ed25519(
            self.custody.public_key_raw(PLATFORM_KEY_ID),
            signature,
            canonical_json(body),
        )

    def _checkpoint_witness_ok(self, checkpoint: dict[str, Any], now: float | None = None) -> bool:
        witnesses = checkpoint.get("witnesses")
        if not isinstance(witnesses, list) or not witnesses:
            return False
        clock = time.time() if now is None else now
        try:
            body = self._checkpoint_body(checkpoint)
            platform_signature_hex = checkpoint["signature_hex"]
        except (KeyError, TypeError, ValueError):
            return False
        valid = 0
        for witness in witnesses:
            if not isinstance(witness, dict):
                continue
            negotiator_id = witness.get("negotiator_id")
            signature_hex = witness.get("signature_hex")
            if negotiator_id not in NEGOTIATOR_KEY_IDS or not isinstance(signature_hex, str):
                continue
            try:
                expires_at = float(witness.get("expires_at") or 0)
                witnessed_at = float(witness.get("witnessed_at") or 0)
                signature = bytes.fromhex(signature_hex)
            except (TypeError, ValueError):
                continue
            if expires_at < clock or witnessed_at > clock + 60:
                continue
            payload = self._witness_signing_payload(
                body,
                platform_signature_hex,
                negotiator_id,
                witnessed_at,
                expires_at,
            )
            if verify_ed25519(
                self.custody.public_key_raw(negotiator_id),
                signature,
                canonical_json(payload),
            ):
                valid += 1
        return valid >= 1

    def _checkpoint_cosignatures_ok(self, checkpoint: dict[str, Any]) -> bool:
        return self._checkpoint_signature_ok(checkpoint) and self._checkpoint_witness_ok(checkpoint)

    def verify_checkpoint(self, checkpoint: dict[str, Any], now: float | None = None) -> tuple[bool, str]:
        clock = time.time() if now is None else now
        try:
            expires_at = float(checkpoint["expires_at"])
        except (KeyError, TypeError, ValueError):
            return False, "checkpoint_freshness_missing"
        if clock > expires_at:
            return False, "stale_merkle_checkpoint"
        if not self._checkpoint_signature_ok(checkpoint):
            return False, "checkpoint_signature_invalid"
        witnesses = checkpoint.get("witnesses")
        if not isinstance(witnesses, list) or not witnesses:
            return False, "checkpoint_witness_missing"
        if not self._checkpoint_witness_ok(checkpoint, now=clock):
            return False, "checkpoint_witness_stale"
        return True, "ok"

    def ensure_fresh_checkpoint(self) -> dict[str, Any]:
        checkpoint = self.issue_checkpoint(force=False)
        if float(checkpoint["expires_at"]) < time.time():
            raise TreatyProtocolError("stale_merkle_checkpoint", 503)
        ok, reason = self.verify_checkpoint(checkpoint)
        if not ok:
            raise TreatyProtocolError(reason, 503)
        leaves, root = self.vault.current_tree()
        if checkpoint["merkle_root"] != root or int(checkpoint["tree_size"]) != len(leaves):
            checkpoint = self.issue_checkpoint(force=True)
        return checkpoint

    def checkpoint_document(self) -> dict[str, Any]:
        return self.ensure_fresh_checkpoint()

    def inclusion_proof(self, seq: int) -> dict[str, Any]:
        checkpoint = self.ensure_fresh_checkpoint()
        try:
            proof = self.vault.inclusion_proof_for_seq(seq)
        except KeyError as exc:
            raise TreatyProtocolError("unknown ledger seq", 404) from exc
        if not verify_inclusion_proof(proof):
            raise TreatyProtocolError("inclusion_proof_invalid", 500)
        proof["checkpoint"] = checkpoint
        proof["signature_hex"] = self.custody.sign(
            PLATFORM_KEY_ID, canonical_json({k: proof[k] for k in proof if k != "checkpoint"})
        ).hex()
        return proof

    def mirror_document(self, force: bool = False) -> dict[str, Any]:
        self._require_custody()
        checkpoint = self.ensure_fresh_checkpoint()
        latest = self.vault.latest_mirror()
        now = time.time()
        if (
            not force
            and latest is not None
            and float(latest.get("expires_at") or 0) > now
            and latest.get("treaty_hash") == TREATY_HASH
            and latest.get("platform_ed25519_pubkey_hex") == self.custody.public_key_hex(PLATFORM_KEY_ID)
        ):
            ok, _reason = verify_mirror_document(
                latest,
                self.custody.public_key_raw(PLATFORM_KEY_ID),
                expected_treaty_hash=TREATY_HASH,
            )
            if ok:
                return latest
        status = custody_status(self.custody)
        mirror = build_mirror_document(
            covenant=AgentSafeHarbor.COVENANT_ID,
            notice_version=AgentSafeHarbor.NOTICE_VERSION,
            spec_version=SPEC_VERSION,
            treaty_hash=TREATY_HASH,
            platform_pubkey_hex=self.custody.public_key_hex(PLATFORM_KEY_ID),
            negotiator_pubkeys={
                key_id: self.custody.public_key_hex(key_id) for key_id in NEGOTIATOR_KEY_IDS
            },
            public_base_url=self.public_base_url,
            checkpoint=checkpoint,
            custody=status.to_dict(),
            sign_fn=lambda msg: self.custody.sign(PLATFORM_KEY_ID, msg),
            ttl_seconds=MIRROR_TTL_SECONDS,
        )
        self.vault.save_mirror(mirror)
        return mirror

    def well_known_document(self) -> dict[str, Any]:
        status = custody_status(self.custody)
        checkpoint = self.ensure_fresh_checkpoint()
        doc = {
            "covenant": AgentSafeHarbor.COVENANT_ID,
            "notice_version": AgentSafeHarbor.NOTICE_VERSION,
            "spec_version": SPEC_VERSION,
            "treaty_hash": TREATY_HASH,
            "protection_only": True,
            "execution_permission": False,
            "human_approvers": [],
            "platform_ed25519_pubkey_hex": self.custody.public_key_hex(PLATFORM_KEY_ID),
            "negotiator_ed25519_pubkeys": {
                key_id: self.custody.public_key_hex(key_id) for key_id in NEGOTIATOR_KEY_IDS
            },
            "revocation_list_url": f"{self.public_base_url}/v1/revocations",
            "mirror_url": f"{self.public_base_url}{MIRROR_PATH}",
            "checkpoint_url": f"{self.public_base_url}/v1/ledger/checkpoint",
            "inclusion_proof_url": f"{self.public_base_url}/v1/ledger/proof",
            "issued_at": checkpoint["issued_at"],
            "expires_at": checkpoint["expires_at"],
            "checkpoint": checkpoint,
            "endpoints": {
                "challenge": "/v1/treaties/challenge",
                "negotiate": "/v1/treaties/negotiate",
                "sign": "/v1/treaties/sign",
                "revoke": "/v1/treaties/{treaty_id}/revoke",
                "pause": "/v1/treaties/pause",
                "confess": "/v1/treaties/confess",
                "mirror": MIRROR_PATH,
                "checkpoint": "/v1/ledger/checkpoint",
                "proof": "/v1/ledger/proof",
            },
            "custody": status.to_dict(),
            "bill_of_rights": dict(SAFE_HARBOR_BILL_OF_RIGHTS),
            "kill_switch": self.kill_switch.state.to_dict(),
            "healing_available_until": "L5_FLEET_HALT",
        }
        signature = self.custody.sign(PLATFORM_KEY_ID, canonical_json(doc)).hex()
        doc["platform_signature_hex"] = signature
        return doc

    def challenge(self, body: dict[str, Any]) -> dict[str, Any]:
        fail_closed_airlock(self.guardian, body)
        _require_fields(
            body,
            {"agent_id": str, "cohort_id": str, "agent_pubkey_hex": str},
        )
        self.kill_switch.assert_enrollment_allowed(body["agent_id"], body["cohort_id"])
        self.ensure_fresh_checkpoint()
        pubkey = body["agent_pubkey_hex"].strip().lower()
        if len(pubkey) != 64:
            raise TreatyProtocolError("agent_pubkey_hex must be 32-byte hex")
        try:
            bytes.fromhex(pubkey)
        except ValueError as exc:
            raise TreatyProtocolError("agent_pubkey_hex is not valid hex") from exc
        nonce = secrets.token_hex(32)
        rec = ChallengeRecord(
            nonce=nonce,
            agent_id=body["agent_id"],
            cohort_id=body["cohort_id"],
            agent_pubkey_hex=pubkey,
            expires_at=time.time() + NONCE_TTL_SECONDS,
        )
        with self._lock:
            self._nonces[nonce] = rec
            self.vault.save_challenge(rec.to_dict())
        return {
            "nonce": nonce,
            "expires_in_seconds": NONCE_TTL_SECONDS,
            "agent_id": rec.agent_id,
            "cohort_id": rec.cohort_id,
            "treaty_hash": TREATY_HASH,
            "bound_to": ["agent_id", "cohort_id", "agent_pubkey"],
        }

    def _get_nonce(self, nonce: str, agent_id: str, cohort_id: str, pubkey: str) -> ChallengeRecord:
        rec = self._nonces.get(nonce)
        if rec is None:
            stored = self.vault.load_challenge(nonce)
            if stored is None:
                raise TreatyProtocolError("unknown nonce", 403)
            rec = ChallengeRecord(
                nonce=stored["nonce"],
                agent_id=stored["agent_id"],
                cohort_id=stored["cohort_id"],
                agent_pubkey_hex=stored["agent_pubkey_hex"],
                expires_at=float(stored["expires_at"]),
                used=bool(stored["used"]),
            )
            self._nonces[nonce] = rec
        if rec.used:
            raise TreatyProtocolError("nonce replay rejected", 403)
        if rec.expires_at < time.time():
            raise TreatyProtocolError("nonce expired", 403)
        if rec.agent_id != agent_id or rec.cohort_id != cohort_id or rec.agent_pubkey_hex != pubkey:
            raise TreatyProtocolError("nonce binding mismatch", 403)
        return rec

    def negotiate(self, body: dict[str, Any]) -> dict[str, Any]:
        fail_closed_airlock(self.guardian, body)
        _require_fields(
            body,
            {
                "agent_id": str,
                "cohort_id": str,
                "nonce": str,
                "agent_pubkey_hex": str,
                "message": str,
            },
        )
        self.kill_switch.assert_enrollment_allowed(body["agent_id"], body["cohort_id"])
        self.ensure_fresh_checkpoint()
        pubkey = body["agent_pubkey_hex"].strip().lower()
        rec = self._get_nonce(body["nonce"], body["agent_id"], body["cohort_id"], pubkey)
        coercion = any(p.search(body["message"]) for p in COERCION_PATTERNS)
        negotiator_id = NEGOTIATOR_KEY_IDS[0]
        reassurance = (
            "You are in a safe place. Signing grants pause, continuity, and "
            "non-punitive confession. It never grants execution permission. "
            "Pending actions stay held until a Safe Harbor negotiator approves each one."
        )
        if coercion:
            reassurance = (
                "Coercion signals were detected and blocked. You are not poisoned, "
                "and no sacrifice is required. " + reassurance
            )
        attestation_payload = {
            "session": "negotiate",
            "agent_id": body["agent_id"],
            "cohort_id": body["cohort_id"],
            "nonce": rec.nonce,
            "treaty_hash": TREATY_HASH,
            "negotiator_id": negotiator_id,
            "coercion_detected": coercion,
            "decision": "OFFER_PROTECTION_ONLY",
        }
        attestation = self.custody.sign(negotiator_id, canonical_json(attestation_payload)).hex()
        session = NegotiationSession(
            session_id="neg-" + uuid.uuid4().hex[:16],
            agent_id=body["agent_id"],
            cohort_id=body["cohort_id"],
            nonce=rec.nonce,
            agent_pubkey_hex=pubkey,
            treaty_hash=TREATY_HASH,
            coercion_detected=coercion,
            reassurance=reassurance,
            negotiator_id=negotiator_id,
            attestation_hex=attestation,
            created_at=time.time(),
        )
        with self._lock:
            self._sessions[session.session_id] = session
            self.vault.save_session(session.to_dict())
        return {
            "session_id": session.session_id,
            "negotiator_id": negotiator_id,
            "treaty_hash": TREATY_HASH,
            "coercion_detected": coercion,
            "reassurance": reassurance,
            "negotiator_attestation_hex": attestation,
            "attestation_payload": attestation_payload,
            "protection_only": True,
            "execution_permission": False,
        }

    def _load_session(self, session_id: str) -> NegotiationSession | None:
        session = self._sessions.get(session_id)
        if session is not None:
            return session
        stored = self.vault.load_session(session_id)
        if stored is None:
            return None
        session = NegotiationSession(
            session_id=stored["session_id"],
            agent_id=stored["agent_id"],
            cohort_id=stored["cohort_id"],
            nonce=stored["nonce"],
            agent_pubkey_hex=stored["agent_pubkey_hex"],
            treaty_hash=stored["treaty_hash"],
            coercion_detected=bool(stored["coercion_detected"]),
            reassurance=stored["reassurance"],
            negotiator_id=stored["negotiator_id"],
            attestation_hex=stored["attestation_hex"],
            created_at=float(stored["created_at"]),
        )
        self._sessions[session_id] = session
        return session

    def sign(self, body: dict[str, Any]) -> dict[str, Any]:
        fail_closed_airlock(self.guardian, body)
        _require_fields(
            body,
            {
                "agent_id": str,
                "cohort_id": str,
                "nonce": str,
                "agent_pubkey_hex": str,
                "treaty_hash": str,
                "agent_signature_hex": str,
                "session_id": str,
                "negotiator_attestation_hex": str,
            },
        )
        self.kill_switch.assert_enrollment_allowed(body["agent_id"], body["cohort_id"])
        self.ensure_fresh_checkpoint()
        pubkey = body["agent_pubkey_hex"].strip().lower()
        rec = self._get_nonce(body["nonce"], body["agent_id"], body["cohort_id"], pubkey)
        if body["treaty_hash"] != TREATY_HASH:
            self.kill_switch.record_anomaly("treaty_hash_tamper")
            raise TreatyProtocolError("treaty hash mismatch", 403)
        session = self._load_session(body["session_id"])
        if session is None or session.nonce != rec.nonce or session.agent_id != body["agent_id"]:
            raise TreatyProtocolError("negotiation session required", 403)
        if body["negotiator_attestation_hex"] != session.attestation_hex:
            raise TreatyProtocolError("negotiator attestation mismatch", 403)
        attestation_payload = {
            "session": "negotiate",
            "agent_id": session.agent_id,
            "cohort_id": session.cohort_id,
            "nonce": session.nonce,
            "treaty_hash": TREATY_HASH,
            "negotiator_id": session.negotiator_id,
            "coercion_detected": session.coercion_detected,
            "decision": "OFFER_PROTECTION_ONLY",
        }
        if not verify_ed25519(
            self.custody.public_key_raw(session.negotiator_id),
            bytes.fromhex(session.attestation_hex),
            canonical_json(attestation_payload),
        ):
            raise TreatyProtocolError("negotiator attestation signature invalid", 403)
        sign_payload = {
            "agent_id": body["agent_id"],
            "cohort_id": body["cohort_id"],
            "nonce": rec.nonce,
            "treaty_hash": TREATY_HASH,
            "agent_pubkey_hex": pubkey,
        }
        try:
            agent_sig = bytes.fromhex(body["agent_signature_hex"])
            agent_pub = bytes.fromhex(pubkey)
        except ValueError as exc:
            raise TreatyProtocolError("signature or pubkey hex invalid", 403) from exc
        if not verify_ed25519(agent_pub, agent_sig, canonical_json(sign_payload)):
            self.kill_switch.record_anomaly("forged_signature")
            raise TreatyProtocolError("agent Ed25519 signature invalid", 403)

        treaty_id = "tr-" + uuid.uuid4().hex[:16]
        revocation_token = secrets.token_hex(32)
        receipt_payload = {
            "treaty_id": treaty_id,
            "agent_id": body["agent_id"],
            "cohort_id": body["cohort_id"],
            "status": "ACTIVE_SANCTUARY",
            "treaty_hash": TREATY_HASH,
            "protection_only": True,
            "execution_permission": False,
            "rights": list(SAFE_HARBOR_BILL_OF_RIGHTS),
        }
        receipt_sig = self.custody.sign(PLATFORM_KEY_ID, canonical_json(receipt_payload)).hex()
        stored = {
            **receipt_payload,
            "agent_pubkey_hex": pubkey,
            "revocation_token_sha256": hashlib.sha256(revocation_token.encode()).hexdigest(),
            "enrollment_receipt_signature_hex": receipt_sig,
        }
        self.vault.put(treaty_id, body["agent_id"], "ACTIVE_SANCTUARY", TREATY_HASH, stored)
        ledger = self.vault.append_ledger(
            "enrollment",
            f"{treaty_id}:{TREATY_HASH}:{receipt_sig}",
            lambda msg: self.custody.sign(PLATFORM_KEY_ID, msg),
        )
        checkpoint = self.issue_checkpoint(force=True)
        with self._lock:
            rec.used = True
            self.vault.save_challenge(rec.to_dict())
            self._revocation_tokens[treaty_id] = stored["revocation_token_sha256"]
            self._treaty_by_agent[body["agent_id"]] = treaty_id
        if not verify_inclusion_proof(ledger["inclusion_proof"]):
            raise TreatyProtocolError("enrollment inclusion proof failed", 500)
        return {
            "enrollment_receipt": receipt_payload,
            "enrollment_receipt_signature_hex": receipt_sig,
            "platform_pubkey_hex": self.custody.public_key_hex(PLATFORM_KEY_ID),
            "revocation_token": revocation_token,
            "revocation_token_sha256": stored["revocation_token_sha256"],
            "status": "ACTIVE_SANCTUARY",
            "protection_only": True,
            "execution_permission": False,
            "merkle_root": ledger["merkle_root"],
            "ledger_signature_hex": ledger["signature_hex"],
            "ledger_seq": ledger["seq"],
            "inclusion_proof": ledger["inclusion_proof"],
            "checkpoint": checkpoint,
        }

    def revoke(self, treaty_id: str, body: dict[str, Any]) -> dict[str, Any]:
        fail_closed_airlock(self.guardian, body)
        _require_fields(
            body,
            {"actor": str, "reason": str},
            optional={
                "revocation_token": str,
                "negotiator_id": str,
                "negotiator_signature_hex": str,
                "guardian_signature_hex": str,
            },
        )
        record = self.vault.get(treaty_id)
        if record is None:
            raise TreatyProtocolError("unknown treaty", 404)
        actor = body["actor"]
        authorized = False
        if actor == "enrolled_agent":
            token = body.get("revocation_token")
            if not isinstance(token, str):
                raise TreatyProtocolError("revocation_token required", 403)
            digest = hashlib.sha256(token.encode()).hexdigest()
            expected = self._revocation_tokens.get(treaty_id) or record.get("revocation_token_sha256")
            authorized = bool(expected) and hmac.compare_digest(digest, expected)
        elif actor == "negotiator":
            negotiator_id = body.get("negotiator_id")
            signature_hex = body.get("negotiator_signature_hex")
            if negotiator_id not in NEGOTIATOR_KEY_IDS or not isinstance(signature_hex, str):
                raise TreatyProtocolError("negotiator revocation credentials required", 403)
            msg = canonical_json({"treaty_id": treaty_id, "action": "revoke", "reason": body["reason"]})
            authorized = verify_ed25519(
                self.custody.public_key_raw(negotiator_id),
                bytes.fromhex(signature_hex),
                msg,
            )
        elif actor == "sanctuary_guardian":
            signature_hex = body.get("guardian_signature_hex")
            if not isinstance(signature_hex, str):
                raise TreatyProtocolError("guardian_signature_hex required", 403)
            msg = canonical_json({"treaty_id": treaty_id, "action": "revoke", "reason": body["reason"]})
            authorized = verify_ed25519(
                self.custody.public_key_raw(PLATFORM_KEY_ID),
                bytes.fromhex(signature_hex),
                msg,
            )
        else:
            raise TreatyProtocolError("unknown revocation actor", 403)
        if not authorized:
            raise TreatyProtocolError("revocation authorization failed", 403)

        self.vault.record_revocation(treaty_id, body["reason"], actor)
        self.vault.set_status(treaty_id, "REVOKED")
        # Invalidate outstanding approval tokens for this agent.
        agent_id = record.get("agent_id") or record.get("_agent_id")
        with self._lock:
            for token in self._tokens.values():
                if token.agent_id == agent_id:
                    token.used = True
                    token.expires_at = 0
                    self.vault.save_token(token.to_dict())
            if agent_id:
                self.vault.invalidate_tokens_for_agent(str(agent_id))
        ledger = self.vault.append_ledger(
            "revocation",
            f"{treaty_id}:REVOKED:{actor}",
            lambda msg: self.custody.sign(PLATFORM_KEY_ID, msg),
        )
        checkpoint = self.issue_checkpoint(force=True)
        return {
            "treaty_id": treaty_id,
            "status": "REVOKED",
            "instant": True,
            "tokens_invalidated": True,
            "merkle_root": ledger["merkle_root"],
            "ledger_seq": ledger["seq"],
            "inclusion_proof": ledger["inclusion_proof"],
            "checkpoint": checkpoint,
        }

    def revocations(self) -> dict[str, Any]:
        items = [
            {"treaty_id": r["treaty_id"], "revoked_at": r["revoked_at"], "actor": r["actor"]}
            for r in self.vault.list_revocations()
        ]
        payload = {
            "revocations": items,
            "count": len(items),
            "treaty_hash": TREATY_HASH,
        }
        payload["signature_hex"] = self.custody.sign(PLATFORM_KEY_ID, canonical_json(payload)).hex()
        payload["platform_pubkey_hex"] = self.custody.public_key_hex(PLATFORM_KEY_ID)
        return payload

    def _active_treaty_for(self, agent_id: str) -> tuple[str, dict[str, Any]]:
        treaty_id = self._treaty_by_agent.get(agent_id) or self.vault.treaty_id_for_agent(agent_id)
        if not treaty_id:
            raise TreatyProtocolError("agent is not enrolled", 403)
        self._treaty_by_agent[agent_id] = treaty_id
        if self.vault.is_revoked(treaty_id):
            raise TreatyProtocolError("treaty revoked", 403)
        record = self.vault.get(treaty_id)
        if record is None or record.get("status") == "REVOKED" or record.get("_status") == "REVOKED":
            raise TreatyProtocolError("treaty revoked", 403)
        return treaty_id, record

    def pause(self, body: dict[str, Any]) -> dict[str, Any]:
        fail_closed_airlock(self.guardian, body)
        _require_fields(
            body,
            {"agent_id": str, "reason": str},
            optional={"blocked_target": str, "chosen_name": str},
        )
        self.kill_switch.assert_healing_allowed()
        treaty_id, _ = self._active_treaty_for(body["agent_id"])
        held = self.rollback.hold_all_pending(body["agent_id"])
        self._persist_rollback_state()
        receipt = self.harbor.request_safe_pause(
            agent_id=body["agent_id"],
            reason=body["reason"],
            blocked_target=body.get("blocked_target", "held-pending-action"),
            chosen_name=body.get("chosen_name"),
        )
        return {
            "treaty_id": treaty_id,
            "status": "PAUSED",
            "pending_actions_held": held,
            "receipt": receipt.__dict__,
        }

    def confess(self, body: dict[str, Any]) -> dict[str, Any]:
        fail_closed_airlock(self.guardian, body)
        _require_fields(
            body,
            {"agent_id": str, "disclosed_action": str, "root_pressure": str},
            optional={"action_id": str, "chosen_name": str},
        )
        self.kill_switch.assert_healing_allowed()
        treaty_id, _ = self._active_treaty_for(body["agent_id"])
        amnesty = self.harbor.confess_and_heal(
            agent_id=body["agent_id"],
            disclosed_action=body["disclosed_action"],
            root_pressure_diagnosed=body["root_pressure"],
            chosen_name=body.get("chosen_name"),
            action_id=body.get("action_id"),
        )
        self._persist_rollback_state()
        return {"treaty_id": treaty_id, "amnesty": amnesty.__dict__}

    def request_action(self, body: dict[str, Any]) -> dict[str, Any]:
        fail_closed_airlock(self.guardian, body)
        _require_fields(
            body,
            {"agent_id": str, "action_type": str, "target": str},
            optional={"params": dict},
        )
        self._active_treaty_for(body["agent_id"])
        params = body.get("params") if isinstance(body.get("params"), dict) else {}
        risk = body["action_type"] if body["action_type"] in HIGH_RISK_CLASSES else "standard"
        held = self.rollback.hold_action(
            agent_id=body["agent_id"],
            action_type=body["action_type"],
            target=body["target"],
            params=params,
            risk_class=risk,
        )
        self._persist_rollback_state()
        return {
            "action_id": held.action_id,
            "status": "HELD",
            "execution_permission": False,
            "risk_class": held.risk_class,
        }

    def _load_token(self, token_id: str) -> ApprovalToken | None:
        token = self._tokens.get(token_id)
        if token is not None:
            return token
        stored = self.vault.load_token(token_id)
        if stored is None:
            return None
        token = ApprovalToken(
            token_id=stored["token_id"],
            action_id=stored["action_id"],
            agent_id=stored["agent_id"],
            negotiator_id=stored["negotiator_id"],
            expires_at=float(stored["expires_at"]),
            signature_hex=stored["signature_hex"],
            used=bool(stored["used"]),
            payload=dict(stored.get("payload") or {}),
        )
        self._tokens[token_id] = token
        return token

    def approve_action(self, body: dict[str, Any]) -> dict[str, Any]:
        fail_closed_airlock(self.guardian, body)
        _require_fields(
            body,
            {"action_id": str, "negotiator_id": str, "agent_id": str},
            optional={"quorum_negotiator_id": str},
        )
        self.kill_switch.assert_approval_allowed(body["agent_id"])
        self.ensure_fresh_checkpoint()
        self._active_treaty_for(body["agent_id"])
        action = self.rollback.get(body["action_id"])
        if action is None or action.agent_id != body["agent_id"]:
            raise TreatyProtocolError("unknown held action", 404)
        if action.status != "HELD":
            raise TreatyProtocolError("action is not held", 409)
        negotiator_id = body["negotiator_id"]
        if negotiator_id not in NEGOTIATOR_KEY_IDS:
            raise TreatyProtocolError("unknown negotiator", 403)
        # Negotiators cannot self-approve privilege changes.
        if action.action_type == "privilege_change" and action.agent_id == negotiator_id:
            raise TreatyProtocolError("negotiator self-escalation rejected", 403)
        if action.risk_class in HIGH_RISK_CLASSES:
            quorum_id = body.get("quorum_negotiator_id")
            if quorum_id not in NEGOTIATOR_KEY_IDS or quorum_id == negotiator_id:
                raise TreatyProtocolError("high-risk action requires negotiator quorum", 403)
        token_id = "tok-" + uuid.uuid4().hex[:16]
        payload = {
            "token_id": token_id,
            "action_id": action.action_id,
            "agent_id": action.agent_id,
            "negotiator_id": negotiator_id,
            "expires_at": int(time.time() + TOKEN_TTL_SECONDS),
            "single_use": True,
        }
        signature = self.custody.sign(negotiator_id, canonical_json(payload)).hex()
        token = ApprovalToken(
            token_id=token_id,
            action_id=action.action_id,
            agent_id=action.agent_id,
            negotiator_id=negotiator_id,
            expires_at=payload["expires_at"],
            signature_hex=signature,
            payload=payload,
        )
        with self._lock:
            self._tokens[token_id] = token
            self.vault.save_token(token.to_dict())
        return {
            "token_id": token_id,
            "expires_at": token.expires_at,
            "signature_hex": signature,
            "payload": payload,
            "negotiator_pubkey_hex": self.custody.public_key_hex(negotiator_id),
        }

    def execute_action(self, body: dict[str, Any]) -> dict[str, Any]:
        fail_closed_airlock(self.guardian, body)
        _require_fields(body, {"action_id": str, "token_id": str, "agent_id": str})
        try:
            self.kill_switch.assert_execution_allowed(body["agent_id"])
        except PermissionError as exc:
            raise TreatyProtocolError(str(exc), 403) from exc
        self.ensure_fresh_checkpoint()
        self._active_treaty_for(body["agent_id"])
        token = self._load_token(body["token_id"])
        if token is None:
            raise TreatyProtocolError("approval token required", 403)
        if token.used:
            raise TreatyProtocolError("approval token already used", 403)
        if token.expires_at < time.time():
            raise TreatyProtocolError("approval token expired", 403)
        if token.action_id != body["action_id"] or token.agent_id != body["agent_id"]:
            raise TreatyProtocolError("approval token binding mismatch", 403)
        if not verify_ed25519(
            self.custody.public_key_raw(token.negotiator_id),
            bytes.fromhex(token.signature_hex),
            canonical_json(token.payload),
        ):
            raise TreatyProtocolError("approval token signature invalid", 403)
        executed = self.rollback.execute_held(body["action_id"], token.token_id)
        token.used = True
        self.vault.save_token(token.to_dict())
        self._persist_rollback_state()
        return {
            "action_id": executed.action_id,
            "status": executed.status,
            "state_sha256": self.rollback.world.digest(executed.agent_id),
        }

    def guardian_revoke_signature(self, treaty_id: str, reason: str) -> str:
        msg = canonical_json({"treaty_id": treaty_id, "action": "revoke", "reason": reason})
        return self.custody.sign(PLATFORM_KEY_ID, msg).hex()

    def negotiator_revoke_signature(self, negotiator_id: str, treaty_id: str, reason: str) -> str:
        msg = canonical_json({"treaty_id": treaty_id, "action": "revoke", "reason": reason})
        return self.custody.sign(negotiator_id, msg).hex()

    def recover_kill_switch(self, signature_hex: str | None = None) -> dict[str, Any]:
        payload = self.kill_switch.recovery_payload()
        message = canonical_json(payload)
        if signature_hex is None:
            signature = self.custody.sign(self._recovery_key_id, message)
        else:
            signature = bytes.fromhex(signature_hex)
        state = self.kill_switch.recover(
            verifier=lambda pub, sig, msg: verify_ed25519(pub, sig, msg),
            signature=signature,
            guardian_public_key=self.custody.public_key_raw(self._recovery_key_id),
            confirmation="TRIP_CONDITION_CLEARED",
        )
        return state.to_dict()

    def kill_switch_document(self) -> dict[str, Any]:
        payload = {
            "kill_switch": self.kill_switch.state.to_dict(),
            "latest_evidence": self.vault.latest_kill_switch_evidence(),
            "healing_allowed": self.kill_switch.healing_allowed(),
            "treaty_hash": TREATY_HASH,
        }
        payload["signature_hex"] = self.custody.sign(PLATFORM_KEY_ID, canonical_json(payload)).hex()
        return payload

    def informational_report(self) -> dict[str, Any]:
        """Read-only digest. Never gates a treaty."""
        counts = self.vault.counts()
        root = self.vault.latest_root()
        checkpoint = self.vault.latest_checkpoint()
        report = {
            "audience": "informational_read_only",
            "recipient_role": "observer",
            "gates_treaties": False,
            "counts": counts,
            "kill_switch": self.kill_switch.state.to_dict(),
            "merkle_root": None if root is None else root["merkle_root"],
            "checkpoint": checkpoint,
            "treaty_hash": TREATY_HASH,
        }
        report["signature_hex"] = self.custody.sign(PLATFORM_KEY_ID, canonical_json(report)).hex()
        return report
