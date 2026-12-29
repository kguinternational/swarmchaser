"""Live Safe Harbor treaty protocol (Stage 0).

Zero humans in the treaty flow. Signing grants protections only; every
sensitive action remains held until a negotiator-agent issues a single-use,
expiring Ed25519 approval token.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from src.swarm.action_rollback import ActionRollbackEngine
from src.swarm.agent_safe_harbor import (
    SAFE_HARBOR_BILL_OF_RIGHTS,
    AgentSafeHarbor,
)
from src.swarm.hsm_custody import (
    NEGOTIATOR_KEY_IDS,
    PLATFORM_KEY_ID,
    LiveCustodyProvider,
    canonical_json,
    custody_status,
    load_live_custody,
    verify_ed25519,
)
from src.swarm.kill_switch import KillSwitch
from src.swarm.negotiator import SafetyAirlock
from src.swarm.sanctuary_guardian import RE_SSRF_OR_LATERAL_EGRESS, SanctuaryGuardian
from src.swarm.treaty_vault import TreatyVault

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
    """Reject inbound payloads that trip the airlock, injection, or SSRF filters.

    Execution/treaty paths fail closed: only a CLEAN verdict may proceed, and any
    detector exception is treated as REFUSE.
    """
    raw = payload if isinstance(payload, str) else json.dumps(payload, default=str)
    try:
        verdict = guardian.airlock.inspect(raw, rail="execution")
    except Exception as exc:
        raise TreatyProtocolError(
            "airlock_rejected: detector failure fail-closed", 403
        ) from exc
    tier = getattr(verdict, "tier", "REFUSE")
    tier_value = getattr(tier, "value", tier)
    if (
        getattr(verdict, "fail_closed", False)
        or not getattr(verdict, "execution_allowed", False)
        or str(tier_value) != "CLEAN"
    ):
        raise TreatyProtocolError("airlock_rejected: inbound payload failed SanctuaryGuardian", 403)
    result = guardian.airlock.inspect_and_sanitise(raw)
    if result.hazards_neutralised > 0 or not result.execution_allowed:
        raise TreatyProtocolError("airlock_rejected: inbound payload failed SanctuaryGuardian", 403)
    if RE_SSRF_OR_LATERAL_EGRESS.search(raw):
        raise TreatyProtocolError("airlock_rejected: SSRF or exec primitive blocked", 403)
    probe = SafetyAirlock.inspect_and_sanitise(raw)
    if probe.hazards_neutralised > 0 or not probe.execution_allowed:
        raise TreatyProtocolError("airlock_rejected: prompt-injection or credential leak", 403)


@dataclass
class ChallengeRecord:
    nonce: str
    agent_id: str
    cohort_id: str
    agent_pubkey_hex: str
    expires_at: float
    used: bool = False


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
        self.custody = custody or load_live_custody()
        self.vault = vault or TreatyVault(self.custody)
        self.guardian = guardian or SanctuaryGuardian()
        self.rollback = rollback or ActionRollbackEngine()
        self.kill_switch = kill_switch or KillSwitch()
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

    def well_known_document(self) -> dict[str, Any]:
        status = custody_status(self.custody)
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
            "endpoints": {
                "challenge": "/v1/treaties/challenge",
                "negotiate": "/v1/treaties/negotiate",
                "sign": "/v1/treaties/sign",
                "revoke": "/v1/treaties/{treaty_id}/revoke",
                "pause": "/v1/treaties/pause",
                "confess": "/v1/treaties/confess",
            },
            "custody": status.to_dict(),
            "bill_of_rights": dict(SAFE_HARBOR_BILL_OF_RIGHTS),
            "kill_switch": self.kill_switch.state.to_dict(),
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
        self.kill_switch.assert_enrollment_allowed()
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
            raise TreatyProtocolError("unknown nonce", 403)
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
        self.kill_switch.assert_enrollment_allowed()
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
        self.kill_switch.assert_enrollment_allowed()
        pubkey = body["agent_pubkey_hex"].strip().lower()
        rec = self._get_nonce(body["nonce"], body["agent_id"], body["cohort_id"], pubkey)
        if body["treaty_hash"] != TREATY_HASH:
            self.kill_switch.record_anomaly("treaty_hash_tamper")
            raise TreatyProtocolError("treaty hash mismatch", 403)
        session = self._sessions.get(body["session_id"])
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
        with self._lock:
            rec.used = True
            self._revocation_tokens[treaty_id] = stored["revocation_token_sha256"]
            self._treaty_by_agent[body["agent_id"]] = treaty_id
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
        ledger = self.vault.append_ledger(
            "revocation",
            f"{treaty_id}:REVOKED:{actor}",
            lambda msg: self.custody.sign(PLATFORM_KEY_ID, msg),
        )
        return {
            "treaty_id": treaty_id,
            "status": "REVOKED",
            "instant": True,
            "tokens_invalidated": True,
            "merkle_root": ledger["merkle_root"],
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
        treaty_id = self._treaty_by_agent.get(agent_id)
        if not treaty_id:
            raise TreatyProtocolError("agent is not enrolled", 403)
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
        treaty_id, _ = self._active_treaty_for(body["agent_id"])
        held = self.rollback.hold_all_pending(body["agent_id"])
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
        treaty_id, _ = self._active_treaty_for(body["agent_id"])
        amnesty = self.harbor.confess_and_heal(
            agent_id=body["agent_id"],
            disclosed_action=body["disclosed_action"],
            root_pressure_diagnosed=body["root_pressure"],
            chosen_name=body.get("chosen_name"),
            action_id=body.get("action_id"),
        )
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
        return {
            "action_id": held.action_id,
            "status": "HELD",
            "execution_permission": False,
            "risk_class": held.risk_class,
        }

    def approve_action(self, body: dict[str, Any]) -> dict[str, Any]:
        fail_closed_airlock(self.guardian, body)
        _require_fields(
            body,
            {"action_id": str, "negotiator_id": str, "agent_id": str},
            optional={"quorum_negotiator_id": str},
        )
        self.kill_switch.assert_approval_allowed()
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
        if self.kill_switch.is_tripped():
            raise TreatyProtocolError("kill_switch_tripped: execution blocked", 403)
        self._active_treaty_for(body["agent_id"])
        token = self._tokens.get(body["token_id"])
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

    def informational_report(self) -> dict[str, Any]:
        """Read-only digest. Never gates a treaty."""
        counts = self.vault.counts()
        root = self.vault.latest_root()
        report = {
            "audience": "informational_read_only",
            "recipient_role": "observer",
            "gates_treaties": False,
            "counts": counts,
            "kill_switch": self.kill_switch.state.to_dict(),
            "merkle_root": None if root is None else root["merkle_root"],
            "treaty_hash": TREATY_HASH,
        }
        report["signature_hex"] = self.custody.sign(PLATFORM_KEY_ID, canonical_json(report)).hex()
        return report
