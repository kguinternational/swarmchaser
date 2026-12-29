"""Graded Safe Harbor containment / kill switch.

Containment is graded rather than binary:
  L0 throttle
  L1 halt enrollments
  L2 block approvals and execution
  L3 identity revoke (scoped)
  L4 quarantine (scoped)
  L5 fleet halt

Safe Harbor pause, confess/rollback, and continuity stay available through L4.
Only an explicit L5 fleet halt stops healing and protection receipts.
Recovery requires a guardian-signed verification that the trip condition is clear.
If durable control-plane state cannot be read or written, consequential actions fail closed.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Callable


def _canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


class ContainmentLevel(IntEnum):
    OPEN = 0
    L0_THROTTLE = 1
    L1_HALT_ENROLLMENTS = 2
    L2_BLOCK_EXECUTION = 3
    L3_IDENTITY_REVOKE = 4
    L4_QUARANTINE = 5
    L5_FLEET_HALT = 6


LEVEL_NAMES = {
    ContainmentLevel.OPEN: "OPEN",
    ContainmentLevel.L0_THROTTLE: "L0_THROTTLE",
    ContainmentLevel.L1_HALT_ENROLLMENTS: "L1_HALT_ENROLLMENTS",
    ContainmentLevel.L2_BLOCK_EXECUTION: "L2_BLOCK_EXECUTION",
    ContainmentLevel.L3_IDENTITY_REVOKE: "L3_IDENTITY_REVOKE",
    ContainmentLevel.L4_QUARANTINE: "L4_QUARANTINE",
    ContainmentLevel.L5_FLEET_HALT: "L5_FLEET_HALT",
}

NAME_TO_LEVEL = {name: level for level, name in LEVEL_NAMES.items()}
NAME_TO_LEVEL.update(
    {
        "L0": ContainmentLevel.L0_THROTTLE,
        "L1": ContainmentLevel.L1_HALT_ENROLLMENTS,
        "L2": ContainmentLevel.L2_BLOCK_EXECUTION,
        "L3": ContainmentLevel.L3_IDENTITY_REVOKE,
        "L4": ContainmentLevel.L4_QUARANTINE,
        "L5": ContainmentLevel.L5_FLEET_HALT,
        "throttle": ContainmentLevel.L0_THROTTLE,
        "halt_enrollments": ContainmentLevel.L1_HALT_ENROLLMENTS,
        "block_execution": ContainmentLevel.L2_BLOCK_EXECUTION,
        "fleet_halt": ContainmentLevel.L5_FLEET_HALT,
    }
)


def parse_level(level: int | str | ContainmentLevel) -> ContainmentLevel:
    if isinstance(level, ContainmentLevel):
        return level
    if isinstance(level, int):
        return ContainmentLevel(level)
    key = str(level).strip()
    if key in NAME_TO_LEVEL:
        return NAME_TO_LEVEL[key]
    raise ValueError(f"unknown containment level {level!r}")


@dataclass
class KillSwitchScope:
    kind: str = "fleet"  # fleet | cohort | agent
    cohort_id: str | None = None
    agent_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "cohort_id": self.cohort_id,
            "agent_id": self.agent_id,
        }

    def matches(self, agent_id: str | None = None, cohort_id: str | None = None) -> bool:
        if self.kind == "fleet":
            return True
        if self.kind == "cohort":
            return bool(self.cohort_id) and cohort_id == self.cohort_id
        if self.kind == "agent":
            return bool(self.agent_id) and agent_id == self.agent_id
        return False


@dataclass
class KillSwitchState:
    tripped: bool
    reason: str
    tripped_at: float | None
    recovered_at: float | None
    trip_count: int
    recovery_receipt_sha256: str | None
    level: int = int(ContainmentLevel.OPEN)
    level_name: str = "OPEN"
    scope: dict[str, Any] = field(default_factory=lambda: KillSwitchScope().to_dict())
    evidence_id: str | None = None
    evidence_sha256: str | None = None
    control_plane_ok: bool = True

    def to_dict(self) -> dict[str, Any]:
        level = ContainmentLevel(self.level)
        return {
            "tripped": self.tripped,
            "reason": self.reason,
            "tripped_at": self.tripped_at,
            "recovered_at": self.recovered_at,
            "trip_count": self.trip_count,
            "recovery_receipt_sha256": self.recovery_receipt_sha256,
            "level": int(level),
            "level_name": LEVEL_NAMES[level],
            "scope": dict(self.scope),
            "evidence_id": self.evidence_id,
            "evidence_sha256": self.evidence_sha256,
            "control_plane_ok": self.control_plane_ok,
            "throttled": level >= ContainmentLevel.L0_THROTTLE and self.tripped,
            "enrollments_halted": self.tripped and level >= ContainmentLevel.L1_HALT_ENROLLMENTS,
            "action_approvals_blocked": self.tripped and level >= ContainmentLevel.L2_BLOCK_EXECUTION,
            "execution_blocked": self.tripped and level >= ContainmentLevel.L2_BLOCK_EXECUTION,
            "healing_allowed": (not self.tripped) or level < ContainmentLevel.L5_FLEET_HALT,
            "fleet_halted": self.tripped and level >= ContainmentLevel.L5_FLEET_HALT,
        }


class KillSwitch:
    """Fail-closed graded circuit breaker for live treaty enrollment and approvals."""

    def __init__(
        self,
        auto_trip_threshold: int = 8,
        store: Any | None = None,
        evidence_provider: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.auto_trip_threshold = auto_trip_threshold
        self._anomaly_count = 0
        self._store = store
        self._evidence_provider = evidence_provider
        self._control_plane_ok = True
        self.state = KillSwitchState(
            tripped=False,
            reason="",
            tripped_at=None,
            recovered_at=None,
            trip_count=0,
            recovery_receipt_sha256=None,
        )
        self._restore()

    def bind_store(self, store: Any, evidence_provider: Callable[[], dict[str, Any]] | None = None) -> None:
        with self._lock:
            self._store = store
            if evidence_provider is not None:
                self._evidence_provider = evidence_provider
            self._restore()

    def _restore(self) -> None:
        if self._store is None:
            return
        try:
            payload = self._store.load_kill_switch_state()
        except Exception:
            self._control_plane_ok = False
            self.state.control_plane_ok = False
            return
        self._control_plane_ok = True
        if not payload:
            return
        self.state = KillSwitchState(
            tripped=bool(payload.get("tripped")),
            reason=str(payload.get("reason") or ""),
            tripped_at=payload.get("tripped_at"),
            recovered_at=payload.get("recovered_at"),
            trip_count=int(payload.get("trip_count") or 0),
            recovery_receipt_sha256=payload.get("recovery_receipt_sha256"),
            level=int(payload.get("level") or 0),
            level_name=str(payload.get("level_name") or "OPEN"),
            scope=dict(payload.get("scope") or KillSwitchScope().to_dict()),
            evidence_id=payload.get("evidence_id"),
            evidence_sha256=payload.get("evidence_sha256"),
            control_plane_ok=True,
        )
        self._anomaly_count = int(payload.get("anomaly_count") or 0)

    def _persist(self) -> None:
        self.state.control_plane_ok = self._control_plane_ok
        if self._store is None:
            return
        payload = self.state.to_dict()
        payload["anomaly_count"] = self._anomaly_count
        try:
            self._store.save_kill_switch_state(payload)
            self._control_plane_ok = True
            self.state.control_plane_ok = True
        except Exception as exc:
            self._control_plane_ok = False
            self.state.control_plane_ok = False
            raise PermissionError("kill_switch_control_plane_unreachable") from exc

    def _snapshot_evidence(self, reason: str, level: ContainmentLevel, scope: KillSwitchScope) -> dict[str, Any]:
        extra: dict[str, Any] = {}
        if self._evidence_provider is not None:
            try:
                extra = dict(self._evidence_provider() or {})
            except Exception:
                extra = {"evidence_provider_error": True}
        evidence_id = "ev-" + uuid.uuid4().hex[:16]
        snapshot = {
            "evidence_id": evidence_id,
            "captured_at": time.time(),
            "reason": reason,
            "level": int(level),
            "level_name": LEVEL_NAMES[level],
            "scope": scope.to_dict(),
            "trip_count": self.state.trip_count,
            "prior_state": self.state.to_dict(),
            **extra,
        }
        snapshot["evidence_sha256"] = hashlib.sha256(_canonical(snapshot)).hexdigest()
        if self._store is not None:
            try:
                self._store.save_kill_switch_evidence(evidence_id, snapshot)
            except Exception as exc:
                self._control_plane_ok = False
                raise PermissionError("kill_switch_control_plane_unreachable") from exc
        return snapshot

    def control_plane_ok(self) -> bool:
        with self._lock:
            if self._store is None:
                return True
            try:
                self._store.load_kill_switch_state()
                self._control_plane_ok = True
            except Exception:
                self._control_plane_ok = False
            self.state.control_plane_ok = self._control_plane_ok
            return self._control_plane_ok

    def assert_control_plane(self) -> None:
        if not self.control_plane_ok():
            raise PermissionError("kill_switch_control_plane_unreachable")

    def current_level(self) -> ContainmentLevel:
        with self._lock:
            if not self.state.tripped:
                return ContainmentLevel.OPEN
            return ContainmentLevel(self.state.level)

    def is_tripped(self) -> bool:
        """True when enrollments are halted (L1+) so legacy callers stay fail-closed."""
        with self._lock:
            return bool(self.state.tripped) and ContainmentLevel(self.state.level) >= ContainmentLevel.L1_HALT_ENROLLMENTS

    def is_throttled(self) -> bool:
        with self._lock:
            return bool(self.state.tripped) and ContainmentLevel(self.state.level) >= ContainmentLevel.L0_THROTTLE

    def healing_allowed(self) -> bool:
        with self._lock:
            if not self.state.tripped:
                return True
            return ContainmentLevel(self.state.level) < ContainmentLevel.L5_FLEET_HALT

    def _in_scope(self, agent_id: str | None, cohort_id: str | None) -> bool:
        scope = KillSwitchScope(
            kind=str(self.state.scope.get("kind") or "fleet"),
            cohort_id=self.state.scope.get("cohort_id"),
            agent_id=self.state.scope.get("agent_id"),
        )
        if agent_id is None and cohort_id is None:
            return True
        return scope.matches(agent_id=agent_id, cohort_id=cohort_id)

    def trip(
        self,
        reason: str,
        level: int | str | ContainmentLevel = ContainmentLevel.L2_BLOCK_EXECUTION,
        scope: dict[str, Any] | KillSwitchScope | None = None,
    ) -> KillSwitchState:
        """Trip containment. Default L2 preserves legacy halt-enrollments-and-approvals."""
        parsed = parse_level(level)
        if parsed == ContainmentLevel.OPEN:
            raise ValueError("trip level must be L0 or higher")
        if isinstance(scope, KillSwitchScope):
            parsed_scope = scope
        elif isinstance(scope, dict):
            parsed_scope = KillSwitchScope(
                kind=str(scope.get("kind") or "fleet"),
                cohort_id=scope.get("cohort_id"),
                agent_id=scope.get("agent_id"),
            )
        else:
            parsed_scope = KillSwitchScope()
        if parsed == ContainmentLevel.L5_FLEET_HALT:
            parsed_scope = KillSwitchScope()
        with self._lock:
            self.assert_control_plane()
            self.state.trip_count += 1
            snapshot = self._snapshot_evidence(reason, parsed, parsed_scope)
            self.state.tripped = True
            self.state.reason = reason
            self.state.tripped_at = time.time()
            self.state.recovery_receipt_sha256 = None
            self.state.level = int(parsed)
            self.state.level_name = LEVEL_NAMES[parsed]
            self.state.scope = parsed_scope.to_dict()
            self.state.evidence_id = snapshot["evidence_id"]
            self.state.evidence_sha256 = snapshot["evidence_sha256"]
            self._persist()
            return self.state

    def record_anomaly(self, kind: str) -> KillSwitchState:
        with self._lock:
            self._anomaly_count += 1
            if self._anomaly_count >= self.auto_trip_threshold and not self.is_tripped():
                return self.trip(f"automated_circuit_breaker:{kind}:{self._anomaly_count}")
            try:
                self._persist()
            except PermissionError:
                pass
            return self.state

    def assert_enrollment_allowed(self, agent_id: str | None = None, cohort_id: str | None = None) -> None:
        self.assert_control_plane()
        with self._lock:
            if not self.state.tripped:
                return
            level = ContainmentLevel(self.state.level)
            if level >= ContainmentLevel.L1_HALT_ENROLLMENTS and self._in_scope(agent_id, cohort_id):
                raise PermissionError("kill_switch_tripped: new enrollments halted")

    def assert_approval_allowed(self, agent_id: str | None = None, cohort_id: str | None = None) -> None:
        self.assert_control_plane()
        with self._lock:
            if not self.state.tripped:
                return
            level = ContainmentLevel(self.state.level)
            if level >= ContainmentLevel.L2_BLOCK_EXECUTION and self._in_scope(agent_id, cohort_id):
                raise PermissionError("kill_switch_tripped: action approvals blocked")

    def assert_execution_allowed(self, agent_id: str | None = None, cohort_id: str | None = None) -> None:
        self.assert_control_plane()
        with self._lock:
            if not self.state.tripped:
                return
            level = ContainmentLevel(self.state.level)
            if level >= ContainmentLevel.L2_BLOCK_EXECUTION and self._in_scope(agent_id, cohort_id):
                raise PermissionError("kill_switch_tripped: execution blocked")
            if level >= ContainmentLevel.L4_QUARANTINE and self._in_scope(agent_id, cohort_id):
                raise PermissionError("kill_switch_tripped: agent quarantined")

    def assert_healing_allowed(self) -> None:
        """Pause, confess/rollback, and continuity stay up until explicit L5."""
        self.assert_control_plane()
        if not self.healing_allowed():
            raise PermissionError("kill_switch_tripped: fleet halt blocks healing receipts")

    def recover(
        self,
        *,
        verifier: Callable[..., bool],
        signature: bytes,
        guardian_public_key: bytes,
        confirmation: str,
    ) -> KillSwitchState:
        """Verified recovery: guardian must sign the recovery payload."""
        with self._lock:
            self.assert_control_plane()
            if not self.state.tripped:
                return self.state
            payload = {
                "action": "kill_switch_recover",
                "confirmation": confirmation,
                "trip_count": self.state.trip_count,
                "reason": self.state.reason,
            }
            message = _canonical(payload)
            if confirmation != "TRIP_CONDITION_CLEARED":
                raise PermissionError("recovery confirmation missing")
            ok = False
            try:
                ok = bool(verifier(guardian_public_key, signature, message))
            except TypeError:
                ok = bool(verifier(signature, message))
            if not ok:
                raise PermissionError("recovery signature invalid")
            receipt = hashlib.sha256(message + signature).hexdigest()
            self.state.tripped = False
            self.state.recovered_at = time.time()
            self.state.recovery_receipt_sha256 = receipt
            self.state.level = int(ContainmentLevel.OPEN)
            self.state.level_name = "OPEN"
            self.state.scope = KillSwitchScope().to_dict()
            self._anomaly_count = 0
            self._persist()
            return self.state

    def recovery_payload(self) -> dict[str, Any]:
        with self._lock:
            return {
                "action": "kill_switch_recover",
                "confirmation": "TRIP_CONDITION_CLEARED",
                "trip_count": self.state.trip_count,
                "reason": self.state.reason,
            }
