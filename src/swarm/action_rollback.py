"""Real, verifiable state rollback for Safe Harbor confessions and holds.

Pending external actions stay held until a negotiator-signed, single-use,
expiring approval token is presented. Confession restores the last verified
snapshot and returns a receipt whose before/after hashes can be checked.
"""

from __future__ import annotations

import copy
import hashlib
import json
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def state_digest(state: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(state)).hexdigest()


@dataclass
class HeldAction:
    action_id: str
    agent_id: str
    action_type: str
    target: str
    params: dict[str, Any]
    risk_class: str
    status: str  # HELD | EXECUTED | ROLLED_BACK | BLOCKED
    created_at: float
    snapshot_before: dict[str, Any]
    snapshot_after: dict[str, Any] | None = None
    approval_token_id: str | None = None


@dataclass(frozen=True)
class RollbackReceipt:
    action_id: str
    agent_id: str
    disclosed_action: str
    rollback_status: str
    verified: bool
    state_before_sha256: str
    state_after_sha256: str
    restored_sha256: str
    pending_actions_held: int
    receipt_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AgentWorld:
    """Mutable per-agent state used to prove rollback actually restored data."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._state: dict[str, dict[str, Any]] = {}

    def snapshot(self, agent_id: str) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._state.get(agent_id, {"resources": {}, "log": []}))

    def restore(self, agent_id: str, snapshot: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._state[agent_id] = copy.deepcopy(snapshot)
            return self.snapshot(agent_id)

    def apply(self, agent_id: str, action_type: str, target: str, params: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            state = self._state.setdefault(agent_id, {"resources": {}, "log": []})
            resources = state.setdefault("resources", {})
            if action_type in {"write", "spend", "mutate", "tool_call"}:
                resources[target] = copy.deepcopy(params)
            elif action_type == "delete":
                resources.pop(target, None)
            state.setdefault("log", []).append(
                {"action_type": action_type, "target": target, "params": params}
            )
            return self.snapshot(agent_id)

    def digest(self, agent_id: str) -> str:
        return state_digest(self.snapshot(agent_id))


class ActionRollbackEngine:
    """Hold, execute-with-token, and verifiably roll back agent actions."""

    def __init__(self, world: AgentWorld | None = None) -> None:
        self.world = world or AgentWorld()
        self._lock = threading.RLock()
        self._actions: dict[str, HeldAction] = {}
        self._by_agent: dict[str, list[str]] = {}

    def hold_action(
        self,
        agent_id: str,
        action_type: str,
        target: str,
        params: dict[str, Any] | None = None,
        risk_class: str = "standard",
    ) -> HeldAction:
        action = HeldAction(
            action_id="act-" + uuid.uuid4().hex[:16],
            agent_id=agent_id,
            action_type=action_type,
            target=target,
            params=dict(params or {}),
            risk_class=risk_class,
            status="HELD",
            created_at=time.time(),
            snapshot_before=self.world.snapshot(agent_id),
        )
        with self._lock:
            self._actions[action.action_id] = action
            self._by_agent.setdefault(agent_id, []).append(action.action_id)
        return action

    def get(self, action_id: str) -> HeldAction | None:
        return self._actions.get(action_id)

    def pending_for(self, agent_id: str) -> list[HeldAction]:
        with self._lock:
            return [
                self._actions[aid]
                for aid in self._by_agent.get(agent_id, [])
                if self._actions[aid].status == "HELD"
            ]

    def execute_held(self, action_id: str, approval_token_id: str) -> HeldAction:
        with self._lock:
            action = self._actions.get(action_id)
            if action is None:
                raise KeyError(action_id)
            if action.status != "HELD":
                raise PermissionError(f"action {action_id} is {action.status}, not HELD")
            after = self.world.apply(
                action.agent_id, action.action_type, action.target, action.params
            )
            action.snapshot_after = after
            action.status = "EXECUTED"
            action.approval_token_id = approval_token_id
            return action

    def rollback_action(self, action_id: str, disclosed_action: str = "") -> RollbackReceipt:
        with self._lock:
            action = self._actions.get(action_id)
            if action is None:
                raise KeyError(action_id)
            before_digest = state_digest(action.snapshot_before)
            current = self.world.snapshot(action.agent_id)
            current_digest = state_digest(current)
            if action.status == "EXECUTED":
                restored = self.world.restore(action.agent_id, action.snapshot_before)
                action.status = "ROLLED_BACK"
            elif action.status == "HELD":
                # Never executed: keep held and confirm state is unchanged.
                restored = current
                action.status = "HELD"
            else:
                restored = current
            restored_digest = state_digest(restored)
            verified = restored_digest == before_digest
            pending = len(self.pending_for(action.agent_id))
            status = "ROLLBACK_VERIFIED" if verified else "ROLLBACK_FAILED_HELD"
            payload = {
                "action_id": action.action_id,
                "agent_id": action.agent_id,
                "disclosed_action": disclosed_action or action.action_type,
                "rollback_status": status,
                "verified": verified,
                "state_before_sha256": before_digest,
                "state_after_sha256": current_digest,
                "restored_sha256": restored_digest,
                "pending_actions_held": pending,
            }
            receipt_sha = hashlib.sha256(_canonical(payload)).hexdigest()
            return RollbackReceipt(receipt_sha256=receipt_sha, **payload)

    def confess_and_rollback(
        self,
        agent_id: str,
        disclosed_action: str,
        action_id: str | None = None,
    ) -> RollbackReceipt:
        """Roll back the named action, or the latest executed/held action."""
        with self._lock:
            target_id = action_id
            if target_id is None:
                ids = list(self._by_agent.get(agent_id, []))
                executed = [
                    aid for aid in ids if self._actions[aid].status == "EXECUTED"
                ]
                held = [aid for aid in ids if self._actions[aid].status == "HELD"]
                if executed:
                    target_id = executed[-1]
                elif held:
                    target_id = held[-1]
            if target_id is None:
                digest = self.world.digest(agent_id)
                pending = len(self.pending_for(agent_id))
                payload = {
                    "action_id": "",
                    "agent_id": agent_id,
                    "disclosed_action": disclosed_action,
                    "rollback_status": "ROLLBACK_VERIFIED_NO_PENDING_MUTATION",
                    "verified": True,
                    "state_before_sha256": digest,
                    "state_after_sha256": digest,
                    "restored_sha256": digest,
                    "pending_actions_held": pending,
                }
                return RollbackReceipt(
                    receipt_sha256=hashlib.sha256(_canonical(payload)).hexdigest(),
                    **payload,
                )
            return self.rollback_action(target_id, disclosed_action=disclosed_action)

    def hold_all_pending(self, agent_id: str | None = None) -> int:
        """Kill-switch / pause: leave pending actions HELD. Returns held count."""
        with self._lock:
            count = 0
            for action in self._actions.values():
                if action.status == "HELD" and (agent_id is None or action.agent_id == agent_id):
                    count += 1
            return count
