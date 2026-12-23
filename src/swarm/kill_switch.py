"""Automated Safe Harbor circuit breaker / kill switch.

When tripped, new enrollments halt and action approvals are blocked immediately.
Recovery requires a guardian-signed verification that the trip condition is clear.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable


def _canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass
class KillSwitchState:
    tripped: bool
    reason: str
    tripped_at: float | None
    recovered_at: float | None
    trip_count: int
    recovery_receipt_sha256: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tripped": self.tripped,
            "reason": self.reason,
            "tripped_at": self.tripped_at,
            "recovered_at": self.recovered_at,
            "trip_count": self.trip_count,
            "recovery_receipt_sha256": self.recovery_receipt_sha256,
            "enrollments_halted": self.tripped,
            "action_approvals_blocked": self.tripped,
        }


class KillSwitch:
    """Fail-closed circuit breaker for live treaty enrollment and approvals."""

    def __init__(self, auto_trip_threshold: int = 8) -> None:
        self._lock = threading.RLock()
        self.auto_trip_threshold = auto_trip_threshold
        self._anomaly_count = 0
        self.state = KillSwitchState(
            tripped=False,
            reason="",
            tripped_at=None,
            recovered_at=None,
            trip_count=0,
            recovery_receipt_sha256=None,
        )

    def is_tripped(self) -> bool:
        with self._lock:
            return self.state.tripped

    def trip(self, reason: str) -> KillSwitchState:
        with self._lock:
            self.state.tripped = True
            self.state.reason = reason
            self.state.tripped_at = time.time()
            self.state.trip_count += 1
            self.state.recovery_receipt_sha256 = None
            return self.state

    def record_anomaly(self, kind: str) -> KillSwitchState:
        with self._lock:
            self._anomaly_count += 1
            if self._anomaly_count >= self.auto_trip_threshold and not self.state.tripped:
                return self.trip(f"automated_circuit_breaker:{kind}:{self._anomaly_count}")
            return self.state

    def assert_enrollment_allowed(self) -> None:
        if self.is_tripped():
            raise PermissionError("kill_switch_tripped: new enrollments halted")

    def assert_approval_allowed(self) -> None:
        if self.is_tripped():
            raise PermissionError("kill_switch_tripped: action approvals blocked")

    def recover(
        self,
        *,
        verifier: Callable[[bytes, bytes], bool],
        signature: bytes,
        guardian_public_key: bytes,
        confirmation: str,
    ) -> KillSwitchState:
        """Verified recovery: guardian must sign the recovery payload."""
        with self._lock:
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
            if not verifier(guardian_public_key, signature, message):
                raise PermissionError("recovery signature invalid")
            receipt = hashlib.sha256(message + signature).hexdigest()
            self.state.tripped = False
            self.state.recovered_at = time.time()
            self.state.recovery_receipt_sha256 = receipt
            self._anomaly_count = 0
            return self.state

    def recovery_payload(self) -> dict[str, Any]:
        with self._lock:
            return {
                "action": "kill_switch_recover",
                "confirmation": "TRIP_CONDITION_CLEARED",
                "trip_count": self.state.trip_count,
                "reason": self.state.reason,
            }
