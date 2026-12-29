"""
Operational gap alerts for custody, trust-root pins, and log heads.

These checks sit beside attestation-gap detection. They fire when a signing
path skips live custody, when a pinned platform key no longer matches the
published trust root, or when a transparency-log head diverges from the
checkpoint a verifier previously accepted.

HARDWARE_BACKED remains a configuration claim. This module does not talk to
a real HSM or Rekor; those stay blocked without credentials.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable

from .key_custody import (
    CustodyAssurance,
    LiveCustodySigningBackend,
    honest_custody_assurance,
)


HSM_REKOR_BLOCKED = (
    "Real HSM/KMS and Rekor remain blocked without credentials. "
    "HARDWARE_BACKED is asserted by configuration, not verified here."
)


class OperationalAlertKind(Enum):
    CUSTODY_BYPASS = "custody_bypass"
    TRUST_ROOT_PIN_DRIFT = "trust_root_pin_drift"
    TRANSPARENCY_HEAD_DIVERGENCE = "transparency_head_divergence"
    HARDWARE_CLAIM_UNVERIFIED = "hardware_claim_unverified"


@dataclass(frozen=True)
class OperationalAlert:
    kind: OperationalAlertKind
    detail: str
    subject: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "detail": self.detail,
            "subject": self.subject,
            "evidence": dict(self.evidence),
        }


@dataclass
class OperationalAlertReport:
    alerts: list[OperationalAlert] = field(default_factory=list)

    @property
    def alert_count(self) -> int:
        return len(self.alerts)

    def by_kind(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for alert in self.alerts:
            counts[alert.kind.value] = counts.get(alert.kind.value, 0) + 1
        return counts

    @property
    def caveats(self) -> list[str]:
        return [
            HSM_REKOR_BLOCKED,
            "A custody-bypass alert means the signing path is not "
            "LiveCustodySigningBackend over a LiveCustodyProvider.",
            "Pin drift means the published platform key no longer matches "
            "the verifier's expected trust-root pin.",
            "Log-head divergence means tree size or Merkle root differs from "
            "the checkpoint the verifier previously accepted.",
        ]

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_count": self.alert_count,
            "by_kind": self.by_kind(),
            "alerts": [alert.to_dict() for alert in self.alerts],
            "caveats": self.caveats,
        }


def _backend_of(subject: Any) -> Any:
    if hasattr(subject, "signing_backend"):
        return subject.signing_backend
    return subject


def signing_path_bypasses_live_custody(subject: Any) -> bool:
    """True when signing does not go through LiveCustodySigningBackend."""
    backend = _backend_of(subject)
    if not isinstance(backend, LiveCustodySigningBackend):
        return True
    provider = getattr(backend, "provider", None)
    if provider is None:
        return True
    if not callable(getattr(provider, "sign", None)):
        return True
    if not callable(getattr(provider, "public_key_raw", None)):
        return True
    return False


def honest_assurance_of(subject: Any) -> str:
    backend = _backend_of(subject)
    claimed = getattr(backend, "custody_assurance", CustodyAssurance.IN_PROCESS)
    test_only = bool(getattr(backend, "test_only", False))
    try:
        return honest_custody_assurance(claimed, test_only=test_only).value
    except ValueError:
        return CustodyAssurance.IN_PROCESS.value


def alert_custody_bypass(subject: Any, path_name: str) -> OperationalAlert | None:
    backend = _backend_of(subject)
    if not signing_path_bypasses_live_custody(subject):
        assurance = honest_assurance_of(subject)
        if (
            getattr(backend, "custody_assurance", None) is CustodyAssurance.HARDWARE_BACKED
            or assurance == CustodyAssurance.HARDWARE_BACKED.value
        ):
            # Live path may carry a hardware claim; keep it labelled unverified.
            return OperationalAlert(
                kind=OperationalAlertKind.HARDWARE_CLAIM_UNVERIFIED,
                detail=(
                    f"{path_name} uses live custody and claims HARDWARE_BACKED; "
                    "this code did not verify an HSM. " + HSM_REKOR_BLOCKED
                ),
                subject=path_name,
                evidence={
                    "backend": getattr(backend, "name", type(backend).__name__),
                    "assurance": assurance,
                    "hardware_verified": False,
                },
            )
        return None

    assurance = honest_assurance_of(subject)
    return OperationalAlert(
        kind=OperationalAlertKind.CUSTODY_BYPASS,
        detail=(
            f"{path_name} signs without LiveCustodyProvider. "
            f"Reported assurance is {assurance}, never upgraded to hardware_backed."
        ),
        subject=path_name,
        evidence={
            "backend": getattr(backend, "name", type(backend).__name__),
            "assurance": assurance,
            "live_custody": False,
        },
    )


def alert_trust_root_pin_drift(
    document: dict[str, Any] | None,
    expected_platform_pubkey_hex: str | None,
    *,
    subject: str = "platform-safe-harbor",
) -> OperationalAlert | None:
    if not expected_platform_pubkey_hex:
        return OperationalAlert(
            kind=OperationalAlertKind.TRUST_ROOT_PIN_DRIFT,
            detail=(
                "No expected/pinned platform pubkey is configured; "
                "published trust-root keys cannot be checked for drift."
            ),
            subject=subject,
            evidence={"pin_configured": False},
        )
    if not document:
        return OperationalAlert(
            kind=OperationalAlertKind.TRUST_ROOT_PIN_DRIFT,
            detail="Trust-root document is missing; pin cannot be confirmed.",
            subject=subject,
            evidence={
                "pin_configured": True,
                "expected_platform_pubkey_hex": expected_platform_pubkey_hex.strip().lower(),
            },
        )
    observed = str(document.get("platform_ed25519_pubkey_hex") or "").strip().lower()
    expected = expected_platform_pubkey_hex.strip().lower()
    if observed == expected:
        return None
    return OperationalAlert(
        kind=OperationalAlertKind.TRUST_ROOT_PIN_DRIFT,
        detail=(
            "Published platform pubkey drifted from the pinned trust root. "
            "Verifiers must not silently accept the new key."
        ),
        subject=subject,
        evidence={
            "expected_platform_pubkey_hex": expected,
            "observed_platform_pubkey_hex": observed,
        },
    )


def log_checkpoint(log: Any) -> dict[str, Any]:
    if hasattr(log, "checkpoint"):
        return dict(log.checkpoint())
    return {
        "tree_size": int(getattr(log, "tree_size", 0)),
        "root_hex": str(log.root_hex()),
    }


def alert_transparency_head_divergence(
    observed: dict[str, Any] | Any,
    expected: dict[str, Any],
    *,
    subject: str = "transparency-log",
) -> OperationalAlert | None:
    observed_head = log_checkpoint(observed) if not isinstance(observed, dict) else dict(observed)
    expected_head = dict(expected)
    observed_size = int(observed_head.get("tree_size", -1))
    expected_size = int(expected_head.get("tree_size", -2))
    observed_root = str(observed_head.get("root_hex") or "")
    expected_root = str(expected_head.get("root_hex") or "")
    if observed_size == expected_size and observed_root == expected_root:
        return None
    return OperationalAlert(
        kind=OperationalAlertKind.TRANSPARENCY_HEAD_DIVERGENCE,
        detail=(
            "Transparency log head diverged from the accepted checkpoint. "
            "This local log is not Rekor; " + HSM_REKOR_BLOCKED
        ),
        subject=subject,
        evidence={
            "expected_tree_size": expected_size,
            "observed_tree_size": observed_size,
            "expected_root_hex": expected_root,
            "observed_root_hex": observed_root,
        },
    )


def collect_operational_alerts(
    *,
    signing_paths: dict[str, Any] | None = None,
    well_known: dict[str, Any] | None = None,
    expected_platform_pubkey_hex: str | None = None,
    transparency_log: Any = None,
    expected_log_head: dict[str, Any] | None = None,
    extra_alerts: Iterable[OperationalAlert] = (),
) -> OperationalAlertReport:
    alerts: list[OperationalAlert] = list(extra_alerts)
    for path_name, subject in (signing_paths or {}).items():
        alert = alert_custody_bypass(subject, path_name)
        if alert is not None:
            alerts.append(alert)
    if expected_platform_pubkey_hex is not None or well_known is not None:
        drift = alert_trust_root_pin_drift(well_known, expected_platform_pubkey_hex)
        if drift is not None:
            alerts.append(drift)
    if transparency_log is not None and expected_log_head is not None:
        divergence = alert_transparency_head_divergence(
            transparency_log, expected_log_head
        )
        if divergence is not None:
            alerts.append(divergence)
    return OperationalAlertReport(alerts=alerts)
