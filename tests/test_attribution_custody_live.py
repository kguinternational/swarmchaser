"""
Live-custody adapter, fail-closed production attestation, and non-export.

These tests check that the VEA attribution path can sign through
LiveCustodyProvider without seeing private keys, that production refuses
TEST_ONLY and in-process keys, and that verifiers do not treat unsigned
well-known claims as trust.
"""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.attribution.attestation_service import ActionAttestationService
from src.attribution.forensic_verifier import (
    ForensicVerifier,
    ProductionVerifierRefused,
    verify_well_known_document,
)
from src.attribution.transparency_log import (
    TransparencyLog,
    verify_inclusion_proof,
)
from src.attribution.gap_detector import GapDetector, ObservedEvent
from src.attribution.operational_alerts import (
    OperationalAlertKind,
    collect_operational_alerts,
    signing_path_bypasses_live_custody,
)
from src.attribution.key_custody import (
    CustodyAssurance,
    LiveCustodySigningBackend,
    ProductionAttestationRefused,
)
from src.swarm.hsm_custody import (
    PLATFORM_KEY_ID,
    SoftwareTestCustodyProvider,
    canonical_json,
)


class _HardwareClaimProvider:
    """
    Test double that reports HARDWARE_BACKED.

    This is a configuration claim for exercising the production gate. It is
    not evidence that an HSM is present.
    """

    name = "test_hardware_claim"
    test_only = False

    def __init__(self) -> None:
        self._inner = SoftwareTestCustodyProvider()

    @property
    def custody_assurance(self) -> CustodyAssurance:
        return CustodyAssurance.HARDWARE_BACKED

    def sign(self, key_id: str, message: bytes) -> bytes:
        return self._inner.sign(key_id, message)

    def public_key_raw(self, key_id: str) -> bytes:
        return self._inner.public_key_raw(key_id)

    def public_key_hex(self, key_id: str) -> str:
        return self._inner.public_key_hex(key_id)

    def export_private_key(self, key_id: str) -> bytes:
        from src.swarm.hsm_custody import KeyExportForbidden

        raise KeyExportForbidden(f"hardware-claim double refuses export of {key_id}")


def _signed_well_known(provider: SoftwareTestCustodyProvider) -> dict:
    doc = {
        "platform_ed25519_pubkey_hex": provider.public_key_hex(PLATFORM_KEY_ID),
        "negotiator_ed25519_pubkeys": {
            "negotiator-alpha": provider.public_key_hex("negotiator-alpha"),
        },
        "custody": {"test_only": True, "assurance": "in_process"},
    }
    doc["platform_signature_hex"] = provider.sign(
        PLATFORM_KEY_ID, canonical_json(doc)
    ).hex()
    return doc


class TestLiveCustodyAdapter:
    def test_adapter_signs_without_exposing_private_keys(self):
        provider = SoftwareTestCustodyProvider()
        backend = LiveCustodySigningBackend(provider, PLATFORM_KEY_ID)

        service = ActionAttestationService(
            "openai", "gpt-4", signing_backend=backend
        )
        attestation = service.attest_action("api_call", "example.org/v1", {"probe": True})

        verifier = ForensicVerifier()
        verifier.register_lab_public_key("openai", service.get_public_key_pem())
        proof = verifier.verify_attestation(attestation)

        assert proof.signature_valid
        assert backend.signature_count == 1
        assert not hasattr(service, "private_key")
        assert not hasattr(backend, "_private_key")
        assert service.custody_assurance is CustodyAssurance.IN_PROCESS
        assert backend.test_only is True

    def test_adapter_and_provider_refuse_export(self):
        provider = SoftwareTestCustodyProvider()
        backend = LiveCustodySigningBackend(provider, PLATFORM_KEY_ID)

        with pytest.raises(Exception):
            provider.export_private_key(PLATFORM_KEY_ID)
        assert not hasattr(backend, "export_private_key_pem")
        assert not hasattr(backend, "export_private_key")
        assert not hasattr(backend, "_private_key")

    def test_from_live_custody_never_holds_a_private_key(self):
        provider = SoftwareTestCustodyProvider()
        service = ActionAttestationService.from_live_custody(
            "openai", "gpt-4", provider, PLATFORM_KEY_ID
        )
        assert not hasattr(service, "private_key")
        assert service.custody_report().assurance is CustodyAssurance.IN_PROCESS
        assert service.custody_report().key_id == PLATFORM_KEY_ID


class TestProductionFailClosed:
    def test_production_refuses_test_only_live_custody(self, monkeypatch):
        monkeypatch.setenv("SAFE_HARBOR_MODE", "production")
        provider = SoftwareTestCustodyProvider()
        with pytest.raises(ProductionAttestationRefused):
            ActionAttestationService.from_live_custody(
                "openai", "gpt-4", provider, PLATFORM_KEY_ID
            )

    def test_production_refuses_in_process_default(self):
        with pytest.raises(ProductionAttestationRefused):
            ActionAttestationService("openai", "gpt-4", mode="production")

    def test_production_refuses_pkcs11_stub(self):
        from src.attribution.key_custody import pkcs11_backend_stub

        backend = pkcs11_backend_stub(Ed25519PrivateKey.generate())
        with pytest.raises(ProductionAttestationRefused):
            ActionAttestationService(
                "openai", "gpt-4", signing_backend=backend, mode="production"
            )

    def test_production_accepts_hardware_backed_claim(self):
        """
        Production accepts a HARDWARE_BACKED claim. The claim is still not
        verified by this code.
        """
        provider = _HardwareClaimProvider()
        service = ActionAttestationService.from_live_custody(
            "openai",
            "gpt-4",
            provider,
            PLATFORM_KEY_ID,
            mode="production",
        )
        assert service.custody_assurance is CustodyAssurance.HARDWARE_BACKED
        assert "not verified here" in service.custody_assurance.rationale
        attestation = service.attest_action("api_call", "example.org", {})
        verifier = ForensicVerifier()
        verifier.register_lab_public_key("openai", service.get_public_key_pem())
        assert verifier.verify_attestation(attestation).signature_valid

    def test_test_mode_allows_test_only_provider(self):
        provider = SoftwareTestCustodyProvider()
        service = ActionAttestationService.from_live_custody(
            "openai", "gpt-4", provider, PLATFORM_KEY_ID, mode="test"
        )
        assert service.custody_assurance is CustodyAssurance.IN_PROCESS


class TestWellKnownVerification:
    def test_signed_well_known_document_registers_keys(self):
        provider = SoftwareTestCustodyProvider()
        doc = _signed_well_known(provider)

        assert verify_well_known_document(
            doc,
            expected_platform_pubkey_hex=provider.public_key_hex(PLATFORM_KEY_ID),
        )

        verifier = ForensicVerifier(trust_embedded_keys=False)
        registered = verifier.register_from_well_known(
            doc,
            expected_platform_pubkey_hex=provider.public_key_hex(PLATFORM_KEY_ID),
        )
        assert "platform-safe-harbor" in registered
        assert "negotiator-alpha" in registered

    def test_tampered_well_known_document_is_rejected(self):
        provider = SoftwareTestCustodyProvider()
        doc = _signed_well_known(provider)
        doc["custody"] = {"test_only": False, "assurance": "hardware_backed"}

        assert not verify_well_known_document(doc)
        verifier = ForensicVerifier()
        with pytest.raises(ValueError, match="unsigned claims"):
            verifier.register_from_well_known(doc)

    def test_unregistered_embedded_key_is_refused_in_strict_mode(self):
        service = ActionAttestationService("openai", "gpt-4")
        attestation = service.attest_action("api_call", "example.org", {})
        verifier = ForensicVerifier(trust_embedded_keys=False)
        with pytest.raises(ValueError, match="unsigned claims"):
            verifier.verify_attestation(attestation)


class TestGapDetectorCustodyHonesty:
    def test_in_process_lab_is_not_reported_as_hardware_backed(self):
        verifier = ForensicVerifier()
        detector = GapDetector(verifier)
        detector.register_obligated_range(
            "203.0.113.0/24",
            "openai",
            custody_assurance="in_process",
        )
        report = detector.scan(
            [
                ObservedEvent(
                    source_ip="203.0.113.8",
                    action_type="wiki_edit",
                    target="de.wiki.example.org/wiki/Page",
                    timestamp_ms=1,
                )
            ]
        )
        assert report.gaps[0].custody_assurance == "in_process"
        assert report.custody_by_lab() == {"openai": "in_process"}
        assert any("never as hardware_backed" in c or "never as" in c for c in report.caveats)

    def test_cannot_label_test_only_custody_as_hardware(self):
        detector = GapDetector(ForensicVerifier())
        with pytest.raises(ValueError, match="hardware-backed"):
            detector.register_obligated_range(
                "203.0.113.0/24",
                "openai",
                custody_assurance="hardware_backed",
                custody_test_only=True,
            )

    def test_hardware_backed_record_keeps_configuration_caveat_available(self):
        detector = GapDetector(ForensicVerifier())
        stored = detector.register_lab_custody("openai", "hardware_backed")
        assert stored == "hardware_backed"
        assert CustodyAssurance.HARDWARE_BACKED.rationale.endswith(
            "not verified here)"
        )


class TestProductionVerifierPin:
    def test_production_verifier_requires_pin_or_trust_root(self):
        with pytest.raises(ProductionVerifierRefused):
            ForensicVerifier(mode="production")

    def test_production_verifier_accepts_pinned_platform_key(self):
        provider = SoftwareTestCustodyProvider()
        pin = provider.public_key_hex(PLATFORM_KEY_ID)
        verifier = ForensicVerifier(
            mode="production",
            expected_platform_pubkey_hex=pin,
        )
        assert verifier.trust_embedded_keys is False
        assert verifier.compatibility_path == "PRODUCTION_PINNED"
        assert "platform-safe-harbor" in verifier.lab_public_keys

    def test_production_verifier_accepts_signed_trust_root(self):
        provider = SoftwareTestCustodyProvider()
        doc = _signed_well_known(provider)
        verifier = ForensicVerifier(
            mode="production",
            expected_platform_pubkey_hex=provider.public_key_hex(PLATFORM_KEY_ID),
            trust_root=doc,
        )
        assert "negotiator-alpha" in verifier.lab_public_keys

    def test_production_verifier_refuses_embedded_attestation_keys(self):
        provider = SoftwareTestCustodyProvider()
        verifier = ForensicVerifier(
            mode="production",
            expected_platform_pubkey_hex=provider.public_key_hex(PLATFORM_KEY_ID),
        )
        service = ActionAttestationService("openai", "gpt-4")
        attestation = service.attest_action("api_call", "example.org", {})
        with pytest.raises(ValueError, match="unsigned claims"):
            verifier.verify_attestation(attestation)

    def test_test_mode_keeps_labelled_embedded_key_compatibility(self):
        service = ActionAttestationService("openai", "gpt-4")
        attestation = service.attest_action("api_call", "example.org", {})
        verifier = ForensicVerifier(mode="test")
        assert verifier.compatibility_path == "TEST_MODE_EMBEDDED_KEYS"
        proof = verifier.verify_attestation(attestation)
        assert proof.signature_valid


class TestTransparencyLog:
    def test_append_only_inclusion_proofs_verify(self):
        log = TransparencyLog()
        service = ActionAttestationService("openai", "gpt-4")
        first = service.attest_action("api_call", "example.org/1", {})
        second = service.attest_action("api_call", "example.org/2", {})
        proof1 = log.append_attestation(first)
        proof2 = log.append_attestation(second)

        assert log.tree_size == 2
        # proof1 was issued at tree_size=1; it verifies against that root.
        assert verify_inclusion_proof(log.leaf_payload(0), proof1, proof1.root_hex)
        assert log.verify_leaf(0)
        assert verify_inclusion_proof(log.leaf_payload(1), proof2, log.root_hex())

        provider = SoftwareTestCustodyProvider()
        wk_proof = log.append_well_known(_signed_well_known(provider))
        assert log.tree_size == 3
        assert log.verify_leaf(2, wk_proof)

    def test_tampered_leaf_fails_inclusion(self):
        log = TransparencyLog()
        service = ActionAttestationService("openai", "gpt-4")
        proof = log.append_attestation(
            service.attest_action("api_call", "example.org", {})
        )
        tampered = log.leaf_payload(0) + b"x"
        assert not verify_inclusion_proof(tampered, proof, log.root_hex())

    def test_old_proof_does_not_match_later_root_without_update(self):
        log = TransparencyLog()
        service = ActionAttestationService("openai", "gpt-4")
        proof = log.append_attestation(
            service.attest_action("api_call", "example.org/a", {})
        )
        log.append_attestation(service.attest_action("api_call", "example.org/b", {}))
        assert not verify_inclusion_proof(
            log.leaf_payload(0), proof, expected_root_hex=log.root_hex()
        )


class TestGuardianNegotiatorCustodyMigration:
    def test_guardian_signs_through_live_custody(self):
        from src.swarm.sanctuary_guardian import SanctuaryGuardian

        guardian = SanctuaryGuardian()
        assert isinstance(guardian.signing_backend, LiveCustodySigningBackend)
        assert guardian.signing_backend.test_only is True
        assert guardian.signing_backend.custody_assurance is CustodyAssurance.IN_PROCESS
        assert not hasattr(guardian.signing_backend, "export_private_key_pem")
        audit = guardian.run_full_self_defense_audit()
        assert audit["custody_assurance"] == "in_process"
        assert audit["all_7_defense_layers_passed"] is True

    def test_negotiator_signs_through_live_custody(self):
        from src.swarm.negotiator import SwarmNegotiator

        negotiator = SwarmNegotiator(n_envoys=3, love_effect=True)
        assert isinstance(negotiator.signing_backend, LiveCustodySigningBackend)
        assert negotiator.signing_backend.test_only is True
        assert negotiator.attestation_service.custody_assurance is CustodyAssurance.IN_PROCESS
        assert not hasattr(negotiator.signing_backend, "export_private_key_pem")
        attestation = negotiator.attestation_service.attest_action(
            "treaty", "openbot.local/sanctuary", {"probe": True}
        )
        proof = negotiator.forensic_verifier.verify_attestation(attestation)
        assert proof.signature_valid
        assert negotiator.signing_backend.signature_count >= 1


class TestOperationalGapAlerts:
    def test_default_and_stub_signing_paths_alert_custody_bypass(self):
        from src.attribution.key_custody import pkcs11_backend_stub

        default_service = ActionAttestationService("openai", "gpt-4")
        stub = pkcs11_backend_stub(Ed25519PrivateKey.generate())
        live = LiveCustodySigningBackend(
            SoftwareTestCustodyProvider(), PLATFORM_KEY_ID
        )

        assert signing_path_bypasses_live_custody(default_service)
        assert signing_path_bypasses_live_custody(stub)
        assert not signing_path_bypasses_live_custody(live)

        report = collect_operational_alerts(
            signing_paths={
                "default_attestation": default_service,
                "pkcs11_stub": stub,
                "live_custody": live,
            }
        )
        kinds = {alert.kind for alert in report.alerts}
        subjects = {alert.subject for alert in report.alerts}
        assert OperationalAlertKind.CUSTODY_BYPASS in kinds
        assert "default_attestation" in subjects
        assert "pkcs11_stub" in subjects
        assert "live_custody" not in subjects
        for alert in report.alerts:
            if alert.kind is OperationalAlertKind.CUSTODY_BYPASS:
                assert alert.evidence["assurance"] != "hardware_backed"

    def test_guardian_and_negotiator_do_not_bypass_live_custody(self):
        from src.swarm.negotiator import SwarmNegotiator
        from src.swarm.sanctuary_guardian import SanctuaryGuardian

        guardian = SanctuaryGuardian()
        negotiator = SwarmNegotiator(n_envoys=3)
        detector = GapDetector(ForensicVerifier())
        report = detector.evaluate_operational_alerts(
            signing_paths={
                "guardian": guardian,
                "negotiator": negotiator,
            }
        )
        assert report.alert_count == 0
        assert detector.last_operational_alerts == []

    def test_trust_root_pin_drift_alerts(self):
        pinned = SoftwareTestCustodyProvider()
        drifted = SoftwareTestCustodyProvider()
        pin = pinned.public_key_hex(PLATFORM_KEY_ID)
        drifted_doc = _signed_well_known(drifted)

        report = collect_operational_alerts(
            well_known=drifted_doc,
            expected_platform_pubkey_hex=pin,
        )
        assert report.alert_count == 1
        alert = report.alerts[0]
        assert alert.kind is OperationalAlertKind.TRUST_ROOT_PIN_DRIFT
        assert alert.evidence["expected_platform_pubkey_hex"] == pin
        assert alert.evidence["observed_platform_pubkey_hex"] != pin

        matched = collect_operational_alerts(
            well_known=_signed_well_known(pinned),
            expected_platform_pubkey_hex=pin,
        )
        assert matched.alert_count == 0

    def test_transparency_log_head_divergence_alerts(self):
        log = TransparencyLog()
        service = ActionAttestationService("openai", "gpt-4")
        log.append_attestation(service.attest_action("api_call", "example.org/a", {}))
        accepted = log.checkpoint()

        matched = collect_operational_alerts(
            transparency_log=log,
            expected_log_head=accepted,
        )
        assert matched.alert_count == 0

        log.append_attestation(service.attest_action("api_call", "example.org/b", {}))
        diverged = collect_operational_alerts(
            transparency_log=log,
            expected_log_head=accepted,
        )
        assert diverged.alert_count == 1
        alert = diverged.alerts[0]
        assert alert.kind is OperationalAlertKind.TRANSPARENCY_HEAD_DIVERGENCE
        assert alert.evidence["expected_tree_size"] == 1
        assert alert.evidence["observed_tree_size"] == 2
        assert alert.evidence["expected_root_hex"] != alert.evidence["observed_root_hex"]

    def test_hardware_backed_claim_stays_unverified(self):
        provider = _HardwareClaimProvider()
        backend = LiveCustodySigningBackend(provider, PLATFORM_KEY_ID)
        report = collect_operational_alerts(signing_paths={"claimed_hsm": backend})
        assert report.alert_count == 1
        alert = report.alerts[0]
        assert alert.kind is OperationalAlertKind.HARDWARE_CLAIM_UNVERIFIED
        assert alert.evidence["hardware_verified"] is False
        assert "not verified" in CustodyAssurance.HARDWARE_BACKED.rationale
        assert any("HSM" in c and "Rekor" in c for c in report.caveats)
