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
    verify_well_known_document,
)
from src.attribution.gap_detector import GapDetector, ObservedEvent
from src.attribution.key_custody import (
    CustodyAssurance,
    KeyExportForbidden,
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
        with pytest.raises(KeyExportForbidden):
            backend.export_private_key_pem()
        with pytest.raises(KeyExportForbidden):
            backend.export_private_key(PLATFORM_KEY_ID)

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
