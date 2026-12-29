"""HSM/KMS custody fail-closed checks and TEST_ONLY labelling."""

from __future__ import annotations

import os

import pytest

from src.swarm.hsm_custody import (
    PLATFORM_KEY_ID,
    AuditedCustodyProvider,
    CustodyError,
    KeyExportForbidden,
    ProductionCustodyRequired,
    SoftwareTestCustodyProvider,
    load_live_custody,
    require_custody_healthy,
    verify_ed25519,
)


def test_test_only_provider_signs_and_refuses_export():
    provider = SoftwareTestCustodyProvider()
    assert provider.test_only is True
    assert provider.name.startswith("TEST_ONLY")
    message = b"safe-harbor-custody-probe"
    signature = provider.sign(PLATFORM_KEY_ID, message)
    assert verify_ed25519(provider.public_key_raw(PLATFORM_KEY_ID), signature, message)
    with pytest.raises(KeyExportForbidden):
        provider.export_private_key(PLATFORM_KEY_ID)


def test_production_mode_fails_closed_without_real_backend(monkeypatch):
    monkeypatch.setenv("SAFE_HARBOR_MODE", "production")
    monkeypatch.delenv("SAFE_HARBOR_CUSTODY_PROVIDER", raising=False)
    with pytest.raises(ProductionCustodyRequired):
        load_live_custody(mode="production", provider_name="")
    with pytest.raises(ProductionCustodyRequired):
        load_live_custody(mode="production", provider_name="test_only")


def test_production_pkcs11_fails_closed_without_token_config(monkeypatch):
    monkeypatch.delenv("SAFE_HARBOR_PKCS11_MODULE", raising=False)
    monkeypatch.delenv("SAFE_HARBOR_PKCS11_TOKEN_LABEL", raising=False)
    monkeypatch.delenv("SAFE_HARBOR_PKCS11_PIN", raising=False)
    with pytest.raises(ProductionCustodyRequired):
        load_live_custody(mode="production", provider_name="pkcs11")


def test_labelled_pkcs11_or_kms_config_without_credentials_refuses_to_start(monkeypatch):
    from src.swarm.live_treaty_service import LiveTreatyService

    monkeypatch.setenv("SAFE_HARBOR_MODE", "production")
    monkeypatch.setenv("SAFE_HARBOR_CUSTODY_PROVIDER", "pkcs11")
    monkeypatch.setenv("SAFE_HARBOR_PKCS11_MODULE", "")
    monkeypatch.setenv("SAFE_HARBOR_PKCS11_TOKEN_LABEL", "safe-harbor-token")
    monkeypatch.setenv("SAFE_HARBOR_PKCS11_PIN", "")
    with pytest.raises(ProductionCustodyRequired):
        load_live_custody()
    with pytest.raises(ProductionCustodyRequired):
        LiveTreatyService()

    monkeypatch.setenv("SAFE_HARBOR_CUSTODY_PROVIDER", "aws_kms")
    monkeypatch.delenv("SAFE_HARBOR_AWS_KMS_PLATFORM_KEY", raising=False)
    monkeypatch.delenv("SAFE_HARBOR_AWS_KMS_NEGOTIATOR_ALPHA_KEY", raising=False)
    monkeypatch.delenv("SAFE_HARBOR_AWS_KMS_NEGOTIATOR_BETA_KEY", raising=False)
    monkeypatch.delenv("SAFE_HARBOR_AWS_KMS_WRAP_KEY", raising=False)
    with pytest.raises(ProductionCustodyRequired):
        load_live_custody()
    with pytest.raises(ProductionCustodyRequired):
        LiveTreatyService()


def test_dek_wrap_roundtrip_and_shred():
    provider = SoftwareTestCustodyProvider()
    dek = os.urandom(32)
    wrapped = provider.wrap_dek(dek)
    assert wrapped != dek
    assert provider.unwrap_dek(wrapped) == dek
    provider.destroy_wrapped_dek(wrapped)
    with pytest.raises(Exception):
        provider.unwrap_dek(wrapped)


def test_audited_custody_records_every_sign_and_fails_closed():
    events: list[tuple[str, str, bool, str | None]] = []
    inner = SoftwareTestCustodyProvider()
    provider = AuditedCustodyProvider(
        inner,
        audit_sink=lambda key_id, digest, ok, error: events.append((key_id, digest, ok, error)),
    )
    message = b"audit-every-sign"
    signature = provider.sign(PLATFORM_KEY_ID, message)
    assert verify_ed25519(provider.public_key_raw(PLATFORM_KEY_ID), signature, message)
    assert events and events[-1][0] == PLATFORM_KEY_ID and events[-1][2] is True
    with pytest.raises(CustodyError):
        provider.sign("missing-key", message)
    assert events[-1][2] is False
    assert provider.health_check() is True
    require_custody_healthy(provider)


def test_unhealthy_custody_fails_closed():
    class DownProvider(SoftwareTestCustodyProvider):
        def health_check(self) -> bool:
            return False

    with pytest.raises(CustodyError):
        require_custody_healthy(DownProvider())
