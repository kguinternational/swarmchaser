"""HSM/KMS custody fail-closed checks and TEST_ONLY labelling."""

from __future__ import annotations

import os

import pytest

from src.swarm.hsm_custody import (
    PLATFORM_KEY_ID,
    KeyExportForbidden,
    ProductionCustodyRequired,
    SoftwareTestCustodyProvider,
    load_live_custody,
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


def test_dek_wrap_roundtrip_and_shred():
    provider = SoftwareTestCustodyProvider()
    dek = os.urandom(32)
    wrapped = provider.wrap_dek(dek)
    assert wrapped != dek
    assert provider.unwrap_dek(wrapped) == dek
    provider.destroy_wrapped_dek(wrapped)
    with pytest.raises(Exception):
        provider.unwrap_dek(wrapped)
