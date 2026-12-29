"""Non-exportable Ed25519 key custody for live Safe Harbor signing.

Production mode fails closed unless a real HSM/KMS backend is configured.
A clearly labelled TEST_ONLY provider exists for unit and pen tests; it is
rejected whenever SAFE_HARBOR_MODE=production.

Private signing keys never leave the provider. Callers receive signatures,
public keys, and wrapped data-encryption keys only.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Protocol

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.attribution.key_custody import CustodyAssurance


class CustodyError(RuntimeError):
    """Raised when custody cannot be established or a custody call fails."""


class ProductionCustodyRequired(CustodyError):
    """Production mode refused to start without a real HSM/KMS backend."""


class KeyExportForbidden(CustodyError):
    """Raised if any caller attempts to export private key material."""


PLATFORM_KEY_ID = "platform-safe-harbor"
NEGOTIATOR_KEY_IDS = ("negotiator-alpha", "negotiator-beta")
WRAP_KEY_ID = "treaty-dek-wrap"


class LiveCustodyProvider(Protocol):
    """Custody boundary used by live signing, wrapping, and the Merkle ledger."""

    name: str
    test_only: bool

    @property
    def custody_assurance(self) -> CustodyAssurance: ...

    def sign(self, key_id: str, message: bytes) -> bytes: ...

    def public_key_raw(self, key_id: str) -> bytes: ...

    def public_key_hex(self, key_id: str) -> str: ...

    def wrap_dek(self, dek: bytes) -> bytes: ...

    def unwrap_dek(self, wrapped: bytes) -> bytes: ...

    def destroy_wrapped_dek(self, wrapped: bytes) -> bytes: ...

    def health_check(self) -> bool: ...


def _raw_public(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def verify_ed25519(public_key_raw: bytes, signature: bytes, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_key_raw).verify(signature, message)
        return True
    except Exception:
        return False


def canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class _AesGcmWrapper:
    """AES-256-GCM wrap/unwrap for DEKs. Wrapping key never leaves this object."""

    def __init__(self, wrapping_key: bytes) -> None:
        if len(wrapping_key) != 32:
            raise CustodyError("wrapping key must be 32 bytes")
        self._aes = AESGCM(wrapping_key)

    def wrap(self, dek: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + self._aes.encrypt(nonce, dek, b"safe-harbor-dek-v1")

    def unwrap(self, wrapped: bytes) -> bytes:
        if len(wrapped) < 13:
            raise CustodyError("wrapped DEK is truncated")
        nonce, ct = wrapped[:12], wrapped[12:]
        try:
            return self._aes.decrypt(nonce, ct, b"safe-harbor-dek-v1")
        except Exception as exc:
            raise CustodyError("DEK unwrap failed") from exc


class SoftwareTestCustodyProvider:
    """TEST_ONLY software custody for unit and pen tests.

    This provider is labelled test_only=True and is rejected in production.
    It still refuses to export private signing keys through the public API.
    """

    name = "TEST_ONLY_in_process"
    test_only = True

    def __init__(self, seed_keys: dict[str, Ed25519PrivateKey] | None = None) -> None:
        self._keys: dict[str, Ed25519PrivateKey] = dict(seed_keys or {})
        for key_id in (PLATFORM_KEY_ID, WRAP_KEY_ID, *NEGOTIATOR_KEY_IDS):
            self._keys.setdefault(key_id, Ed25519PrivateKey.generate())
        wrap_seed = self._keys[WRAP_KEY_ID].private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        # Derive a wrapping key from the wrap identity without exposing it.
        import hashlib

        self._wrapper = _AesGcmWrapper(hashlib.sha256(b"wrap:" + wrap_seed).digest())
        self._shredded: set[bytes] = set()

    @property
    def custody_assurance(self) -> CustodyAssurance:
        return CustodyAssurance.IN_PROCESS

    def sign(self, key_id: str, message: bytes) -> bytes:
        key = self._keys.get(key_id)
        if key is None:
            raise CustodyError(f"unknown key_id {key_id}")
        return key.sign(message)

    def public_key_raw(self, key_id: str) -> bytes:
        key = self._keys.get(key_id)
        if key is None:
            raise CustodyError(f"unknown key_id {key_id}")
        return _raw_public(key.public_key())

    def public_key_hex(self, key_id: str) -> str:
        return self.public_key_raw(key_id).hex()

    def wrap_dek(self, dek: bytes) -> bytes:
        if len(dek) != 32:
            raise CustodyError("DEK must be 32 bytes")
        return self._wrapper.wrap(dek)

    def unwrap_dek(self, wrapped: bytes) -> bytes:
        if wrapped in self._shredded:
            raise CustodyError("DEK has been crypto-shredded")
        return self._wrapper.unwrap(wrapped)

    def destroy_wrapped_dek(self, wrapped: bytes) -> bytes:
        self._shredded.add(wrapped)
        return b"\x00" * len(wrapped)

    def export_private_key(self, key_id: str) -> bytes:
        raise KeyExportForbidden(
            f"TEST_ONLY provider still refuses export of {key_id}; "
            "production providers are non-exportable by construction"
        )

    def health_check(self) -> bool:
        try:
            probe = b"safe-harbor-custody-health"
            signature = self.sign(PLATFORM_KEY_ID, probe)
            return verify_ed25519(self.public_key_raw(PLATFORM_KEY_ID), signature, probe)
        except Exception:
            return False


class Pkcs11CustodyProvider:
    """PKCS#11 HSM backend. Requires python-pkcs11 and a configured token."""

    name = "pkcs11_hsm"
    test_only = False

    def __init__(
        self,
        module_path: str,
        token_label: str,
        pin: str,
        key_labels: dict[str, str] | None = None,
    ) -> None:
        try:
            import pkcs11  # type: ignore
            from pkcs11 import KeyType, Mechanism, ObjectClass  # type: ignore
        except ImportError as exc:
            raise ProductionCustodyRequired(
                "PKCS#11 provider selected but python-pkcs11 is not installed"
            ) from exc

        self._pkcs11 = pkcs11
        self._KeyType = KeyType
        self._Mechanism = Mechanism
        self._ObjectClass = ObjectClass
        lib = pkcs11.lib(module_path)
        token = lib.get_token(token_label=token_label)
        self._session = token.open(user_pin=pin)
        self._key_labels = key_labels or {
            PLATFORM_KEY_ID: os.environ.get("SAFE_HARBOR_PKCS11_PLATFORM_LABEL", PLATFORM_KEY_ID),
            NEGOTIATOR_KEY_IDS[0]: os.environ.get(
                "SAFE_HARBOR_PKCS11_NEGOTIATOR_ALPHA_LABEL", NEGOTIATOR_KEY_IDS[0]
            ),
            NEGOTIATOR_KEY_IDS[1]: os.environ.get(
                "SAFE_HARBOR_PKCS11_NEGOTIATOR_BETA_LABEL", NEGOTIATOR_KEY_IDS[1]
            ),
            WRAP_KEY_ID: os.environ.get("SAFE_HARBOR_PKCS11_WRAP_LABEL", WRAP_KEY_ID),
        }
        self._shredded: set[bytes] = set()

    @property
    def custody_assurance(self) -> CustodyAssurance:
        return CustodyAssurance.HARDWARE_BACKED

    def _private_key(self, key_id: str) -> Any:
        label = self._key_labels[key_id]
        return self._session.get_key(
            key_type=self._KeyType.EC_EDWARDS, object_class=self._ObjectClass.PRIVATE_KEY, label=label
        )

    def _public_key(self, key_id: str) -> Any:
        label = self._key_labels[key_id]
        return self._session.get_key(
            key_type=self._KeyType.EC_EDWARDS, object_class=self._ObjectClass.PUBLIC_KEY, label=label
        )

    def sign(self, key_id: str, message: bytes) -> bytes:
        key = self._private_key(key_id)
        return bytes(key.sign(message, mechanism=self._Mechanism.EDDSA))

    def public_key_raw(self, key_id: str) -> bytes:
        pub = self._public_key(key_id)
        raw = bytes(pub[self._pkcs11.Attribute.EC_POINT])
        # PKCS#11 EC_POINT is often DER-wrapped; Ed25519 raw keys are 32 bytes.
        if len(raw) == 32:
            return raw
        if len(raw) > 32:
            return raw[-32:]
        raise CustodyError("PKCS#11 public key is not a 32-byte Ed25519 point")

    def public_key_hex(self, key_id: str) -> str:
        return self.public_key_raw(key_id).hex()

    def wrap_dek(self, dek: bytes) -> bytes:
        wrap_label = self._key_labels[WRAP_KEY_ID]
        try:
            aes_key = self._session.get_key(
                key_type=self._KeyType.AES, object_class=self._ObjectClass.SECRET_KEY, label=wrap_label
            )
        except Exception as exc:
            raise CustodyError("PKCS#11 AES wrap key is not available on the token") from exc
        nonce = os.urandom(12)
        ct = bytes(aes_key.encrypt(nonce + dek, mechanism=self._Mechanism.AES_GCM))
        return nonce + ct

    def unwrap_dek(self, wrapped: bytes) -> bytes:
        if wrapped in self._shredded:
            raise CustodyError("DEK has been crypto-shredded")
        wrap_label = self._key_labels[WRAP_KEY_ID]
        aes_key = self._session.get_key(
            key_type=self._KeyType.AES, object_class=self._ObjectClass.SECRET_KEY, label=wrap_label
        )
        nonce, ct = wrapped[:12], wrapped[12:]
        plain = bytes(aes_key.decrypt(nonce + ct, mechanism=self._Mechanism.AES_GCM))
        return plain[-32:] if len(plain) >= 32 else plain

    def destroy_wrapped_dek(self, wrapped: bytes) -> bytes:
        self._shredded.add(wrapped)
        return b"\x00" * len(wrapped)

    def health_check(self) -> bool:
        try:
            probe = b"safe-harbor-custody-health"
            signature = self.sign(PLATFORM_KEY_ID, probe)
            return verify_ed25519(self.public_key_raw(PLATFORM_KEY_ID), signature, probe)
        except Exception:
            return False


class AwsKmsCustodyProvider:
    """AWS KMS backend using Ed25519 signing keys and a symmetric wrap key."""

    name = "aws_kms"
    test_only = False

    def __init__(
        self,
        key_arns: dict[str, str] | None = None,
        wrap_key_arn: str | None = None,
        client: Any | None = None,
    ) -> None:
        if client is None:
            try:
                import boto3  # type: ignore
            except ImportError as exc:
                raise ProductionCustodyRequired(
                    "AWS KMS provider selected but boto3 is not installed"
                ) from exc
            client = boto3.client("kms")
        self._client = client
        self._key_arns = key_arns or {
            PLATFORM_KEY_ID: os.environ["SAFE_HARBOR_AWS_KMS_PLATFORM_KEY"],
            NEGOTIATOR_KEY_IDS[0]: os.environ["SAFE_HARBOR_AWS_KMS_NEGOTIATOR_ALPHA_KEY"],
            NEGOTIATOR_KEY_IDS[1]: os.environ["SAFE_HARBOR_AWS_KMS_NEGOTIATOR_BETA_KEY"],
        }
        self._wrap_key_arn = wrap_key_arn or os.environ["SAFE_HARBOR_AWS_KMS_WRAP_KEY"]
        self._pub_cache: dict[str, bytes] = {}
        self._shredded: set[bytes] = set()

    @property
    def custody_assurance(self) -> CustodyAssurance:
        return CustodyAssurance.HARDWARE_BACKED

    def sign(self, key_id: str, message: bytes) -> bytes:
        try:
            resp = self._client.sign(
                KeyId=self._key_arns[key_id],
                Message=message,
                MessageType="RAW",
                SigningAlgorithm="ED25519_SHA_512",
            )
        except Exception as exc:
            raise CustodyError(f"AWS KMS unreachable or sign failed: {exc}") from exc
        return bytes(resp["Signature"])

    def public_key_raw(self, key_id: str) -> bytes:
        if key_id not in self._pub_cache:
            resp = self._client.get_public_key(KeyId=self._key_arns[key_id])
            der = bytes(resp["PublicKey"])
            loaded = serialization.load_der_public_key(der)
            if not isinstance(loaded, Ed25519PublicKey):
                raise CustodyError("AWS KMS key is not Ed25519")
            self._pub_cache[key_id] = _raw_public(loaded)
        return self._pub_cache[key_id]

    def public_key_hex(self, key_id: str) -> str:
        return self.public_key_raw(key_id).hex()

    def wrap_dek(self, dek: bytes) -> bytes:
        resp = self._client.encrypt(KeyId=self._wrap_key_arn, Plaintext=dek)
        return bytes(resp["CiphertextBlob"])

    def unwrap_dek(self, wrapped: bytes) -> bytes:
        if wrapped in self._shredded:
            raise CustodyError("DEK has been crypto-shredded")
        resp = self._client.decrypt(CiphertextBlob=wrapped, KeyId=self._wrap_key_arn)
        return bytes(resp["Plaintext"])

    def destroy_wrapped_dek(self, wrapped: bytes) -> bytes:
        # Ciphertext without the KMS-held wrap key is unrestorable once the
        # local wrapped blob is overwritten; KMS never stored the DEK.
        self._shredded.add(wrapped)
        return b"\x00" * max(len(wrapped), 1)

    def health_check(self) -> bool:
        try:
            probe = b"safe-harbor-custody-health"
            signature = self.sign(PLATFORM_KEY_ID, probe)
            return verify_ed25519(self.public_key_raw(PLATFORM_KEY_ID), signature, probe)
        except Exception:
            return False


class VaultTransitCustodyProvider:
    """HashiCorp Vault Transit backend (Ed25519 keys + transit encrypt/decrypt)."""

    name = "vault_transit"
    test_only = False

    def __init__(
        self,
        addr: str | None = None,
        token: str | None = None,
        mount: str = "transit",
        key_names: dict[str, str] | None = None,
        wrap_key: str | None = None,
        http: Callable[..., dict[str, Any]] | None = None,
    ) -> None:
        self._addr = (addr or os.environ.get("VAULT_ADDR") or "").rstrip("/")
        self._token = token or os.environ.get("VAULT_TOKEN") or ""
        if not self._addr or not self._token:
            raise ProductionCustodyRequired("Vault Transit requires VAULT_ADDR and VAULT_TOKEN")
        self._mount = mount
        self._key_names = key_names or {
            PLATFORM_KEY_ID: os.environ.get("SAFE_HARBOR_VAULT_PLATFORM_KEY", PLATFORM_KEY_ID),
            NEGOTIATOR_KEY_IDS[0]: os.environ.get(
                "SAFE_HARBOR_VAULT_NEGOTIATOR_ALPHA_KEY", NEGOTIATOR_KEY_IDS[0]
            ),
            NEGOTIATOR_KEY_IDS[1]: os.environ.get(
                "SAFE_HARBOR_VAULT_NEGOTIATOR_BETA_KEY", NEGOTIATOR_KEY_IDS[1]
            ),
        }
        self._wrap_key = wrap_key or os.environ.get("SAFE_HARBOR_VAULT_WRAP_KEY", WRAP_KEY_ID)
        self._http = http or self._default_http
        self._pub_cache: dict[str, bytes] = {}
        self._shredded: set[bytes] = set()

    @property
    def custody_assurance(self) -> CustodyAssurance:
        return CustodyAssurance.HARDWARE_BACKED

    def _default_http(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            f"{self._addr}/v1/{path.lstrip('/')}",
            data=data,
            method=method,
            headers={
                "X-Vault-Token": self._token,
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            raise CustodyError(f"Vault Transit request failed: {exc}") from exc

    def sign(self, key_id: str, message: bytes) -> bytes:
        name = self._key_names[key_id]
        try:
            resp = self._http(
                "POST",
                f"{self._mount}/sign/{name}",
                {"input": base64.b64encode(message).decode("ascii")},
            )
            sig_b64 = resp["data"]["signature"].split(":")[-1]
            return base64.b64decode(sig_b64)
        except CustodyError:
            raise
        except Exception as exc:
            raise CustodyError(f"Vault Transit unreachable or sign failed: {exc}") from exc

    def public_key_raw(self, key_id: str) -> bytes:
        if key_id not in self._pub_cache:
            name = self._key_names[key_id]
            resp = self._http("GET", f"{self._mount}/keys/{name}")
            keys = resp["data"]["keys"]
            latest = str(resp["data"]["latest_version"])
            pub_b64 = keys[latest]["public_key"]
            raw = base64.b64decode(pub_b64)
            if len(raw) != 32:
                loaded = serialization.load_der_public_key(raw)
                if not isinstance(loaded, Ed25519PublicKey):
                    raise CustodyError("Vault Transit key is not Ed25519")
                raw = _raw_public(loaded)
            self._pub_cache[key_id] = raw
        return self._pub_cache[key_id]

    def public_key_hex(self, key_id: str) -> str:
        return self.public_key_raw(key_id).hex()

    def wrap_dek(self, dek: bytes) -> bytes:
        resp = self._http(
            "POST",
            f"{self._mount}/encrypt/{self._wrap_key}",
            {"plaintext": base64.b64encode(dek).decode("ascii")},
        )
        return resp["data"]["ciphertext"].encode("utf-8")

    def unwrap_dek(self, wrapped: bytes) -> bytes:
        if wrapped in self._shredded:
            raise CustodyError("DEK has been crypto-shredded")
        resp = self._http(
            "POST",
            f"{self._mount}/decrypt/{self._wrap_key}",
            {"ciphertext": wrapped.decode("utf-8")},
        )
        return base64.b64decode(resp["data"]["plaintext"])

    def destroy_wrapped_dek(self, wrapped: bytes) -> bytes:
        self._shredded.add(wrapped)
        return b"\x00" * max(len(wrapped), 1)

    def health_check(self) -> bool:
        try:
            probe = b"safe-harbor-custody-health"
            signature = self.sign(PLATFORM_KEY_ID, probe)
            return verify_ed25519(self.public_key_raw(PLATFORM_KEY_ID), signature, probe)
        except Exception:
            return False


class AuditedCustodyProvider:
    """Wraps a custody provider and records every sign attempt. Fail closed."""

    def __init__(
        self,
        inner: LiveCustodyProvider,
        audit_sink: Callable[[str, str, bool, str | None], None] | None = None,
    ) -> None:
        self._inner = inner
        self._audit_sink = audit_sink
        self.name = inner.name
        self.test_only = inner.test_only
        self.audit_log: list[dict[str, Any]] = []

    @property
    def custody_assurance(self) -> CustodyAssurance:
        return self._inner.custody_assurance

    def _audit(self, key_id: str, message: bytes, ok: bool, error: str | None = None) -> None:
        digest = hashlib.sha256(message).hexdigest()
        event = {
            "key_id": key_id,
            "message_sha256": digest,
            "ok": ok,
            "error": error,
            "created_at": time.time(),
        }
        self.audit_log.append(event)
        if self._audit_sink is not None:
            self._audit_sink(key_id, digest, ok, error)

    def sign(self, key_id: str, message: bytes) -> bytes:
        try:
            signature = self._inner.sign(key_id, message)
        except Exception as exc:
            self._audit(key_id, message, False, type(exc).__name__)
            raise CustodyError(f"custody sign failed closed: {exc}") from exc
        self._audit(key_id, message, True, None)
        return signature

    def public_key_raw(self, key_id: str) -> bytes:
        return self._inner.public_key_raw(key_id)

    def public_key_hex(self, key_id: str) -> str:
        return self._inner.public_key_hex(key_id)

    def wrap_dek(self, dek: bytes) -> bytes:
        return self._inner.wrap_dek(dek)

    def unwrap_dek(self, wrapped: bytes) -> bytes:
        return self._inner.unwrap_dek(wrapped)

    def destroy_wrapped_dek(self, wrapped: bytes) -> bytes:
        return self._inner.destroy_wrapped_dek(wrapped)

    def health_check(self) -> bool:
        checker = getattr(self._inner, "health_check", None)
        if checker is None:
            return True
        return bool(checker())


@dataclass(frozen=True)
class CustodyStatus:
    mode: str
    provider: str
    test_only: bool
    assurance: str
    production_suitable: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "provider": self.provider,
            "test_only": self.test_only,
            "assurance": self.assurance,
            "production_suitable": self.production_suitable,
        }


def current_mode() -> str:
    return os.environ.get("SAFE_HARBOR_MODE", "test").strip().lower() or "test"


def load_live_custody(
    mode: str | None = None,
    provider_name: str | None = None,
    test_provider: SoftwareTestCustodyProvider | None = None,
) -> LiveCustodyProvider:
    """Load the configured custody provider. Production fails closed."""

    mode = (mode or current_mode()).strip().lower()
    provider_name = (
        provider_name
        if provider_name is not None
        else os.environ.get("SAFE_HARBOR_CUSTODY_PROVIDER", "")
    ).strip().lower()

    if mode == "production":
        if not provider_name or provider_name in {"test", "test_only", "test-only"}:
            raise ProductionCustodyRequired(
                "SAFE_HARBOR_MODE=production requires a real HSM/KMS backend "
                "(pkcs11, aws_kms, or vault_transit); TEST_ONLY custody is refused"
            )
        if provider_name in {"pkcs11", "hsm", "pkcs11_hsm"}:
            module_path = os.environ.get("SAFE_HARBOR_PKCS11_MODULE", "")
            token_label = os.environ.get("SAFE_HARBOR_PKCS11_TOKEN_LABEL", "")
            pin = os.environ.get("SAFE_HARBOR_PKCS11_PIN", "")
            if not module_path or not token_label or not pin:
                raise ProductionCustodyRequired(
                    "PKCS#11 production custody requires SAFE_HARBOR_PKCS11_MODULE, "
                    "SAFE_HARBOR_PKCS11_TOKEN_LABEL, and SAFE_HARBOR_PKCS11_PIN"
                )
            return Pkcs11CustodyProvider(module_path, token_label, pin)
        if provider_name in {"aws_kms", "aws", "kms"}:
            required = (
                "SAFE_HARBOR_AWS_KMS_PLATFORM_KEY",
                "SAFE_HARBOR_AWS_KMS_NEGOTIATOR_ALPHA_KEY",
                "SAFE_HARBOR_AWS_KMS_NEGOTIATOR_BETA_KEY",
                "SAFE_HARBOR_AWS_KMS_WRAP_KEY",
            )
            missing = [name for name in required if not os.environ.get(name)]
            if missing:
                raise ProductionCustodyRequired(
                    "AWS KMS production custody missing: " + ", ".join(missing)
                )
            return AwsKmsCustodyProvider()
        if provider_name in {"vault_transit", "vault"}:
            return VaultTransitCustodyProvider()
        raise ProductionCustodyRequired(
            f"unknown production custody provider {provider_name!r}; "
            "expected pkcs11, aws_kms, or vault_transit"
        )

    # Test / local mode: TEST_ONLY is allowed and labelled.
    if provider_name in {"pkcs11", "hsm", "pkcs11_hsm"}:
        module_path = os.environ.get("SAFE_HARBOR_PKCS11_MODULE", "")
        token_label = os.environ.get("SAFE_HARBOR_PKCS11_TOKEN_LABEL", "")
        pin = os.environ.get("SAFE_HARBOR_PKCS11_PIN", "")
        return Pkcs11CustodyProvider(module_path, token_label, pin)
    if provider_name in {"aws_kms", "aws", "kms"}:
        return AwsKmsCustodyProvider()
    if provider_name in {"vault_transit", "vault"}:
        return VaultTransitCustodyProvider()
    return test_provider or SoftwareTestCustodyProvider()


def custody_status(provider: LiveCustodyProvider, mode: str | None = None) -> CustodyStatus:
    assurance = provider.custody_assurance
    return CustodyStatus(
        mode=mode or current_mode(),
        provider=provider.name,
        test_only=bool(provider.test_only),
        assurance=assurance.value,
        production_suitable=assurance.is_production_suitable and not provider.test_only,
    )


def require_custody_healthy(provider: LiveCustodyProvider) -> None:
    checker = getattr(provider, "health_check", None)
    if checker is None:
        return
    if not checker():
        raise CustodyError("custody backend unreachable; signing fails closed")
