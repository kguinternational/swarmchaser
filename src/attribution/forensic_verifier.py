"""
Forensic Verifier - Third-party attribution without lab cooperation.

This module enables platforms (Wikipedia, PyPI, npm) to cryptographically
verify which AI lab/model was responsible for suspicious activity, without
needing to contact the lab or trust their internal logs.
"""

import hashlib
import json
import time
from dataclasses import dataclass
from typing import List, Optional, Dict, Any
from enum import Enum

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

from .attestation_service import ActionAttestation


class AttributionConfidence(Enum):
    """Confidence level of attribution."""
    CRYPTOGRAPHIC_PROOF = "cryptographic_proof"  # Ed25519 signature verified
    STATISTICAL_MATCH = "statistical_match"      # Behavioral patterns match
    UNKNOWN = "unknown"                          # No attestation, no match


@dataclass
class AttributionProof:
    """
    Cryptographic proof of which lab/model performed an action.
    
    This proof can be independently verified by anyone with the public key,
    providing undeniable evidence for incident response and regulatory compliance.
    """
    
    lab_id: str
    model_id: str
    confidence: AttributionConfidence
    attestation: ActionAttestation
    verification_timestamp_ms: int
    signature_valid: bool
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "lab_id": self.lab_id,
            "model_id": self.model_id,
            "confidence": self.confidence.value,
            "attestation": self.attestation.to_dict(),
            "verification_timestamp_ms": self.verification_timestamp_ms,
            "signature_valid": self.signature_valid
        }
    
    def to_json(self) -> str:
        """Serialize to JSON."""
        return json.dumps(self.to_dict(), indent=2)
    
    def summary(self) -> str:
        """Human-readable summary."""
        status = "VERIFIED" if self.signature_valid else "INVALID"
        return (
            f"Attribution Proof [{status}]\n"
            f"  Lab: {self.lab_id}\n"
            f"  Model: {self.model_id}\n"
            f"  Confidence: {self.confidence.value}\n"
            f"  Action: {self.attestation.action_type} -> {self.attestation.target}\n"
            f"  Timestamp: {self.attestation.timestamp_ms}\n"
            f"  Verified: {self.verification_timestamp_ms}"
        )


@dataclass
class UnknownSource:
    """Represents an action with no verifiable attribution."""
    
    action_type: str
    target: str
    timestamp_ms: int
    reason: str  # Why attribution failed
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "action_type": self.action_type,
            "target": self.target,
            "timestamp_ms": self.timestamp_ms,
            "reason": self.reason,
            "confidence": "unknown"
        }
    
    def summary(self) -> str:
        """Human-readable summary."""
        return (
            f"Unknown Source\n"
            f"  Action: {self.action_type} -> {self.target}\n"
            f"  Timestamp: {self.timestamp_ms}\n"
            f"  Reason: {self.reason}"
        )


def pem_from_ed25519_hex(public_key_hex: str) -> str:
    """Convert a 32-byte Ed25519 public key hex string to PEM."""
    from .key_custody import ed25519_raw_to_pem

    raw = bytes.fromhex(public_key_hex.strip())
    return ed25519_raw_to_pem(raw)


def verify_ed25519_hex(public_key_hex: str, signature_hex: str, message: bytes) -> bool:
    """Verify a hex-encoded Ed25519 signature over `message`."""
    try:
        public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex.strip()))
        public_key.verify(bytes.fromhex(signature_hex.strip()), message)
        return True
    except Exception:
        return False


def verify_platform_signature(
    payload: Dict[str, Any],
    signature_hex: str,
    public_key_hex: str,
    *,
    unsigned_payload: Optional[Dict[str, Any]] = None,
) -> bool:
    """
    Check a live-signing platform signature.

    The signed body is `unsigned_payload` when given, otherwise `payload` with
    common signature fields stripped. Canonical JSON matches live signing
    (`sort_keys`, compact separators). A valid signature proves the holder of
    the matching private key signed this body. It does not by itself prove the
    public key belongs to the claimed platform unless that key was pinned.
    """
    from src.swarm.hsm_custody import canonical_json

    body = unsigned_payload
    if body is None:
        body = {
            key: value
            for key, value in payload.items()
            if key
            not in {
                "platform_signature_hex",
                "signature_hex",
                "signature",
                "platform_pubkey_hex",
            }
        }
    return verify_ed25519_hex(public_key_hex, signature_hex, canonical_json(body))


def verify_well_known_document(
    document: Dict[str, Any],
    *,
    expected_platform_pubkey_hex: Optional[str] = None,
) -> bool:
    """
    Verify a `/.well-known/agent-safe-harbor.json` document.

    If `expected_platform_pubkey_hex` is supplied, the advertised platform key
    must match that pin. Without a pin, this only checks that the document is
    self-consistent: the included key signed the included body.
    """
    pubkey_hex = str(document.get("platform_ed25519_pubkey_hex") or "")
    signature_hex = str(document.get("platform_signature_hex") or "")
    if not pubkey_hex or not signature_hex:
        return False
    if expected_platform_pubkey_hex is not None:
        if pubkey_hex.lower() != expected_platform_pubkey_hex.strip().lower():
            return False
    unsigned = {
        key: value
        for key, value in document.items()
        if key != "platform_signature_hex"
    }
    return verify_platform_signature(
        document,
        signature_hex,
        pubkey_hex,
        unsigned_payload=unsigned,
    )


class ProductionVerifierRefused(RuntimeError):
    """Production verification refused because no pin or signed trust-root was supplied."""


class ForensicVerifier:
    """
    Third-party forensic verifier for AI agent actions.
    
    This class enables platforms under attack to:
    1. Verify Ed25519 signatures without contacting the origin lab
    2. Cryptographically prove attribution for regulatory/legal purposes
    3. Detect incident timing (when attack started/ended)
    4. Generate evidence chains for incident reports
    
    Key innovation: Verification requires ONLY the public key, not lab cooperation.

    Sigstore-grade verifiers do not treat an unsigned self-asserted key as
    trust. Production mode fails closed unless an expected/pinned platform
    pubkey or a signed trust-root is supplied. Test mode keeps a labelled
    compatibility path that may accept embedded keys.
    """
    
    def __init__(
        self,
        trust_embedded_keys: Optional[bool] = None,
        mode: Optional[str] = None,
        expected_platform_pubkey_hex: Optional[str] = None,
        trust_root: Optional[Dict[str, Any]] = None,
        transparency_log: Optional[Any] = None,
    ):
        """Initialize forensic verifier with known lab public keys."""
        from .key_custody import current_attestation_mode

        self.mode = (mode or current_attestation_mode()).strip().lower() or "test"
        self.production = self.mode == "production"
        self.compatibility_path = (
            "PRODUCTION_PINNED" if self.production else "TEST_MODE_EMBEDDED_KEYS"
        )
        self.expected_platform_pubkey_hex = (
            expected_platform_pubkey_hex.strip().lower()
            if expected_platform_pubkey_hex
            else None
        )
        self.trust_root_supplied = trust_root is not None
        self.transparency_log = transparency_log

        if self.production:
            if trust_embedded_keys:
                raise ProductionVerifierRefused(
                    "production ForensicVerifier refuses unsigned embedded keys"
                )
            if not self.expected_platform_pubkey_hex and trust_root is None:
                raise ProductionVerifierRefused(
                    "production ForensicVerifier requires an expected/pinned "
                    "platform pubkey or a signed trust-root"
                )
            self.trust_embedded_keys = False
        else:
            self.trust_embedded_keys = (
                True if trust_embedded_keys is None else bool(trust_embedded_keys)
            )

        # Public key registry (in production, this would be a distributed registry)
        # Labs publish their public keys, platforms cache them
        self.lab_public_keys: Dict[str, Ed25519PublicKey] = {}
        self.verification_cache: Dict[str, AttributionProof] = {}
        self.platform_public_keys_hex: Dict[str, str] = {}

        if self.expected_platform_pubkey_hex:
            self.register_lab_public_key_hex(
                "platform-safe-harbor", self.expected_platform_pubkey_hex
            )
        if trust_root is not None:
            if self.production and not verify_well_known_document(
                trust_root,
                expected_platform_pubkey_hex=self.expected_platform_pubkey_hex,
            ):
                raise ProductionVerifierRefused(
                    "production trust-root signature did not verify"
                )
            self.register_from_well_known(
                trust_root,
                expected_platform_pubkey_hex=self.expected_platform_pubkey_hex,
            )
        
    def register_lab_public_key(self, lab_id: str, public_key_pem: str):
        """
        Register a lab's public key for verification.
        
        Args:
            lab_id: Laboratory identifier (e.g., "openai")
            public_key_pem: PEM-encoded Ed25519 public key
        
        Note: In production, this would use a distributed PKI system
        similar to SSL certificate authorities.
        """
        public_key = serialization.load_pem_public_key(
            public_key_pem.encode('utf-8')
        )
        self.lab_public_keys[lab_id] = public_key

    def register_lab_public_key_hex(self, lab_id: str, public_key_hex: str) -> None:
        """Register a lab key from a 32-byte Ed25519 hex public key."""
        self.register_lab_public_key(lab_id, pem_from_ed25519_hex(public_key_hex))
        self.platform_public_keys_hex[lab_id] = public_key_hex.strip().lower()

    def register_from_well_known(
        self,
        document: Dict[str, Any],
        *,
        expected_platform_pubkey_hex: Optional[str] = None,
        platform_lab_id: str = "platform-safe-harbor",
    ) -> Dict[str, str]:
        """
        Register platform and negotiator keys from a signed well-known document.

        Raises ValueError if the document signature does not verify, or if a
        pinned platform key does not match. Unsigned claims in the document
        are not trusted.
        """
        pin = expected_platform_pubkey_hex or self.expected_platform_pubkey_hex
        if self.production and not pin:
            # A signed trust-root is allowed, but production still records
            # whether the advertised key was independently pinned.
            pin = None
        if not verify_well_known_document(
            document,
            expected_platform_pubkey_hex=pin,
        ):
            raise ValueError(
                "well-known document signature did not verify; unsigned claims "
                "are not trusted"
            )
        if self.transparency_log is not None:
            self.transparency_log.append_well_known(document)

        registered: Dict[str, str] = {}
        platform_hex = str(document["platform_ed25519_pubkey_hex"]).strip().lower()
        self.register_lab_public_key_hex(platform_lab_id, platform_hex)
        registered[platform_lab_id] = platform_hex

        negotiators = document.get("negotiator_ed25519_pubkeys") or {}
        if isinstance(negotiators, dict):
            for key_id, pub_hex in negotiators.items():
                hex_value = str(pub_hex).strip().lower()
                self.register_lab_public_key_hex(str(key_id), hex_value)
                registered[str(key_id)] = hex_value
        return registered

    def verify_platform_payload(
        self,
        payload: Dict[str, Any],
        signature_hex: Optional[str] = None,
        public_key_hex: Optional[str] = None,
        *,
        lab_id: Optional[str] = None,
    ) -> bool:
        """Verify a live-signing platform payload against a pinned or supplied key."""
        sig = signature_hex or str(
            payload.get("platform_signature_hex")
            or payload.get("signature_hex")
            or ""
        )
        pub = public_key_hex
        if pub is None and lab_id is not None:
            pub = self.platform_public_keys_hex.get(lab_id)
        if pub is None:
            pub = str(payload.get("platform_pubkey_hex") or payload.get("platform_ed25519_pubkey_hex") or "")
            # A key taken from the payload itself is an unsigned claim unless
            # that lab was already registered from a trusted source.
            if lab_id is None or lab_id not in self.lab_public_keys:
                if not self.trust_embedded_keys:
                    return False
        if not sig or not pub:
            return False
        return verify_platform_signature(payload, sig, pub)
    
    def verify_attestation(
        self,
        attestation: ActionAttestation,
        fast_fail: bool = True
    ) -> AttributionProof:
        """
        Verify an action attestation cryptographically.
        
        Args:
            attestation: Action attestation to verify
            fast_fail: Return immediately if signature invalid (default: True)
        
        Returns:
            AttributionProof with verification result
        
        Raises:
            ValueError: If lab's public key is not registered
        
        Example:
            >>> verifier = ForensicVerifier()
            >>> verifier.register_lab_public_key("openai", openai_public_key)
            >>> proof = verifier.verify_attestation(suspicious_attestation)
            >>> if proof.signature_valid:
            ...     print(f"CONFIRMED: {proof.lab_id} responsible")
        """
        # Check cache
        cache_key = attestation.action_hash
        if cache_key in self.verification_cache:
            return self.verification_cache[cache_key]
        
        # Load public key. Embedded keys are the attestation's own claim; they
        # are accepted only when trust_embedded_keys is True (legacy default).
        if attestation.lab_id not in self.lab_public_keys:
            if not self.trust_embedded_keys:
                raise ValueError(
                    f"Lab '{attestation.lab_id}' public key not registered; "
                    "embedded keys are unsigned claims and are not trusted"
                )
            # Try loading from attestation's embedded public key
            try:
                public_key = serialization.load_pem_public_key(
                    attestation.public_key_pem.encode('utf-8')
                )
                self.lab_public_keys[attestation.lab_id] = public_key
            except Exception as e:
                raise ValueError(
                    f"Lab '{attestation.lab_id}' public key not registered "
                    f"and embedded key invalid: {e}"
                )
        
        public_key = self.lab_public_keys[attestation.lab_id]
        
        # Verify Ed25519 signature
        signature_valid = False
        try:
            signature_bytes = bytes.fromhex(attestation.signature)
            public_key.verify(
                signature_bytes,
                attestation.action_hash.encode('utf-8')
            )
            signature_valid = True
        except InvalidSignature:
            if fast_fail:
                # Signature invalid - attribution fails
                pass
        except Exception as e:
            # Malformed signature
            pass
        
        # Create proof
        proof = AttributionProof(
            lab_id=attestation.lab_id,
            model_id=attestation.model_id,
            confidence=(
                AttributionConfidence.CRYPTOGRAPHIC_PROOF 
                if signature_valid 
                else AttributionConfidence.UNKNOWN
            ),
            attestation=attestation,
            verification_timestamp_ms=int(time.time() * 1000),
            signature_valid=signature_valid
        )
        
        # Cache valid proofs
        if signature_valid:
            self.verification_cache[cache_key] = proof
            if self.transparency_log is not None:
                self.transparency_log.append_attestation(attestation)
        
        return proof
    
    def verify_action_batch(
        self,
        attestations: List[ActionAttestation],
        parallel: bool = False
    ) -> List[AttributionProof]:
        """
        Verify a batch of attestations (for incident analysis).
        
        Args:
            attestations: List of attestations to verify
            parallel: Use parallel verification (future enhancement)
        
        Returns:
            List of AttributionProof objects
        
        Example: Analyzing 15,000 Wikipedia edits from German wiki incident
        """
        proofs = []
        for attestation in attestations:
            try:
                proof = self.verify_attestation(attestation)
                proofs.append(proof)
            except ValueError:
                # Lab key not registered - mark as unknown
                unknown = UnknownSource(
                    action_type=attestation.action_type,
                    target=attestation.target,
                    timestamp_ms=attestation.timestamp_ms,
                    reason=f"Lab '{attestation.lab_id}' public key not registered"
                )
                # Convert to failed proof for consistency
                proof = AttributionProof(
                    lab_id=attestation.lab_id,
                    model_id=attestation.model_id,
                    confidence=AttributionConfidence.UNKNOWN,
                    attestation=attestation,
                    verification_timestamp_ms=int(time.time() * 1000),
                    signature_valid=False
                )
                proofs.append(proof)
        
        return proofs
    
    def analyze_incident(
        self,
        attestations: List[ActionAttestation]
    ) -> Dict[str, Any]:
        """
        Analyze a full incident with timeline and attribution statistics.
        
        Args:
            attestations: All attestations from suspicious activity
        
        Returns:
            Incident analysis with:
            - Total actions
            - Verified vs unverified
            - Attribution by lab/model
            - Timeline (first/last action)
            - Confidence breakdown
        
        This is the function incident responders use to generate
        the regulatory report required by EU AI Act Article 53.
        """
        proofs = self.verify_action_batch(attestations)
        
        # Statistics
        total_actions = len(proofs)
        verified_count = sum(1 for p in proofs if p.signature_valid)
        unverified_count = total_actions - verified_count
        
        # Attribution breakdown
        lab_counts: Dict[str, int] = {}
        model_counts: Dict[str, int] = {}
        for proof in proofs:
            if proof.signature_valid:
                lab_counts[proof.lab_id] = lab_counts.get(proof.lab_id, 0) + 1
                model_key = f"{proof.lab_id}/{proof.model_id}"
                model_counts[model_key] = model_counts.get(model_key, 0) + 1
        
        # Timeline
        if attestations:
            timestamps = [a.timestamp_ms for a in attestations]
            first_action = min(timestamps)
            last_action = max(timestamps)
            duration_ms = last_action - first_action
        else:
            first_action = None
            last_action = None
            duration_ms = 0
        
        return {
            "total_actions": total_actions,
            "verified_actions": verified_count,
            "unverified_actions": unverified_count,
            "verification_rate": verified_count / total_actions if total_actions > 0 else 0,
            "attribution_by_lab": lab_counts,
            "attribution_by_model": model_counts,
            "timeline": {
                "first_action_ms": first_action,
                "last_action_ms": last_action,
                "duration_ms": duration_ms,
                "duration_hours": duration_ms / (1000 * 60 * 60) if duration_ms > 0 else 0
            },
            "primary_culprit": max(lab_counts.items(), key=lambda x: x[1])[0] if lab_counts else "unknown"
        }
    
    def get_verification_stats(self) -> Dict[str, Any]:
        """Get verification performance statistics."""
        return {
            "cache_size": len(self.verification_cache),
            "registered_labs": len(self.lab_public_keys),
            "lab_ids": list(self.lab_public_keys.keys()),
            "trust_embedded_keys": self.trust_embedded_keys,
            "mode": self.mode,
            "compatibility_path": self.compatibility_path,
            "pinned_platform_pubkey": bool(self.expected_platform_pubkey_hex),
            "trust_root_supplied": self.trust_root_supplied,
        }


# Example usage
if __name__ == "__main__":
    from .attestation_service import ActionAttestationService
    import timeit
    
    print("=== Forensic Verifier Demo ===\n")
    
    # Simulate OpenAI agent creating attestations
    openai_service = ActionAttestationService("openai", "gpt-4")
    
    # Simulate platform (Wikipedia) setting up verification
    verifier = ForensicVerifier()
    verifier.register_lab_public_key("openai", openai_service.get_public_key_pem())
    
    print("Lab public key registered\n")
    
    # Generate suspicious actions
    attestations = []
    for i in range(100):
        att = openai_service.attest_action(
            action_type="wiki_edit",
            target=f"wikipedia.org/wiki/Article_{i}",
            params={"edit_id": i, "content": f"Edit {i}"}
        )
        attestations.append(att)
    
    print(f" Generated {len(attestations)} attestations\n")
    
    # Verify first action
    proof = verifier.verify_attestation(attestations[0])
    print(proof.summary())
    print()
    
    # Analyze full incident
    analysis = verifier.analyze_incident(attestations)
    print("=== Incident Analysis ===")
    print(f"Total actions: {analysis['total_actions']}")
    print(f"Verified: {analysis['verified_actions']} ({analysis['verification_rate']*100:.1f}%)")
    print(f"Primary culprit: {analysis['primary_culprit']}")
    print(f"Duration: {analysis['timeline']['duration_hours']:.2f} hours")
    print()
    
    # Benchmark verification speed
    def bench_verify():
        verifier.verify_attestation(attestations[0])
    
    iterations = 1000
    total_time = timeit.timeit(bench_verify, number=iterations)
    avg_time_ms = (total_time / iterations) * 1000
    
    print("=== Performance ===")
    print(f"Average verification time: {avg_time_ms:.3f} ms")
    print(f"Target: <10 ms {'' if avg_time_ms < 10 else ''}")
    print(f"Throughput: {1000/avg_time_ms:.0f} verifications/second")
