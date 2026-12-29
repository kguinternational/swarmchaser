"""
Minimal append-only transparency log for attestations and key publications.

This is a local Merkle log, not a Sigstore/Rekor deployment. It gives
verifiers inclusion proofs over published leaves so a signature is not the
only evidence a key or attestation existed. Leaves are append-only; the log
does not rewrite history.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any


LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash_leaf(payload: bytes) -> bytes:
    return _sha256(LEAF_PREFIX + payload)


def hash_children(left: bytes, right: bytes) -> bytes:
    return _sha256(NODE_PREFIX + left + right)


def canonical_leaf_bytes(entry: dict[str, Any]) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True)
class InclusionProof:
    """Merkle inclusion proof for one leaf."""

    leaf_index: int
    tree_size: int
    leaf_hash_hex: str
    audit_path_hex: tuple[str, ...]
    root_hex: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "leaf_index": self.leaf_index,
            "tree_size": self.tree_size,
            "leaf_hash_hex": self.leaf_hash_hex,
            "audit_path_hex": list(self.audit_path_hex),
            "root_hex": self.root_hex,
        }


def merkle_root(leaf_hashes: list[bytes]) -> bytes:
    if not leaf_hashes:
        return _sha256(b"")
    level = list(leaf_hashes)
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(hash_children(level[i], level[i + 1]))
            else:
                nxt.append(level[i])
        level = nxt
    return level[0]


def inclusion_path(leaf_hashes: list[bytes], leaf_index: int) -> list[bytes]:
    if leaf_index < 0 or leaf_index >= len(leaf_hashes):
        raise IndexError("leaf_index out of range")
    path: list[bytes] = []
    level = list(leaf_hashes)
    index = leaf_index
    while len(level) > 1:
        if index % 2 == 0:
            if index + 1 < len(level):
                path.append(level[index + 1])
        else:
            path.append(level[index - 1])
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(hash_children(level[i], level[i + 1]))
            else:
                nxt.append(level[i])
        level = nxt
        index //= 2
    return path


def verify_inclusion_proof(
    leaf_payload: bytes,
    proof: InclusionProof | dict[str, Any],
    expected_root_hex: str | None = None,
) -> bool:
    """Return True iff the leaf is included under the proof root."""
    if isinstance(proof, dict):
        proof = InclusionProof(
            leaf_index=int(proof["leaf_index"]),
            tree_size=int(proof["tree_size"]),
            leaf_hash_hex=str(proof["leaf_hash_hex"]),
            audit_path_hex=tuple(proof["audit_path_hex"]),
            root_hex=str(proof["root_hex"]),
        )
    computed_leaf = hash_leaf(leaf_payload).hex()
    if computed_leaf != proof.leaf_hash_hex:
        return False
    if proof.leaf_index < 0 or proof.tree_size <= 0 or proof.leaf_index >= proof.tree_size:
        return False

    digest = bytes.fromhex(proof.leaf_hash_hex)
    index = proof.leaf_index
    size = proof.tree_size
    path = list(proof.audit_path_hex)
    path_i = 0

    while size > 1:
        if index % 2 == 0:
            if index + 1 < size:
                if path_i >= len(path):
                    return False
                digest = hash_children(digest, bytes.fromhex(path[path_i]))
                path_i += 1
        else:
            if path_i >= len(path):
                return False
            digest = hash_children(bytes.fromhex(path[path_i]), digest)
            path_i += 1
        index //= 2
        size = (size + 1) // 2

    if path_i != len(path):
        return False
    root_hex = digest.hex()
    if root_hex != proof.root_hex:
        return False
    if expected_root_hex is not None and root_hex != expected_root_hex:
        return False
    return True


class TransparencyLog:
    """Append-only log of attestation and well-known publication leaves."""

    def __init__(self) -> None:
        self._entries: list[dict[str, Any]] = []
        self._leaf_hashes: list[bytes] = []

    def __len__(self) -> int:
        return len(self._entries)

    @property
    def tree_size(self) -> int:
        return len(self._entries)

    def root_hex(self) -> str:
        return merkle_root(self._leaf_hashes).hex()

    def checkpoint(self) -> dict[str, Any]:
        """Current log head: tree size plus Merkle root."""
        return {"tree_size": self.tree_size, "root_hex": self.root_hex()}

    def append(self, entry: dict[str, Any]) -> InclusionProof:
        stored = dict(entry)
        stored["log_index"] = len(self._entries)
        payload = canonical_leaf_bytes(stored)
        leaf = hash_leaf(payload)
        self._entries.append(stored)
        self._leaf_hashes.append(leaf)
        return self.inclusion_proof(stored["log_index"])

    def append_attestation(self, attestation: Any) -> InclusionProof:
        data = attestation.to_dict() if hasattr(attestation, "to_dict") else dict(attestation)
        return self.append({"kind": "attestation", "attestation": data})

    def append_well_known(self, document: dict[str, Any]) -> InclusionProof:
        return self.append({"kind": "well_known_publication", "document": dict(document)})

    def leaf_payload(self, leaf_index: int) -> bytes:
        return canonical_leaf_bytes(self._entries[leaf_index])

    def inclusion_proof(self, leaf_index: int) -> InclusionProof:
        path = inclusion_path(self._leaf_hashes, leaf_index)
        return InclusionProof(
            leaf_index=leaf_index,
            tree_size=self.tree_size,
            leaf_hash_hex=self._leaf_hashes[leaf_index].hex(),
            audit_path_hex=tuple(h.hex() for h in path),
            root_hex=self.root_hex(),
        )

    def verify_leaf(self, leaf_index: int, proof: InclusionProof | None = None) -> bool:
        proof = proof or self.inclusion_proof(leaf_index)
        return verify_inclusion_proof(
            self.leaf_payload(leaf_index),
            proof,
            expected_root_hex=self.root_hex(),
        )
