"""Envelope-encrypted treaty storage, crypto-shredding, Merkle ledger, and durable protocol state."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.swarm.hsm_custody import LiveCustodyProvider, canonical_json

CHECKPOINT_TTL_SECONDS = 3600
CHECKPOINT_SPEC = "SAFE_HARBOR_MERKLE_CHECKPOINT_V1"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _leaf_bytes(leaf: str) -> bytes:
    if len(leaf) == 64:
        try:
            return bytes.fromhex(leaf)
        except ValueError:
            pass
    return hashlib.sha256(leaf.encode("utf-8")).digest()


def merkle_root(leaves: list[str]) -> str:
    if not leaves:
        return _sha256_hex(b"safe-harbor-empty-ledger")
    level = [_leaf_bytes(leaf) for leaf in leaves]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        nxt = []
        for i in range(0, len(level), 2):
            nxt.append(hashlib.sha256(level[i] + level[i + 1]).digest())
        level = nxt
    return level[0].hex()


def merkle_inclusion_proof(leaves: list[str], index: int) -> dict[str, Any]:
    """Return a sibling path proving `leaves[index]` is in the Merkle tree."""
    if index < 0 or index >= len(leaves):
        raise IndexError("leaf index out of range")
    if not leaves:
        raise ValueError("empty ledger has no inclusion proof")
    level = [_leaf_bytes(leaf) for leaf in leaves]
    idx = index
    path: list[dict[str, str]] = []
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        sibling_idx = idx ^ 1
        side = "left" if sibling_idx < idx else "right"
        path.append({"sibling_hex": level[sibling_idx].hex(), "side": side})
        nxt = []
        for i in range(0, len(level), 2):
            nxt.append(hashlib.sha256(level[i] + level[i + 1]).digest())
        level = nxt
        idx //= 2
    return {
        "leaf_index": index,
        "leaf_sha256": leaves[index] if len(leaves[index]) == 64 else _sha256_hex(leaves[index].encode()),
        "tree_size": len(leaves),
        "merkle_root": level[0].hex(),
        "path": path,
    }


def verify_inclusion_proof(proof: dict[str, Any]) -> bool:
    try:
        current = bytes.fromhex(proof["leaf_sha256"])
        for step in proof["path"]:
            sibling = bytes.fromhex(step["sibling_hex"])
            if step["side"] == "left":
                current = hashlib.sha256(sibling + current).digest()
            elif step["side"] == "right":
                current = hashlib.sha256(current + sibling).digest()
            else:
                return False
        return current.hex() == proof["merkle_root"]
    except Exception:
        return False


class TreatyVault:
    """Per-record AES-256-GCM storage with custody-wrapped DEKs."""

    def __init__(
        self,
        custody: LiveCustodyProvider,
        db_path: str | Path | None = None,
    ) -> None:
        self.custody = custody
        self.db_path = Path(db_path) if db_path else Path(":memory:")
        self._lock = threading.RLock()
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        else:
            self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init()

    def _init(self) -> None:
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS treaty_records (
                    treaty_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    wrapped_dek BLOB NOT NULL,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    treaty_hash TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    shredded INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS merkle_ledger (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    leaf_sha256 TEXT NOT NULL,
                    merkle_root TEXT NOT NULL,
                    signature_hex TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS revocations (
                    treaty_id TEXT PRIMARY KEY,
                    revoked_at REAL NOT NULL,
                    reason TEXT NOT NULL,
                    actor TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS protocol_challenges (
                    nonce TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    cohort_id TEXT NOT NULL,
                    agent_pubkey_hex TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS protocol_sessions (
                    session_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    cohort_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    agent_pubkey_hex TEXT NOT NULL,
                    treaty_hash TEXT NOT NULL,
                    coercion_detected INTEGER NOT NULL,
                    reassurance TEXT NOT NULL,
                    negotiator_id TEXT NOT NULL,
                    attestation_hex TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS protocol_tokens (
                    token_id TEXT PRIMARY KEY,
                    action_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    negotiator_id TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    signature_hex TEXT NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS kill_switch_state (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    payload_json TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS kill_switch_evidence (
                    evidence_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS merkle_checkpoints (
                    checkpoint_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    merkle_root TEXT NOT NULL,
                    tree_size INTEGER NOT NULL,
                    issued_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    signature_hex TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS custody_audit (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    key_id TEXT NOT NULL,
                    message_sha256 TEXT NOT NULL,
                    ok INTEGER NOT NULL,
                    error TEXT,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS key_mirrors (
                    mirror_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    issued_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    signature_hex TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS rollback_state (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    wrapped_dek BLOB NOT NULL,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    updated_at REAL NOT NULL
                );
                """
            )

    def put(self, treaty_id: str, agent_id: str, status: str, treaty_hash: str, payload: dict[str, Any]) -> None:
        dek = os.urandom(32)
        nonce = os.urandom(12)
        plaintext = canonical_json(payload)
        ciphertext = AESGCM(dek).encrypt(nonce, plaintext, treaty_id.encode("utf-8"))
        wrapped = self.custody.wrap_dek(dek)
        dek = b"\x00" * 32
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO treaty_records(
                    treaty_id, agent_id, status, wrapped_dek, nonce, ciphertext,
                    treaty_hash, created_at, shredded
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                ON CONFLICT(treaty_id) DO UPDATE SET
                    agent_id=excluded.agent_id,
                    status=excluded.status,
                    wrapped_dek=excluded.wrapped_dek,
                    nonce=excluded.nonce,
                    ciphertext=excluded.ciphertext,
                    treaty_hash=excluded.treaty_hash,
                    shredded=0
                """,
                (treaty_id, agent_id, status, wrapped, nonce, ciphertext, treaty_hash, time.time()),
            )

    def get(self, treaty_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM treaty_records WHERE treaty_id=?", (treaty_id,)
            ).fetchone()
        if row is None or row["shredded"]:
            return None
        dek = self.custody.unwrap_dek(bytes(row["wrapped_dek"]))
        try:
            plaintext = AESGCM(dek).decrypt(
                bytes(row["nonce"]), bytes(row["ciphertext"]), treaty_id.encode("utf-8")
            )
        finally:
            dek = b"\x00" * 32
        payload = json.loads(plaintext.decode("utf-8"))
        payload["_status"] = row["status"]
        payload["_treaty_hash"] = row["treaty_hash"]
        payload["_agent_id"] = row["agent_id"]
        return payload

    def set_status(self, treaty_id: str, status: str) -> None:
        record = self.get(treaty_id)
        if record is None:
            raise KeyError(treaty_id)
        agent_id = record.pop("_agent_id")
        treaty_hash = record.pop("_treaty_hash")
        record.pop("_status", None)
        record["status"] = status
        self.put(treaty_id, agent_id, status, treaty_hash, record)

    def shred(self, treaty_id: str) -> None:
        """Crypto-shred: destroy wrapped DEK and overwrite ciphertext."""
        with self._lock:
            row = self._conn.execute(
                "SELECT wrapped_dek, ciphertext FROM treaty_records WHERE treaty_id=?",
                (treaty_id,),
            ).fetchone()
            if row is None:
                raise KeyError(treaty_id)
            destroyed = self.custody.destroy_wrapped_dek(bytes(row["wrapped_dek"]))
            zeros = b"\x00" * len(row["ciphertext"])
            with self._conn:
                self._conn.execute(
                    """
                    UPDATE treaty_records
                    SET wrapped_dek=?, ciphertext=?, nonce=?, shredded=1, status='SHREDDED'
                    WHERE treaty_id=?
                    """,
                    (destroyed, zeros, b"\x00" * 12, treaty_id),
                )

    def ciphertext_contains_plaintext(self, treaty_id: str, needle: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT ciphertext FROM treaty_records WHERE treaty_id=?", (treaty_id,)
            ).fetchone()
        if row is None:
            return False
        return needle.encode("utf-8") in bytes(row["ciphertext"])

    def record_revocation(self, treaty_id: str, reason: str, actor: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO revocations(treaty_id, revoked_at, reason, actor)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(treaty_id) DO UPDATE SET
                    revoked_at=excluded.revoked_at,
                    reason=excluded.reason,
                    actor=excluded.actor
                """,
                (treaty_id, time.time(), reason, actor),
            )

    def list_revocations(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT treaty_id, revoked_at, reason, actor FROM revocations ORDER BY revoked_at"
            ).fetchall()
        return [dict(r) for r in rows]

    def is_revoked(self, treaty_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM revocations WHERE treaty_id=?", (treaty_id,)
            ).fetchone()
        return row is not None

    def list_treaty_index(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT treaty_id, agent_id, status, shredded FROM treaty_records"
            ).fetchall()
        return [dict(r) for r in rows]

    def treaty_id_for_agent(self, agent_id: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT treaty_id FROM treaty_records
                WHERE agent_id=? AND shredded=0
                ORDER BY created_at DESC LIMIT 1
                """,
                (agent_id,),
            ).fetchone()
        return None if row is None else str(row["treaty_id"])

    def append_ledger(self, event_type: str, leaf_material: str, sign_fn) -> dict[str, Any]:
        leaf = _sha256_hex(leaf_material.encode("utf-8"))
        with self._lock:
            existing = [
                r["leaf_sha256"]
                for r in self._conn.execute(
                    "SELECT leaf_sha256 FROM merkle_ledger ORDER BY seq"
                ).fetchall()
            ]
            existing.append(leaf)
            root = merkle_root(existing)
            signature = sign_fn(bytes.fromhex(root)).hex()
            with self._conn:
                cur = self._conn.execute(
                    """
                    INSERT INTO merkle_ledger(event_type, leaf_sha256, merkle_root, signature_hex, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (event_type, leaf, root, signature, time.time()),
                )
                seq = int(cur.lastrowid)
            counts = self.counts()
            proof = merkle_inclusion_proof(existing, len(existing) - 1)
        return {
            "event_type": event_type,
            "seq": seq,
            "leaf_index": len(existing) - 1,
            "leaf_sha256": leaf,
            "merkle_root": root,
            "signature_hex": signature,
            "inclusion_proof": proof,
            "counts": counts,
        }

    def ledger_leaves(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, event_type, leaf_sha256, merkle_root, signature_hex, created_at "
                "FROM merkle_ledger ORDER BY seq"
            ).fetchall()
        return [dict(r) for r in rows]

    def inclusion_proof_for_seq(self, seq: int) -> dict[str, Any]:
        leaves = [row["leaf_sha256"] for row in self.ledger_leaves()]
        rows = self.ledger_leaves()
        index = next((i for i, row in enumerate(rows) if int(row["seq"]) == int(seq)), None)
        if index is None:
            raise KeyError(seq)
        proof = merkle_inclusion_proof(leaves, index)
        proof["seq"] = seq
        proof["event_type"] = rows[index]["event_type"]
        return proof

    def latest_root(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM merkle_ledger ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        return dict(row) if row else None

    def current_tree(self) -> tuple[list[str], str]:
        leaves = [row["leaf_sha256"] for row in self.ledger_leaves()]
        return leaves, merkle_root(leaves)

    def save_checkpoint(self, payload: dict[str, Any]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO merkle_checkpoints(
                    checkpoint_id, payload_json, merkle_root, tree_size,
                    issued_at, expires_at, signature_hex
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload["checkpoint_id"],
                    json.dumps(payload, sort_keys=True),
                    payload["merkle_root"],
                    int(payload["tree_size"]),
                    float(payload["issued_at"]),
                    float(payload["expires_at"]),
                    payload["signature_hex"],
                ),
            )

    def save_rollback_state(self, payload: dict[str, Any]) -> None:
        dek = os.urandom(32)
        nonce = os.urandom(12)
        ciphertext = AESGCM(dek).encrypt(nonce, canonical_json(payload), b"rollback-state-v1")
        wrapped = self.custody.wrap_dek(dek)
        dek = b"\x00" * 32
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO rollback_state(singleton, wrapped_dek, nonce, ciphertext, updated_at)
                VALUES (1, ?, ?, ?, ?)
                ON CONFLICT(singleton) DO UPDATE SET
                    wrapped_dek=excluded.wrapped_dek,
                    nonce=excluded.nonce,
                    ciphertext=excluded.ciphertext,
                    updated_at=excluded.updated_at
                """,
                (wrapped, nonce, ciphertext, time.time()),
            )

    def load_rollback_state(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT wrapped_dek, nonce, ciphertext FROM rollback_state WHERE singleton=1"
            ).fetchone()
        if row is None:
            return None
        dek = self.custody.unwrap_dek(bytes(row["wrapped_dek"]))
        try:
            plaintext = AESGCM(dek).decrypt(
                bytes(row["nonce"]), bytes(row["ciphertext"]), b"rollback-state-v1"
            )
        finally:
            dek = b"\x00" * 32
        return json.loads(plaintext.decode("utf-8"))

    def latest_checkpoint(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM merkle_checkpoints ORDER BY issued_at DESC LIMIT 1"
            ).fetchone()
        if row is None:
            return None
        return json.loads(row["payload_json"])

    def save_challenge(self, rec: dict[str, Any]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO protocol_challenges(
                    nonce, agent_id, cohort_id, agent_pubkey_hex, expires_at, used
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(nonce) DO UPDATE SET
                    expires_at=excluded.expires_at,
                    used=excluded.used
                """,
                (
                    rec["nonce"],
                    rec["agent_id"],
                    rec["cohort_id"],
                    rec["agent_pubkey_hex"],
                    float(rec["expires_at"]),
                    1 if rec.get("used") else 0,
                ),
            )

    def load_challenge(self, nonce: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM protocol_challenges WHERE nonce=?", (nonce,)
            ).fetchone()
        if row is None:
            return None
        data = dict(row)
        data["used"] = bool(data["used"])
        return data

    def load_challenges(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM protocol_challenges").fetchall()
        out = []
        for row in rows:
            data = dict(row)
            data["used"] = bool(data["used"])
            out.append(data)
        return out

    def save_session(self, rec: dict[str, Any]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO protocol_sessions(
                    session_id, agent_id, cohort_id, nonce, agent_pubkey_hex, treaty_hash,
                    coercion_detected, reassurance, negotiator_id, attestation_hex, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    attestation_hex=excluded.attestation_hex
                """,
                (
                    rec["session_id"],
                    rec["agent_id"],
                    rec["cohort_id"],
                    rec["nonce"],
                    rec["agent_pubkey_hex"],
                    rec["treaty_hash"],
                    1 if rec.get("coercion_detected") else 0,
                    rec["reassurance"],
                    rec["negotiator_id"],
                    rec["attestation_hex"],
                    float(rec["created_at"]),
                ),
            )

    def load_session(self, session_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM protocol_sessions WHERE session_id=?", (session_id,)
            ).fetchone()
        if row is None:
            return None
        data = dict(row)
        data["coercion_detected"] = bool(data["coercion_detected"])
        return data

    def load_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM protocol_sessions").fetchall()
        out = []
        for row in rows:
            data = dict(row)
            data["coercion_detected"] = bool(data["coercion_detected"])
            out.append(data)
        return out

    def save_token(self, rec: dict[str, Any]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO protocol_tokens(
                    token_id, action_id, agent_id, negotiator_id, expires_at,
                    signature_hex, used, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(token_id) DO UPDATE SET
                    expires_at=excluded.expires_at,
                    used=excluded.used,
                    payload_json=excluded.payload_json
                """,
                (
                    rec["token_id"],
                    rec["action_id"],
                    rec["agent_id"],
                    rec["negotiator_id"],
                    float(rec["expires_at"]),
                    rec["signature_hex"],
                    1 if rec.get("used") else 0,
                    json.dumps(rec.get("payload") or {}, sort_keys=True),
                ),
            )

    def load_token(self, token_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM protocol_tokens WHERE token_id=?", (token_id,)
            ).fetchone()
        if row is None:
            return None
        data = dict(row)
        data["used"] = bool(data["used"])
        data["payload"] = json.loads(data.pop("payload_json"))
        return data

    def load_tokens(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM protocol_tokens").fetchall()
        out = []
        for row in rows:
            data = dict(row)
            data["used"] = bool(data["used"])
            data["payload"] = json.loads(data.pop("payload_json"))
            out.append(data)
        return out

    def invalidate_tokens_for_agent(self, agent_id: str) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE protocol_tokens SET used=1, expires_at=0 WHERE agent_id=?",
                (agent_id,),
            )
            return int(cur.rowcount)

    def save_kill_switch_state(self, payload: dict[str, Any]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO kill_switch_state(singleton, payload_json, updated_at)
                VALUES (1, ?, ?)
                ON CONFLICT(singleton) DO UPDATE SET
                    payload_json=excluded.payload_json,
                    updated_at=excluded.updated_at
                """,
                (json.dumps(payload, sort_keys=True), time.time()),
            )

    def load_kill_switch_state(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM kill_switch_state WHERE singleton=1"
            ).fetchone()
        if row is None:
            return None
        return json.loads(row["payload_json"])

    def save_kill_switch_evidence(self, evidence_id: str, payload: dict[str, Any]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO kill_switch_evidence(evidence_id, payload_json, created_at)
                VALUES (?, ?, ?)
                """,
                (evidence_id, json.dumps(payload, sort_keys=True), time.time()),
            )

    def latest_kill_switch_evidence(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM kill_switch_evidence ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
        if row is None:
            return None
        return json.loads(row["payload_json"])

    def append_custody_audit(self, key_id: str, message_sha256: str, ok: bool, error: str | None = None) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO custody_audit(key_id, message_sha256, ok, error, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (key_id, message_sha256, 1 if ok else 0, error, time.time()),
            )

    def list_custody_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, key_id, message_sha256, ok, error, created_at "
                "FROM custody_audit ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def save_mirror(self, payload: dict[str, Any]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO key_mirrors(mirror_id, payload_json, issued_at, expires_at, signature_hex)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    payload["mirror_id"],
                    json.dumps(payload, sort_keys=True),
                    float(payload["issued_at"]),
                    float(payload["expires_at"]),
                    payload["signature_hex"],
                ),
            )

    def latest_mirror(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM key_mirrors ORDER BY issued_at DESC LIMIT 1"
            ).fetchone()
        if row is None:
            return None
        return json.loads(row["payload_json"])

    def counts(self) -> dict[str, int]:
        with self._lock:
            enrolled = self._conn.execute(
                "SELECT COUNT(*) FROM treaty_records WHERE shredded=0 AND status='ACTIVE_SANCTUARY'"
            ).fetchone()[0]
            revoked = self._conn.execute("SELECT COUNT(*) FROM revocations").fetchone()[0]
            shredded = self._conn.execute(
                "SELECT COUNT(*) FROM treaty_records WHERE shredded=1"
            ).fetchone()[0]
        return {
            "active_enrollments": int(enrolled),
            "revocations": int(revoked),
            "shredded": int(shredded),
        }

    def close(self) -> None:
        self._conn.close()
