"""Envelope-encrypted treaty storage, crypto-shredding, and Merkle ledger."""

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


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def merkle_root(leaves: list[str]) -> str:
    if not leaves:
        return _sha256_hex(b"safe-harbor-empty-ledger")
    level = [bytes.fromhex(leaf) if len(leaf) == 64 else hashlib.sha256(leaf.encode()).digest() for leaf in leaves]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        nxt = []
        for i in range(0, len(level), 2):
            nxt.append(hashlib.sha256(level[i] + level[i + 1]).digest())
        level = nxt
    return level[0].hex()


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
                self._conn.execute(
                    """
                    INSERT INTO merkle_ledger(event_type, leaf_sha256, merkle_root, signature_hex, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (event_type, leaf, root, signature, time.time()),
                )
            counts = self.counts()
        return {
            "event_type": event_type,
            "leaf_sha256": leaf,
            "merkle_root": root,
            "signature_hex": signature,
            "counts": counts,
        }

    def latest_root(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM merkle_ledger ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        return dict(row) if row else None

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
