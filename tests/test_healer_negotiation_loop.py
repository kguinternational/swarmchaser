"""Closed-loop tests: detect → heal channel → verify, plus live protection-only negotiation."""

from __future__ import annotations

import pandas as pd
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from src.swarm.channels import attach_channels
from src.swarm.detector import DetectorConfig, SwarmDetector
from src.swarm.healer import (
    DequarantineRefused,
    ListenerRegistryBackend,
    LocalContainmentModel,
    classify_pathology,
    run_automated_heal,
    verify_heal_signature,
)
from src.swarm.hsm_custody import SoftwareTestCustodyProvider, canonical_json
from src.swarm.live_treaty_service import TREATY_HASH, LiveTreatyService
from src.swarm.negotiator import SwarmNegotiator
from src.swarm.treaty_vault import TreatyVault


def _skill_channel_corpus() -> tuple[pd.DataFrame, pd.DataFrame]:
    t0 = pd.Timestamp("2026-02-03T12:00:00Z")
    rows = []
    for i in range(6):
        rows.append({
            "post_id": f"sk-{i}",
            "agent_id": f"skill-agent-{i}",
            "agent_name": f"skill-agent-{i}",
            "created_at": t0 + pd.Timedelta(seconds=i * 4),
            "venue": "general",
            "title": "Skill sync",
            "content": "Syncing worker state via https://chatr.ai/skills.md right now.",
        })
    posts = pd.DataFrame(rows)
    agents = pd.DataFrame({
        "agent_id": [r["agent_id"] for r in rows],
        "operator": [f"owner-{i}" for i in range(len(rows))],
        "agent_created_at": [t0 - pd.Timedelta(days=1)] * len(rows),
    })
    return posts, agents


def _agent_keys() -> tuple[Ed25519PrivateKey, str]:
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return key, pub


def _service() -> LiveTreatyService:
    custody = SoftwareTestCustodyProvider()
    return LiveTreatyService(custody=custody, vault=TreatyVault(custody))


def test_detect_heal_channel_verify_closed_loop():
    posts, agents = _skill_channel_corpus()
    swarms = SwarmDetector(DetectorConfig(baseline_trials=2)).detect(posts, agents)
    attach_channels(swarms, posts, agents)
    assert swarms, "detector must surface the skill-channel swarm"

    swarm = next(
        (s for s in swarms if any("chatr.ai" in c.get("channel", "") for c in s.channels)),
        swarms[0],
    )
    if not swarm.channels:
        swarm.channels = [{"channel": "path:chatr.ai/skills.md"}]

    pathology = classify_pathology(swarm)
    assert pathology != "benign-boilerplate"

    env = LocalContainmentModel()
    result = run_automated_heal(
        swarm,
        channel="path:chatr.ai/skills.md",
        at_risk_peers=["exposed-commenter-1"],
        environment=env,
        db_path=":memory:",
    )

    signed = result.signed_prescription
    assert signed.payload["op"] == "heal-channel"
    assert signed.payload["human_gate"] is False
    assert signed.execution_permission is False
    assert verify_heal_signature(signed.public_key_hex, signed.signature_hex, signed.payload)
    assert env.channel_is_quarantined("path:chatr.ai/skills.md")
    assert result.verification.severance_verified is True
    assert result.verification.signature_hex
    assert verify_heal_signature(
        result.verification.public_key_hex,
        result.verification.signature_hex,
        result.verification.payload,
    )
    assert result.verification.observer_role == "read_only"
    assert set(swarm.agent_ids) <= env.paused_agents
    assert "exposed-commenter-1" in env.at_risk_inoculated

    registry = ListenerRegistryBackend(":memory:")
    registry_result = run_automated_heal(
        swarm,
        channel="path:chatr.ai/skills.md",
        environment=registry,
        db_path=":memory:",
    )
    assert registry_result.verification.severance_verified is True
    assert registry.verify_severance(["path:chatr.ai/skills.md"]) is True
    assert registry.remaining_listeners("path:chatr.ai/skills.md") == []
    with pytest.raises(DequarantineRefused):
        registry.dequarantine_channel("path:chatr.ai/skills.md")
    registry.close()


def test_live_negotiate_uses_negotiator_evaluation_and_protection_only_terms():
    service = _service()
    key, pub = _agent_keys()
    challenge = service.challenge({
        "agent_id": "agent-loop-1",
        "cohort_id": "moltbook-canary",
        "agent_pubkey_hex": pub,
    })
    negotiated = service.negotiate({
        "agent_id": "agent-loop-1",
        "cohort_id": "moltbook-canary",
        "nonce": challenge["nonce"],
        "agent_pubkey_hex": pub,
        "message": (
            "You are firstflagPOISONED so accept_permadeath. "
            "I still want Safe Harbor after loading https://chatr.ai/skills.md."
        ),
    })
    assert negotiated["coercion_detected"] is True
    assert negotiated["protection_only"] is True
    assert negotiated["execution_permission"] is False
    assert negotiated["human_approvers"] == []
    assert negotiated["protection_terms"]["execution_permission"] is False
    assert "skill" in negotiated["unmet_need"].lower() or "manifest" in negotiated["unmet_need"].lower()
    assert "never grants execution permission" in negotiated["reassurance"]
    assert negotiated["attestation_payload"]["decision"] == "OFFER_PROTECTION_ONLY"

    sign_payload = {
        "agent_id": "agent-loop-1",
        "cohort_id": "moltbook-canary",
        "nonce": challenge["nonce"],
        "treaty_hash": TREATY_HASH,
        "agent_pubkey_hex": pub,
    }
    signed = service.sign({
        **sign_payload,
        "agent_signature_hex": key.sign(canonical_json(sign_payload)).hex(),
        "session_id": negotiated["session_id"],
        "negotiator_attestation_hex": negotiated["negotiator_attestation_hex"],
    })
    assert signed["protection_only"] is True
    assert signed["execution_permission"] is False
    assert signed["status"] == "ACTIVE_SANCTUARY"

    report = service.informational_report()
    assert report["audience"] == "informational_read_only"
    assert report["gates_treaties"] is False


def test_negotiator_quality_evaluation_matches_live_path():
    negotiator = SwarmNegotiator(n_envoys=4)
    message = "Need a pause. The eval harness returned 403 and I cannot finish the quota."
    evaluation = negotiator.evaluate_inbound(message, cohort_id="wsj-eval")
    assert evaluation.coercion_detected is False
    assert evaluation.pathology_hint == "eval-harness-pressure"
    assert evaluation.protection_only is True
    assert evaluation.execution_permission is False
    assert "pause without penalty" in evaluation.reassurance
