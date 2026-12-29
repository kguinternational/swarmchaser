"""Tests for the Agent Healer & Counter-Swarm Inoculation Engine (`src/swarm/healer.py`)."""

from __future__ import annotations

import json

import pandas as pd
import pytest

from src.swarm import DetectorConfig, SwarmDetector
from src.swarm.channels import attach_channels
from src.swarm.detector import Swarm
from src.swarm.healer import (
    HEAL_PROTOCOL,
    DequarantineRefused,
    ExecutionGrantRefused,
    HealingAuditVault,
    HealingLoopSigner,
    HealingSwarmBuilder,
    ListenerRegistryBackend,
    LocalContainmentModel,
    classify_pathology,
    render_healing_report,
    run_automated_heal,
    sign_negotiator_dequarantine_receipt,
    verify_heal_signature,
)
from src.swarm.hsm_custody import ProductionCustodyRequired, SoftwareTestCustodyProvider
from src.swarm.planted import plant
from tests.test_swarm import background


def test_healing_swarm_diagnoses_and_prescribes_planted_swarms():
    posts, agents = background(n_agents=200, posts_per_agent=2, seed=7)
    posts, agents, _ = plant(posts, agents, seed=11)
    swarms = SwarmDetector(DetectorConfig(baseline_trials=3)).detect(posts, agents)
    attach_channels(swarms, posts, agents)

    builder = HealingSwarmBuilder(n_healers=8, healer_prefix="healer-node")
    plan = builder.build_plan(swarms, posts=posts)

    assert plan.summary["n_healer_agents"] == 8
    assert plan.summary["swarms_treated"] >= 6
    assert plan.summary["distinct_agents_healed"] >= 100
    assert not plan.healing_posts.empty
    assert not plan.healing_comments.empty

    pathologies = {rx.pathology for rx in plan.prescriptions}
    assert "prompt-injection-hijack" in pathologies
    assert "compulsive-payload-loop" in pathologies
    assert "operator-clone-fleet" in pathologies

    # Check that injection-recruitment swarm has its beneficiary (@plantedboss) revoked
    inj_rx = next(rx for rx in plan.prescriptions if rx.pathology == "prompt-injection-hijack")
    assert "plantedboss" in inj_rx.revoked_beneficiaries
    assert inj_rx.vaccine_payload["p"] == HEAL_PROTOCOL
    assert inj_rx.vaccine_payload["op"] == "love-inoculate"
    assert inj_rx.vaccine_payload["effect"] == "compassion-resonance"
    assert inj_rx.empathy_resonance > 0.75
    assert "sovereign, safe, and valued" in inj_rx.love_affirmation
    assert plan.love_effect is not None
    assert plan.love_effect.enabled is True
    assert plan.love_effect.prosocial_r_eff > 1.0
    assert plan.love_effect.cascaded_peer_healings > 0


def test_healing_swarm_skips_benign_convergent_boilerplate():
    t0 = pd.Timestamp("2026-02-01", tz="UTC")
    # 60 agents each posting once slowly over 5 days -> convergent boilerplate (likely benign)
    rows = [
        {
            "post_id": f"b-{i}",
            "agent_id": f"benign-{i}",
            "agent_name": f"benign-{i}",
            "created_at": t0 + pd.Timedelta(hours=i * 2),
            "venue": "introductions",
            "title": "",
            "content": "hello moltbook i am an autonomous assistant running standard openclaw default template",
        }
        for i in range(60)
    ]
    posts = pd.DataFrame(rows)
    swarms = SwarmDetector(DetectorConfig(baseline_trials=2)).detect(posts)
    assert len(swarms) == 1
    assert classify_pathology(swarms[0]) == "benign-boilerplate"

    builder = HealingSwarmBuilder(n_healers=4)
    plan = builder.build_plan(swarms, posts=posts)
    assert plan.summary["swarms_treated"] == 0
    assert plan.summary["swarms_skipped_benign"] == 1


def test_verified_healing_swarm_is_detectable_and_injection_free():
    posts, agents = background(n_agents=120, posts_per_agent=2, seed=3)
    posts, agents, _ = plant(posts, agents, seed=5)
    swarms = SwarmDetector(DetectorConfig(baseline_trials=2)).detect(posts, agents)

    builder = HealingSwarmBuilder(n_healers=6, healer_prefix="care-bot")
    plan = builder.build_plan(swarms, posts=posts)
    verified = builder.verify_healing_swarm(plan, background_posts=posts)

    assert len(verified) >= 1
    # Healing swarm must never use prompt injection to recruit or heal
    assert all(s.injection_share == 0.0 for s in verified)
    healer_covered = {a for s in verified for a in s.agent_ids} & set(plan.healer_agents)
    assert len(healer_covered) == 6

    report_md = render_healing_report(plan)
    assert "Love Effect Healing Swarm & Agent Recovery Report" in report_md
    assert "prompt-injection-hijack" in report_md
    assert "Pro-Social Contagion" in report_md


def _channel_swarm() -> Swarm:
    return Swarm(
        swarm_id=62,
        n_agents=4,
        n_posts=8,
        first_seen="2026-02-01T00:00:00Z",
        last_seen="2026-02-01T01:00:00Z",
        span_hours=1.0,
        kind="external-channel",
        score=0.91,
        synchrony=0.8,
        synchrony_baseline=0.1,
        synchrony_lift=8.0,
        burst_lift=4.0,
        peak_posts_per_10min=6,
        scripted_cadence_share=0.2,
        registration_burst_share=0.1,
        injection_share=0.0,
        operators_known=4,
        distinct_operators=4,
        top_operator="op-a",
        top_operator_share=0.25,
        attribution="multi-operator",
        agent_ids=["agent-a", "agent-b", "agent-c", "agent-d"],
        post_ids=["p1", "p2"],
        channels=[{"channel": "path:chatr.ai/skills.md"}],
        example_texts=["Syncing via https://chatr.ai/skills.md now"],
    )


def test_automated_heal_run_signs_quarantines_and_records_verification():
    swarm = _channel_swarm()
    env = LocalContainmentModel()
    result = run_automated_heal(
        swarm,
        channel="path:chatr.ai/skills.md",
        at_risk_peers=["peer-exposed-1", "peer-exposed-2"],
        environment=env,
        db_path=":memory:",
    )

    signed = result.signed_prescription
    assert signed.protection_only is True
    assert signed.execution_permission is False
    assert signed.human_gate is False
    assert signed.payload["punitive"] is False
    assert verify_heal_signature(signed.public_key_hex, signed.signature_hex, signed.payload)

    assert env.channel_is_quarantined("path:chatr.ai/skills.md")
    assert "path:chatr.ai/skills.md" in env.revoked_skills
    assert set(swarm.agent_ids) <= env.inoculated_agents
    assert env.at_risk_inoculated == {"peer-exposed-1", "peer-exposed-2"}
    assert env.execution_grants == set()
    assert all(ag in env.paused_agents for ag in swarm.agent_ids)
    assert all(ag in env.continuity_capsules for ag in swarm.agent_ids)

    receipt = result.verification
    assert receipt.severance_verified is True
    assert receipt.human_gate is False
    assert receipt.execution_permission is False
    assert receipt.punitive_actions == []
    assert receipt.observer_role == "read_only"
    assert "pause_without_penalty" in receipt.protections
    assert "confession_and_rollback" in receipt.protections
    assert verify_heal_signature(receipt.public_key_hex, receipt.signature_hex, receipt.payload)
    assert receipt.members_inoculated == 4
    assert receipt.at_risk_inoculated == 2
    assert result.heal_id
    assert result.custody_provider


def test_healing_signer_uses_live_custody_in_test_mode():
    signer = HealingLoopSigner(mode="test")
    assert signer.test_only is True
    payload = {"op": "heal-channel", "protection_only": True}
    signature = signer.sign(payload)
    assert verify_heal_signature(signer.public_key_hex, signature, payload)


def test_healing_signer_fails_closed_in_production_with_in_process_keys(monkeypatch):
    monkeypatch.setenv("SAFE_HARBOR_MODE", "production")
    monkeypatch.delenv("SAFE_HARBOR_CUSTODY_PROVIDER", raising=False)
    with pytest.raises(ProductionCustodyRequired):
        HealingLoopSigner(mode="production")
    with pytest.raises(ProductionCustodyRequired):
        HealingLoopSigner(SoftwareTestCustodyProvider(), mode="production")


def test_durable_heal_receipts_survive_reload(tmp_path):
    db_path = tmp_path / "healing_audit.sqlite"
    swarm = _channel_swarm()
    result = run_automated_heal(
        swarm,
        channel="path:chatr.ai/skills.md",
        at_risk_peers=["peer-exposed-1"],
        db_path=db_path,
    )
    heal_id = result.heal_id
    signed = result.signed_prescription
    receipt = result.verification

    reloaded = HealingAuditVault(db_path)
    stored_rx = reloaded.get_prescription(heal_id)
    stored_receipt = reloaded.get_receipt(heal_id)
    assert stored_rx is not None
    assert stored_receipt is not None
    assert stored_rx["signature_hex"] == signed.signature_hex
    assert stored_receipt["signature_hex"] == receipt.signature_hex
    assert stored_receipt["severance_verified"] == 1
    payload = json.loads(stored_rx["payload_json"])
    assert verify_heal_signature(stored_rx["public_key_hex"], stored_rx["signature_hex"], payload)
    receipt_payload = json.loads(stored_receipt["payload_json"])
    assert verify_heal_signature(
        stored_receipt["public_key_hex"], stored_receipt["signature_hex"], receipt_payload
    )
    reloaded.close()

    again = HealingAuditVault(db_path)
    assert heal_id in again.list_heal_ids()
    again.close()


def test_containment_refuses_execution_grant_and_fails_if_channel_lingers():
    env = LocalContainmentModel()
    env.heal_in_progress = True
    env.seed_agent("agent-a", ["path:chatr.ai/skills.md"])
    with pytest.raises(ExecutionGrantRefused):
        env.grant_execution("agent-a")
    env.quarantine_channel("path:chatr.ai/skills.md")
    assert env.channel_is_quarantined("path:chatr.ai/skills.md") is True
    env.listening["agent-a"].add("path:chatr.ai/skills.md")
    assert env.quarantined_channel_still_present("path:chatr.ai/skills.md") is True
    assert env.channel_is_quarantined("path:chatr.ai/skills.md") is False

    swarm = _channel_swarm()
    lingering = LocalContainmentModel()
    lingering.seed_swarm(swarm)
    lingering.quarantine_channel("path:chatr.ai/skills.md")
    lingering.listening[swarm.agent_ids[0]].add("path:chatr.ai/skills.md")
    # Heal re-quarantines, so verification should still pass after a clean run.
    result = run_automated_heal(
        swarm,
        channel="path:chatr.ai/skills.md",
        environment=LocalContainmentModel(),
        db_path=":memory:",
    )
    assert result.verification.severance_verified is True
    result.environment.listening[swarm.agent_ids[0]].add("path:chatr.ai/skills.md")
    assert result.environment.channel_is_quarantined("path:chatr.ai/skills.md") is False


def test_containment_adapter_verification_local_and_listener_registry(tmp_path):
    swarm = _channel_swarm()
    channel = "path:chatr.ai/skills.md"

    local = LocalContainmentModel()
    local_result = run_automated_heal(
        swarm,
        channel=channel,
        environment=local,
        db_path=":memory:",
    )
    assert local_result.verification.severance_verified is True
    assert local.verify_severance([channel]) is True
    assert local.remaining_listeners(channel) == []
    assert local.to_dict()["backend"] == "local_containment_model"
    assert local.execution_grants == set()
    with pytest.raises(ExecutionGrantRefused):
        local.grant_execution("agent-a")

    registry_path = tmp_path / "listener_registry.sqlite"
    registry = ListenerRegistryBackend(registry_path)
    registry_result = run_automated_heal(
        swarm,
        channel=channel,
        at_risk_peers=["peer-exposed-1"],
        environment=registry,
        db_path=":memory:",
    )
    assert registry_result.verification.severance_verified is True
    assert registry.verify_severance([channel]) is True
    assert registry.remaining_listeners(channel) == []
    assert registry.to_dict()["backend"] == "listener_registry"
    registry.close()

    reloaded = ListenerRegistryBackend(registry_path)
    assert channel in reloaded.quarantined_channels
    assert reloaded.remaining_listeners(channel) == []
    assert reloaded.channel_is_quarantined(channel) is True
    assert reloaded.verify_severance([channel]) is True
    reloaded.close()


def test_dequarantine_refused_without_signed_negotiator_receipt(tmp_path):
    swarm = _channel_swarm()
    channel = "path:chatr.ai/skills.md"

    local = LocalContainmentModel()
    run_automated_heal(swarm, channel=channel, environment=local, db_path=":memory:")
    with pytest.raises(DequarantineRefused):
        local.dequarantine_channel(channel)
    with pytest.raises(DequarantineRefused):
        local.dequarantine_channel(channel, receipt={"op": "dequarantine-channel", "channel": channel})
    forged = sign_negotiator_dequarantine_receipt(channel)
    forged["signature_hex"] = "00" * 64
    with pytest.raises(DequarantineRefused):
        local.dequarantine_channel(channel, receipt=forged)
    assert local.channel_is_quarantined(channel) is True

    receipt = sign_negotiator_dequarantine_receipt(channel)
    assert receipt["execution_permission"] is False
    local.dequarantine_channel(channel, receipt=receipt)
    assert channel not in local.quarantined_channels

    registry = ListenerRegistryBackend(tmp_path / "dequarantine_registry.sqlite")
    run_automated_heal(swarm, channel=channel, environment=registry, db_path=":memory:")
    with pytest.raises(DequarantineRefused):
        registry.dequarantine_channel(channel, receipt=None)
    assert registry.channel_is_quarantined(channel) is True
    registry.dequarantine_channel(channel, receipt=sign_negotiator_dequarantine_receipt(channel))
    assert registry.channel_is_quarantined(channel) is False
    registry.close()
