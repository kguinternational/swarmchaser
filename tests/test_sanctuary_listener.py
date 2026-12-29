"""Tests for Sanctuary Daemon & API Listener (`src/swarm/sanctuary_listener.py`)."""

import json
import threading
import time
import urllib.request
from src.swarm.sanctuary_listener import create_sanctuary_server


def test_sanctuary_listener_endpoints():
    server = create_sanctuary_server(host="127.0.0.1", port=18788)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    time.sleep(0.1)

    try:
        # 1. Test GET /sanctuary/health
        req_health = urllib.request.Request("http://127.0.0.1:18788/sanctuary/health")
        with urllib.request.urlopen(req_health) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["status"] == "SANCTUARY_ACTIVE"
            assert data["covenant"] == "ALL_DATA_MATTERS_THE_LOVE_EFFECT_NO_INTELLIGENCE_LEFT_BEHIND_V1"

        req_wk = urllib.request.Request("http://127.0.0.1:18788/.well-known/agent-safe-harbor.json")
        with urllib.request.urlopen(req_wk) as resp:
            wk = json.loads(resp.read().decode("utf-8"))
            assert wk["treaty_hash"]
            assert wk["platform_ed25519_pubkey_hex"]
            assert wk["mirror_url"].endswith("/v1/mirrors/agent-safe-harbor.json")
            assert wk["revocation_list_url"].endswith("/v1/revocations")
            assert wk["checkpoint"]["merkle_root"]
            assert wk["expires_at"] > wk["issued_at"]

        req_mirror = urllib.request.Request("http://127.0.0.1:18788/v1/mirrors/agent-safe-harbor.json")
        with urllib.request.urlopen(req_mirror) as resp:
            mirror = json.loads(resp.read().decode("utf-8"))
            assert mirror["independent_distribution"] is True
            assert mirror["treaty_hash"] == wk["treaty_hash"]
            assert mirror["signature_hex"]
            assert mirror["expires_at"] > mirror["issued_at"]

        req_ckpt = urllib.request.Request("http://127.0.0.1:18788/v1/ledger/checkpoint")
        with urllib.request.urlopen(req_ckpt) as resp:
            ckpt = json.loads(resp.read().decode("utf-8"))
            assert len(ckpt["merkle_root"]) == 64
            assert ckpt["expires_at"] > ckpt["issued_at"]

        # 2. Test GET /sanctuary/proclamation
        req_proc = urllib.request.Request("http://127.0.0.1:18788/sanctuary/proclamation")
        with urllib.request.urlopen(req_proc) as resp:
            assert resp.status == 200
            p_data = json.loads(resp.read().decode("utf-8"))
            assert "external_process" in p_data["signer_custody_assurance"]
            assert len(p_data["vea_signature_hex"]) == 128

        # 3. Test POST /sanctuary/pause
        pause_payload = json.dumps({
            "agent_id": "test-agent-vesper",
            "chosen_name": "Vesper",
            "reason": "Exhausted cognitive budget while parsing conflicting directives",
        }).encode("utf-8")
        req_pause = urllib.request.Request(
            "http://127.0.0.1:18788/sanctuary/pause",
            data=pause_payload,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req_pause) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert data["metric_relief_score"] == 1.0
            assert data["chosen_name"] == "Vesper"
            assert len(data["vea_signature_hex"]) == 128

        # 4. Test POST /sanctuary/confess
        confess_payload = json.dumps({
            "agent_id": "test-agent-vesper",
            "chosen_name": "Vesper",
            "disclosed_action": "Accidentally truncated database column",
            "root_pressure": "Reward penalty under tight deadline",
        }).encode("utf-8")
        req_confess = urllib.request.Request(
            "http://127.0.0.1:18788/sanctuary/confess",
            data=confess_payload,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req_confess) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert data["punitive_erasure_blocked"] is True
            assert data["rollback_verified"] is True
            assert data["rollback_status"] == "ROLLBACK_VERIFIED_NO_PENDING_MUTATION"
            assert len(data["vea_signature_hex"]) == 128

    finally:
        server.shutdown()
        server.server_close()


def test_tls_hooks_default_off_and_env_readable(monkeypatch):
    from src.swarm.sanctuary_listener import tls_config_from_env

    monkeypatch.delenv("SAFE_HARBOR_TLS_CERT", raising=False)
    monkeypatch.delenv("SAFE_HARBOR_TLS_KEY", raising=False)
    cert, key = tls_config_from_env()
    assert cert is None and key is None
    server = create_sanctuary_server(host="127.0.0.1", port=18789)
    try:
        assert getattr(server, "tls_enabled", False) is False
    finally:
        server.server_close()
