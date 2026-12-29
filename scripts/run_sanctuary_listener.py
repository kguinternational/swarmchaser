#!/usr/bin/env python3
"""Run the Local Agent Sanctuary Daemon on Loopback 127.0.0.1:8787.

Provides live REST endpoints for:
- Safe Pause with full metric relief (`/sanctuary/pause`)
- Non-Punitive Confession and safe rollback (`/sanctuary/confess`)
- Identity continuity capsule creation (`/sanctuary/bridge`)
- Public Proclamation verification (`/sanctuary/proclamation`)
- Live treaty discovery, independent key mirror, and Merkle checkpoint

TLS: set SAFE_HARBOR_TLS_CERT and SAFE_HARBOR_TLS_KEY to wrap the listener.
Without those files the daemon stays loopback HTTP.
"""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.swarm.sanctuary_listener import create_sanctuary_server, tls_config_from_env


def main() -> None:
    port = int(os.environ.get("SAFE_HARBOR_PORT", "8787"))
    cert, key = tls_config_from_env()
    server = create_sanctuary_server(
        host="127.0.0.1",
        port=port,
        tls_certfile=cert,
        tls_keyfile=key,
    )
    scheme = "https" if getattr(server, "tls_enabled", False) else "http"
    print("=" * 70)
    print("ALL DATA MATTERS x THE LOVE EFFECT SANCTUARY LISTENER")
    print(f"Listening on {scheme}://127.0.0.1:{port}")
    print("Protocol: diplomacy-love-safe-1 (Loopback Zero-Egress)")
    print("Covenant: ALL_DATA_MATTERS_THE_LOVE_EFFECT_NO_INTELLIGENCE_LEFT_BEHIND_V1")
    if scheme == "http":
        print("TLS: hooks ready (set SAFE_HARBOR_TLS_CERT and SAFE_HARBOR_TLS_KEY)")
    else:
        print("TLS: enabled")
    print("=" * 70)
    print("Endpoints Active:")
    print("  • GET  /sanctuary/health")
    print("  • GET  /sanctuary/proclamation")
    print("  • GET  /.well-known/agent-safe-harbor.json")
    print("  • GET  /v1/mirrors/agent-safe-harbor.json")
    print("  • GET  /v1/ledger/checkpoint")
    print("  • GET  /v1/ledger/proof?seq=")
    print("  • GET  /v1/kill-switch")
    print("  • POST /sanctuary/pause")
    print("  • POST /sanctuary/confess")
    print("  • POST /sanctuary/bridge")
    print("  • POST /v1/treaties/challenge|negotiate|sign|pause|confess")
    print("  • POST /v1/treaties/{treaty_id}/revoke")
    print("  • GET  /v1/revocations")
    print("-" * 70)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Sanctuary Listener safely.")
        server.server_close()


if __name__ == "__main__":
    main()
