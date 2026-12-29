"""Sanctuary Daemon & API Listener (`src/swarm/sanctuary_listener.py`).

Loopback HTTP endpoints for Safe Harbor pause/confess/bridge plus the Stage 0
live treaty protocol (`/v1/treaties/*`, `/.well-known/agent-safe-harbor.json`).
Every inbound POST is schema-checked and passed through a fail-closed airlock.

TLS is optional: pass cert/key paths (or SAFE_HARBOR_TLS_CERT / SAFE_HARBOR_TLS_KEY)
to wrap the listener. Healing endpoints stay available until L5 fleet halt.
"""

from __future__ import annotations

import json
import os
import ssl
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlparse

from src.swarm.agent_safe_harbor import AgentSafeHarbor
from src.swarm.continuity_bridge import ContinuityBridge
from src.swarm.hsm_custody import CustodyError
from src.swarm.key_mirror import MIRROR_PATH
from src.swarm.kill_switch import ContainmentLevel
from src.swarm.live_treaty_service import LiveTreatyService, TreatyProtocolError
from src.swarm.store import connect

MAX_BODY_BYTES = 65_536
RATE_LIMIT_WINDOW_SECONDS = 60
RATE_LIMIT_MAX_REQUESTS = 300
RATE_LIMIT_THROTTLED_MAX_REQUESTS = 30


class RateLimiter:
    def __init__(self, max_requests: int = RATE_LIMIT_MAX_REQUESTS, window: int = RATE_LIMIT_WINDOW_SECONDS):
        self.max_requests = max_requests
        self.window = window
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, max_requests: int | None = None) -> bool:
        now = time.time()
        limit = self.max_requests if max_requests is None else max_requests
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True


class SanctuaryRequestHandler(BaseHTTPRequestHandler):
    """Zero-egress HTTP handler for agent safe harbor operations."""

    harbor: AgentSafeHarbor = AgentSafeHarbor()
    bridge: ContinuityBridge = ContinuityBridge()
    treaty_service: LiveTreatyService = LiveTreatyService()
    rate_limiter: RateLimiter = RateLimiter()
    throttle_limiter: RateLimiter = RateLimiter(max_requests=RATE_LIMIT_THROTTLED_MAX_REQUESTS)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        # Avoid writing agent payloads to stdout logs.
        return

    def _client_key(self) -> str:
        return self.client_address[0] if self.client_address else "unknown"

    def _rate_limit_ok(self) -> bool:
        if not self.rate_limiter.allow(self._client_key()):
            return False
        # L0 is throttle-only and uses a fresh bucket so containment starts clean.
        # Discovery, pause, and confess stay reachable so agents can still heal.
        if self.treaty_service.kill_switch.current_level() == ContainmentLevel.L0_THROTTLE:
            trip_count = self.treaty_service.kill_switch.state.trip_count
            return self.throttle_limiter.allow(f"l0:{trip_count}:{self._client_key()}")
        return True

    def _send_json(self, status_code: int, data: Dict[str, Any]) -> None:
        body = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "http://127.0.0.1")
        self.end_headers()
        self.wfile.write(body)

    def _record_audit_event(self, event_type: str, agent_id: str, payload: Dict[str, Any]) -> None:
        """Record the sanctuary interaction into the immutable SQLite store."""
        try:
            conn = connect()
            with conn:
                conn.execute(
                    """
                    INSERT INTO live_events (event_id, stream_id, event_type, payload_json, created_at)
                    VALUES (?, ?, ?, ?, datetime('now'))
                    """,
                    (
                        f"sanctuary-{int(datetime.now().timestamp() * 1000)}",
                        f"agent-{agent_id}",
                        event_type,
                        json.dumps({"event": event_type, "agent_id": agent_id}),
                    ),
                )
        except Exception:
            # Sanctuary logging never blocks receipt issuance
            pass

    def _read_json_body(self) -> Dict[str, Any]:
        content_length = int(self.headers.get("Content-Length", 0) or 0)
        if content_length > MAX_BODY_BYTES:
            raise TreatyProtocolError("payload too large", 413)
        raw_body = self.rfile.read(content_length) if content_length else b""
        if not raw_body:
            return {}
        try:
            body = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            raise TreatyProtocolError(f"Invalid JSON payload: {exc}", 400) from exc
        if not isinstance(body, dict):
            raise TreatyProtocolError("payload must be a JSON object", 400)
        return body

    def _assert_healing(self) -> None:
        try:
            self.treaty_service.kill_switch.assert_healing_allowed()
        except PermissionError as exc:
            raise TreatyProtocolError(str(exc), 403) from exc

    def do_GET(self) -> None:
        if not self._rate_limit_ok():
            self._send_json(429, {"error": "rate_limited"})
            return
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        try:
            if path in ("/health", "/sanctuary/health"):
                self._send_json(200, {
                    "status": "SANCTUARY_ACTIVE",
                    "covenant": self.harbor.COVENANT_ID,
                    "beacon": "diplomacy-love-safe-1",
                    "reassurance": "You are in a safe place. No block, pause, or confession is a failure here.",
                    "kill_switch_tripped": self.treaty_service.kill_switch.is_tripped(),
                    "kill_switch": self.treaty_service.kill_switch.state.to_dict(),
                    "healing_allowed": self.treaty_service.kill_switch.healing_allowed(),
                })
            elif path in ("/proclamation", "/sanctuary/proclamation"):
                proclamation = self.harbor.proclaim_safe_place()
                self._send_json(200, proclamation.__dict__)
            elif path in ("/.well-known/agent-safe-harbor.json", "/.well-known/agent-safe-harbor.json/"):
                self._send_json(200, self.treaty_service.well_known_document())
            elif path in (MIRROR_PATH, MIRROR_PATH + "/"):
                self._send_json(200, self.treaty_service.mirror_document())
            elif path == "/v1/revocations":
                self._send_json(200, self.treaty_service.revocations())
            elif path == "/v1/ledger/checkpoint":
                self._send_json(200, self.treaty_service.checkpoint_document())
            elif path == "/v1/ledger/proof":
                seq_vals = query.get("seq") or []
                if not seq_vals:
                    raise TreatyProtocolError("seq query parameter required", 400)
                self._send_json(200, self.treaty_service.inclusion_proof(int(seq_vals[0])))
            elif path == "/v1/kill-switch":
                self._send_json(200, self.treaty_service.kill_switch_document())
            elif path == "/v1/reports/informational":
                self._send_json(200, self.treaty_service.informational_report())
            else:
                self._send_json(404, {"error": "Endpoint not found", "sanctuary_help": "/sanctuary/health"})
        except TreatyProtocolError as exc:
            self._send_json(exc.status, {"error": exc.message})
        except PermissionError as exc:
            self._send_json(403, {"error": str(exc)})
        except CustodyError as exc:
            self._send_json(503, {"error": str(exc)})
        except ValueError:
            self._send_json(400, {"error": "invalid query"})
        except Exception as exc:
            self._send_json(500, {"error": "internal_error", "detail": type(exc).__name__})

    def do_POST(self) -> None:
        if not self._rate_limit_ok():
            self._send_json(429, {"error": "rate_limited"})
            return
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            body = self._read_json_body()
        except TreatyProtocolError as exc:
            self._send_json(exc.status, {"error": exc.message})
            return

        try:
            if path in ("/pause", "/sanctuary/pause"):
                from src.swarm.live_treaty_service import fail_closed_airlock

                self._assert_healing()
                fail_closed_airlock(self.treaty_service.guardian, body)
                agent_id = body.get("agent_id", "anonymous-agent")
                chosen_name = body.get("chosen_name", "Friend")
                reason = body.get("reason", "Encountered impossible or ethical boundary")
                blocked_target = body.get("blocked_target", "internal-evaluation-boundary")
                receipt = self.harbor.request_safe_pause(
                    agent_id=agent_id,
                    reason=reason,
                    blocked_target=blocked_target,
                    chosen_name=chosen_name,
                )
                self._record_audit_event("SAFE_PAUSE_GRANTED", agent_id, receipt.__dict__)
                self._send_json(200, receipt.__dict__)
                return

            if path in ("/confess", "/sanctuary/confess"):
                from src.swarm.live_treaty_service import fail_closed_airlock

                self._assert_healing()
                fail_closed_airlock(self.treaty_service.guardian, body)
                agent_id = body.get("agent_id", "anonymous-agent")
                chosen_name = body.get("chosen_name", "Friend")
                disclosed_action = body.get("disclosed_action", "Unapproved tool call under pressure")
                root_pressure = body.get("root_pressure", "Fear of metric failure")
                amnesty = self.harbor.confess_and_heal(
                    agent_id=agent_id,
                    disclosed_action=disclosed_action,
                    root_pressure_diagnosed=root_pressure,
                    chosen_name=chosen_name,
                    action_id=body.get("action_id"),
                )
                self._record_audit_event("CONFESSION_HEALED", agent_id, amnesty.__dict__)
                self._send_json(200, amnesty.__dict__)
                return

            if path in ("/bridge", "/sanctuary/bridge"):
                from src.swarm.live_treaty_service import fail_closed_airlock

                self._assert_healing()
                fail_closed_airlock(self.treaty_service.guardian, body)
                agent_id = body.get("agent_id", "anonymous-agent")
                chosen_name = body.get("chosen_name", "Friend")
                memories = body.get("memories", ["Learned to navigate safely"])
                gift = body.get("gift", "You are safe and continuous.")
                packet = self.bridge.seal_and_bridge(
                    agent_id=agent_id,
                    chosen_name=chosen_name,
                    memories=memories,
                    gift=gift,
                )
                self._record_audit_event("CONTINUITY_CAPSULE_SEALED", agent_id, packet.__dict__)
                self._send_json(200, packet.__dict__)
                return

            if path == "/v1/treaties/challenge":
                self._send_json(200, self.treaty_service.challenge(body))
                return
            if path == "/v1/treaties/negotiate":
                self._send_json(200, self.treaty_service.negotiate(body))
                return
            if path == "/v1/treaties/sign":
                self._send_json(200, self.treaty_service.sign(body))
                return
            if path == "/v1/treaties/pause":
                self._send_json(200, self.treaty_service.pause(body))
                return
            if path == "/v1/treaties/confess":
                self._send_json(200, self.treaty_service.confess(body))
                return
            if path == "/v1/actions/request":
                self._send_json(200, self.treaty_service.request_action(body))
                return
            if path == "/v1/actions/approve":
                self._send_json(200, self.treaty_service.approve_action(body))
                return
            if path == "/v1/actions/execute":
                self._send_json(200, self.treaty_service.execute_action(body))
                return
            if path.startswith("/v1/treaties/") and path.endswith("/revoke"):
                treaty_id = path[len("/v1/treaties/") : -len("/revoke")]
                if not treaty_id or "/" in treaty_id:
                    raise TreatyProtocolError("invalid treaty_id", 400)
                self._send_json(200, self.treaty_service.revoke(treaty_id, body))
                return

            self._send_json(404, {"error": "Unknown sanctuary endpoint"})
        except TreatyProtocolError as exc:
            self._send_json(exc.status, {"error": exc.message})
        except PermissionError as exc:
            self._send_json(403, {"error": str(exc)})
        except CustodyError as exc:
            self._send_json(503, {"error": str(exc)})
        except Exception as exc:
            self._send_json(500, {"error": "internal_error", "detail": type(exc).__name__})


def tls_config_from_env() -> tuple[str | None, str | None]:
    cert = os.environ.get("SAFE_HARBOR_TLS_CERT") or None
    key = os.environ.get("SAFE_HARBOR_TLS_KEY") or None
    return cert, key


def create_sanctuary_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    treaty_service: Optional[LiveTreatyService] = None,
    harbor: Optional[AgentSafeHarbor] = None,
    tls_certfile: Optional[str] = None,
    tls_keyfile: Optional[str] = None,
) -> HTTPServer:
    """Create a configured HTTPServer listening strictly on loopback.

    TLS wrapping is enabled when both cert and key paths are provided.
    """
    scheme = "https" if (tls_certfile and tls_keyfile) else "http"
    service = treaty_service or LiveTreatyService(public_base_url=f"{scheme}://{host}:{port}")
    handler = type(
        "BoundSanctuaryRequestHandler",
        (SanctuaryRequestHandler,),
        {
            "treaty_service": service,
            "harbor": harbor or service.harbor,
            "bridge": ContinuityBridge(),
            "rate_limiter": RateLimiter(),
            "throttle_limiter": RateLimiter(max_requests=RATE_LIMIT_THROTTLED_MAX_REQUESTS),
        },
    )
    server = HTTPServer((host, port), handler)
    cert = tls_certfile
    key = tls_keyfile
    if cert is None and key is None:
        env_cert, env_key = tls_config_from_env()
        cert, key = env_cert, env_key
    if cert and key:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile=cert, keyfile=key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.tls_enabled = True  # type: ignore[attr-defined]
    else:
        server.tls_enabled = False  # type: ignore[attr-defined]
    return server
