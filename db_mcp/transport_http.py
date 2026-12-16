# -*- coding: utf-8 -*-
"""Production HTTP MCP Transport for Internal Server Deployment.

Supports BOTH modern and legacy MCP HTTP protocols with zero external web dependencies:
1. Streamable HTTP (MCP 2025-03-26 / 2025-06-18):
   - POST /mcp    -> JSON-RPC 2.0 request/batch (returns application/json or text/event-stream)
   - GET  /mcp    -> SSE keepalive stream
   - DELETE /mcp  -> Terminate session
2. Legacy HTTP+SSE (MCP 2024-11-05, compatible with older Cursor / Dify / Cherry Studio):
   - GET  /sse                 -> Opens SSE stream and emits `event: endpoint` with `/messages?session_id=...`
   - POST /messages?session_id -> Delivers JSON-RPC response onto the session SSE stream (returns 202)
3. Ops & Monitoring endpoints:
   - GET /healthz              -> Unauthenticated liveness probe
   - GET /metrics              -> Authenticated audit/runtime counters
   - GET /api/audit/recent     -> Authenticated recent audit log entries
"""

from __future__ import annotations

import json
import logging
import queue
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Set, Tuple

from . import __server_name__, __version__
from .mcp_protocol import MCPProtocolHandler
from .security import AuthPolicy

MAX_REQUEST_BODY_BYTES = 2 * 1024 * 1024  # 2 MB cap
DEFAULT_SESSION_TTL_SEC = 1800
LOOPBACK_ORIGIN_HOSTS: Set[str] = {"localhost", "127.0.0.1", "::1"}


def _is_origin_allowed(origin: str, allowed_origins: List[str]) -> bool:
    """Validate MCP 2025-06-18 Origin header against allowlist (DNS Rebinding protection).

    - Empty Origin (non-browser CLI/Agent clients) is always allowed.
    - Explicit '*' in allowed_origins allows any Origin.
    - Default allows loopback hosts (localhost / 127.0.0.1 / [::1]) plus any configured allowed_origins.
    """
    orig = (origin or "").strip()
    if not orig:
        return True
    if "*" in allowed_origins:
        return True
    orig_norm = orig.rstrip("/").lower()
    for entry in allowed_origins:
        if entry.rstrip("/").lower() == orig_norm:
            return True
    try:
        parsed = urllib.parse.urlparse(orig)
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    return host in LOOPBACK_ORIGIN_HOSTS


class _SSESessionStore:
    """Thread-safe registry for active MCP HTTP/SSE sessions with TTL expiration."""

    def __init__(self, ttl_sec: int = DEFAULT_SESSION_TTL_SEC) -> None:
        self._lock = threading.Lock()
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self.ttl_sec = max(1, int(ttl_sec))

    def _purge_expired_locked(self, now: float) -> int:
        expired = [
            sid
            for sid, sess in self._sessions.items()
            if (now - float(sess.get("last_seen", sess.get("created_at", now)))) > self.ttl_sec
        ]
        for sid in expired:
            self._sessions.pop(sid, None)
        return len(expired)

    def cleanup_expired(self, now: Optional[float] = None) -> int:
        ts = time.time() if now is None else float(now)
        with self._lock:
            return self._purge_expired_locked(ts)

    def create(self, client_id: str) -> str:
        sid = uuid.uuid4().hex
        now = time.time()
        with self._lock:
            self._purge_expired_locked(now)
            self._sessions[sid] = {
                "created_at": now,
                "last_seen": now,
                "client_id": client_id,
                "queue": queue.Queue(maxsize=256),
            }
        return sid

    def get(self, sid: str) -> Optional[Dict[str, Any]]:
        now = time.time()
        with self._lock:
            sess = self._sessions.get(sid)
            if sess is None:
                return None
            if (now - float(sess.get("last_seen", sess.get("created_at", now)))) > self.ttl_sec:
                self._sessions.pop(sid, None)
                return None
            sess["last_seen"] = now
            return sess

    def touch(self, sid: str) -> bool:
        now = time.time()
        with self._lock:
            sess = self._sessions.get(sid)
            if sess is None:
                return False
            sess["last_seen"] = now
            return True

    def remove(self, sid: str) -> None:
        with self._lock:
            self._sessions.pop(sid, None)

    def count(self) -> int:
        now = time.time()
        with self._lock:
            self._purge_expired_locked(now)
            return len(self._sessions)


class DBMCPHttpServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        protocol_handler: MCPProtocolHandler,
        auth_policy: AuthPolicy,
        allowed_origins: Optional[List[str]] = None,
        session_ttl_sec: Optional[int] = None,
    ) -> None:
        self.protocol_handler = protocol_handler
        self.auth_policy = auth_policy

        http_cfg = (protocol_handler.engine.cfg.server or {}).get("http") or {}
        if allowed_origins is None:
            raw_origins = http_cfg.get("allowed_origins") or []
            self.allowed_origins: List[str] = [str(o).strip() for o in raw_origins if str(o).strip()]
        else:
            self.allowed_origins = [str(o).strip() for o in allowed_origins if str(o).strip()]

        ttl = session_ttl_sec if session_ttl_sec is not None else int(http_cfg.get("session_ttl_sec") or DEFAULT_SESSION_TTL_SEC)
        self.sessions = _SSESessionStore(ttl_sec=ttl)
        self._reaper_stop = threading.Event()
        super().__init__(server_address, _MCPRequestHandler)
        self._reaper_thread = threading.Thread(
            target=self._session_reaper_loop,
            name="dbmcp-session-reaper",
            daemon=True,
        )
        self._reaper_thread.start()

    def _session_reaper_loop(self) -> None:
        interval = min(60.0, max(1.0, self.sessions.ttl_sec / 2.0))
        while not self._reaper_stop.wait(interval):
            try:
                removed = self.sessions.cleanup_expired()
                if removed:
                    logging.debug("Reaped %d expired MCP HTTP/SSE session(s)", removed)
            except Exception:
                pass

    def server_close(self) -> None:
        self._reaper_stop.set()
        super().server_close()


class _MCPRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: DBMCPHttpServer  # type: ignore[assignment]

    def log_message(self, fmt: str, *args: Any) -> None:
        logging.info("HTTP %s - %s", self.client_address[0], fmt % args)

    def _client_ip(self) -> str:
        peer_ip = str(self.client_address[0] if self.client_address else "")
        headers_dict = {k: v for k, v in self.headers.items()}
        return self.server.auth_policy.resolve_client_ip(peer_ip, headers_dict)

    def _origin_header(self) -> str:
        return (self.headers.get("Origin") or "").strip()

    def _check_origin(self) -> bool:
        origin = self._origin_header()
        if _is_origin_allowed(origin, self.server.allowed_origins):
            return True
        self._send_json(403, {"error": f"Forbidden: Origin '{origin}' is not allowed"})
        return False

    def _send_cors_headers(self) -> None:
        origin = self._origin_header()
        if "*" in self.server.allowed_origins:
            self.send_header("Access-Control-Allow-Origin", "*")
        elif origin and _is_origin_allowed(origin, self.server.allowed_origins):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header(
            "Access-Control-Allow-Headers",
            "Content-Type, Accept, Authorization, X-MCP-Token, Mcp-Session-Id, Mcp-Protocol-Version",
        )
        self.send_header("Access-Control-Expose-Headers", "Mcp-Session-Id")

    def _send_json(
        self,
        status: int,
        payload: Any,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._send_cors_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_empty(self, status: int, extra_headers: Optional[Dict[str, str]] = None) -> None:
        self.send_response(status)
        self._send_cors_headers()
        self.send_header("Content-Length", "0")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def _check_access(self) -> Optional[str]:
        """Validate Origin, IP allowlist, and Bearer/X-MCP-Token auth. Returns client_id or None."""
        if not self._check_origin():
            return None
        ip = self._client_ip()
        if not self.server.auth_policy.check_ip(ip):
            self._send_json(403, {"error": f"Forbidden: client IP {ip} not in allowlist"})
            return None
        headers_dict = {k: v for k, v in self.headers.items()}
        ok, client_id = self.server.auth_policy.verify_headers(headers_dict)
        if not ok:
            self._send_json(
                401,
                {"error": "Unauthorized: valid 'Authorization: Bearer <token>' or 'X-MCP-Token' header required"},
                extra_headers={"WWW-Authenticate": 'Bearer realm="db-mcp-readonly"'},
            )
            return None
        return client_id

    def _read_chunked_body(self) -> Tuple[Optional[bytes], Optional[str]]:
        chunks: List[bytes] = []
        total = 0
        while True:
            size_line = self.rfile.readline(65536)
            if not size_line:
                return None, "Unexpected EOF while reading chunked request body"
            size_str = size_line.split(b";", 1)[0].strip()
            try:
                chunk_size = int(size_str, 16)
            except ValueError:
                return None, f"Invalid chunk size: {size_str!r}"
            if chunk_size < 0:
                return None, "Invalid negative chunk size"
            if chunk_size == 0:
                # Drain optional trailer headers until blank line
                while True:
                    trailer = self.rfile.readline(65536)
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                break
            if total + chunk_size > MAX_REQUEST_BODY_BYTES:
                return None, f"Request body exceeds limit ({MAX_REQUEST_BODY_BYTES} bytes)"
            data = self.rfile.read(chunk_size)
            if len(data) < chunk_size:
                return None, "Truncated chunk in request body"
            crlf = self.rfile.readline(4)
            if crlf not in (b"\r\n", b"\n"):
                return None, "Malformed chunk terminator"
            chunks.append(data)
            total += chunk_size
        raw = b"".join(chunks)
        if not raw:
            return None, "Empty request body"
        return raw, None

    def _read_json_body(self) -> Tuple[Optional[Any], Optional[str]]:
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            raw, err = self._read_chunked_body()
            if err or raw is None:
                return None, err or "Empty request body"
        else:
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                return None, "Invalid Content-Length header"
            if length <= 0:
                return None, "Empty request body"
            if length > MAX_REQUEST_BODY_BYTES:
                return None, f"Request body exceeds limit ({MAX_REQUEST_BODY_BYTES} bytes)"
            raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8")), None
        except Exception as exc:
            return None, f"Invalid JSON payload: {exc}"

    def do_OPTIONS(self) -> None:
        if not self._check_origin():
            return
        self._send_empty(204)

    def do_DELETE(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/mcp":
            self._send_json(404, {"error": "Not found"})
            return
        client_id = self._check_access()
        if client_id is None:
            return
        sid = (self.headers.get("Mcp-Session-Id") or "").strip()
        if sid:
            self.server.sessions.remove(sid)
        self._send_empty(204)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path in ("/healthz", "/health"):
            self._send_json(200, {
                "status": "ok",
                "server": __server_name__,
                "version": __version__,
                "sources_count": len(self.server.protocol_handler.engine.cfg.sources),
                "curated_tools_count": len(self.server.protocol_handler.engine.cfg.tools),
                "active_sessions": self.server.sessions.count(),
            })
            return

        client_id = self._check_access()
        if client_id is None:
            return

        if path == "/metrics":
            self._send_json(200, self.server.protocol_handler.engine.audit.get_metrics())
            return

        if path == "/api/audit/recent":
            qs = urllib.parse.parse_qs(parsed.query)
            try:
                limit = int((qs.get("limit") or ["20"])[0])
            except ValueError:
                limit = 20
            self._send_json(200, {
                "entries": self.server.protocol_handler.engine.audit.get_recent(limit=limit),
            })
            return

        if path == "/sse":
            self._handle_legacy_sse_stream(client_id)
            return

        if path == "/mcp":
            self._handle_streamable_get_sse(client_id)
            return

        self._send_json(404, {
            "error": "Not found",
            "endpoints": ["/mcp", "/sse", "/messages", "/healthz", "/metrics", "/api/audit/recent"],
        })

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        client_id = self._check_access()
        if client_id is None:
            return

        if path == "/mcp":
            self._handle_streamable_post(client_id)
            return

        if path == "/messages":
            self._handle_legacy_sse_message(parsed.query, client_id)
            return

        self._send_json(404, {"error": f"Unknown POST endpoint: {path}"})

    # ------------------------------------------------------------------
    # Streamable HTTP (/mcp)
    # ------------------------------------------------------------------

    def _handle_streamable_post(self, client_id: str) -> None:
        payload, err = self._read_json_body()
        if err:
            self._send_json(400, {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": err},
            })
            return

        session_id = (self.headers.get("Mcp-Session-Id") or "").strip()
        is_init = isinstance(payload, dict) and payload.get("method") == "initialize"
        if is_init and not session_id:
            session_id = self.server.sessions.create(client_id)
        elif session_id:
            self.server.sessions.touch(session_id)

        extra_headers: Dict[str, str] = {}
        if session_id:
            extra_headers["Mcp-Session-Id"] = session_id

        ip = self._client_ip()
        if isinstance(payload, list):
            responses = []
            for item in payload:
                r = self.server.protocol_handler.handle_message(item, client_id=client_id, client_ip=ip)
                if r is not None:
                    responses.append(r)
            if not responses:
                self._send_empty(202, extra_headers=extra_headers)
                return
            resp_obj: Any = responses
        else:
            r = self.server.protocol_handler.handle_message(payload, client_id=client_id, client_ip=ip)
            if r is None:
                self._send_empty(202, extra_headers=extra_headers)
                return
            resp_obj = r

        accept = (self.headers.get("Accept") or "").lower()
        wants_sse_only = ("text/event-stream" in accept) and ("application/json" not in accept)
        if wants_sse_only:
            data = f"event: message\ndata: {json.dumps(resp_obj, ensure_ascii=False)}\n\n".encode("utf-8")
            self.send_response(200)
            self._send_cors_headers()
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(data)))
            for k, v in extra_headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)
            return

        self._send_json(200, resp_obj, extra_headers=extra_headers)

    def _handle_streamable_get_sse(self, client_id: str) -> None:
        sid = (self.headers.get("Mcp-Session-Id") or "").strip() or self.server.sessions.create(client_id)
        sess = self.server.sessions.get(sid)
        if not sess:
            sid = self.server.sessions.create(client_id)
            sess = self.server.sessions.get(sid)
        assert sess is not None

        self.send_response(200)
        self._send_cors_headers()
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("Mcp-Session-Id", sid)
        self.end_headers()

        q: queue.Queue = sess["queue"]
        try:
            self.wfile.write(b": db-mcp stream ready\n\n")
            self.wfile.flush()
            while True:
                try:
                    msg = q.get(timeout=15.0)
                    chunk = f"event: message\ndata: {json.dumps(msg, ensure_ascii=False)}\n\n".encode("utf-8")
                    self.wfile.write(chunk)
                    self.wfile.flush()
                except queue.Empty:
                    self.server.sessions.touch(sid)
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.server.sessions.remove(sid)

    # ------------------------------------------------------------------
    # Legacy SSE (/sse + /messages)
    # ------------------------------------------------------------------

    def _handle_legacy_sse_stream(self, client_id: str) -> None:
        sid = self.server.sessions.create(client_id)
        sess = self.server.sessions.get(sid)
        assert sess is not None

        self.send_response(200)
        self._send_cors_headers()
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()

        endpoint_event = f"event: endpoint\ndata: /messages?session_id={sid}\n\n".encode("utf-8")
        q: queue.Queue = sess["queue"]
        try:
            self.wfile.write(endpoint_event)
            self.wfile.flush()
            while True:
                try:
                    msg = q.get(timeout=15.0)
                    chunk = f"event: message\ndata: {json.dumps(msg, ensure_ascii=False)}\n\n".encode("utf-8")
                    self.wfile.write(chunk)
                    self.wfile.flush()
                except queue.Empty:
                    self.server.sessions.touch(sid)
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.server.sessions.remove(sid)

    def _handle_legacy_sse_message(self, query_str: str, client_id: str) -> None:
        qs = urllib.parse.parse_qs(query_str)
        sid = (qs.get("session_id") or [""])[0].strip()
        sess = self.server.sessions.get(sid)
        if not sess:
            self._send_json(404, {"error": f"Unknown or expired SSE session_id: {sid}"})
            return

        payload, err = self._read_json_body()
        if err:
            self._send_json(400, {"error": err})
            return

        resp = self.server.protocol_handler.handle_message(
            payload,
            client_id=client_id,
            client_ip=self._client_ip(),
        )
        if resp is not None:
            try:
                sess["queue"].put_nowait(resp)
            except queue.Full:
                self._send_json(503, {"error": "SSE session queue full"})
                return
        self._send_empty(202)


def run_http_server(
    host: str,
    port: int,
    protocol_handler: MCPProtocolHandler,
    auth_policy: AuthPolicy,
) -> None:
    httpd = DBMCPHttpServer((host, port), protocol_handler, auth_policy)
    logging.info(
        "DB-MCP HTTP server listening on http://%s:%d (Streamable HTTP: /mcp | Legacy SSE: /sse | Health: /healthz)",
        host,
        port,
    )
    logging.info("Security policy: %s", auth_policy.reason)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        logging.info("Shutting down DB-MCP HTTP server...")
    finally:
        httpd.server_close()
