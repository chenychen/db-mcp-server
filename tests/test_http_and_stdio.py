# -*- coding: utf-8 -*-
"""Live HTTP Transport (Streamable HTTP + Legacy SSE + Auth + IP Allowlist) & Stdio Subprocess Tests."""

from __future__ import annotations

import http.client
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path, PureWindowsPath

from db_mcp.adapters.sqlite_adapter import SQLiteAdapter
from db_mcp.audit import AuditLogger
from db_mcp.config_loader import AppConfig, SourceConfig, load_app_config
from db_mcp.engine import DBAMcpEngine
from db_mcp.mcp_protocol import MCPProtocolHandler
from db_mcp.security import AuthPolicy, load_or_create_token
from db_mcp.transport_http import DBMCPHttpServer, _SSESessionStore
from server import _create_demo_sqlite_db


class TestHttpAndStdioTransports(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmpdir.name)
        self.demo_db = self.tmp_path / "demo.db"
        _create_demo_sqlite_db(self.demo_db)

        self.base_dir = Path(__file__).resolve().parent.parent
        real_cfg = load_app_config(self.base_dir)
        sources = {
            "demo_sqlite": SourceConfig(
                source_id="demo_sqlite",
                kind="sqlite",
                env="demo",
                restrict_level="readonly_sql",
                description="HTTP test sqlite",
                sqlite_path=str(self.demo_db),
                timeout_sec=10,
                max_rows=50,
            ),
        }
        app_cfg = AppConfig(
            base_dir=self.base_dir,
            config_dir=self.base_dir / "config",
            server=real_cfg.server,
            sources=sources,
            tools=real_cfg.tools,
        )
        audit = AuditLogger(self.tmp_path / "http_audit.jsonl")
        engine = DBAMcpEngine(app_cfg, audit)
        handler = MCPProtocolHandler(engine)

        self.secret_token = "test-secret-token-1234567890abcdef"
        auth = AuthPolicy(
            enabled=True,
            tokens=[self.secret_token],
            token_source="test",
            reason="unit test auth",
            ip_allowlist=["127.0.0.1/32"],
        )
        self.httpd = DBMCPHttpServer(("127.0.0.1", 0), handler, auth)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmpdir.cleanup()

    def _http_req(self, method: str, path: str, body: dict | None = None, headers: dict | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = dict(headers or {})
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        resp_headers = dict(resp.getheaders())
        conn.close()
        return resp.status, resp_headers, data

    def test_healthz_unauthenticated_and_mcp_requires_token(self) -> None:
        # /healthz works without auth
        st, _, body = self._http_req("GET", "/healthz")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["status"], "ok")

        # /mcp without token -> 401
        st, _, _ = self._http_req("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"})
        self.assertEqual(st, 401)

        # /mcp with wrong token -> 401
        st, _, _ = self._http_req(
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={"Authorization": "Bearer wrong-token"},
        )
        self.assertEqual(st, 401)

    def test_streamable_http_full_mcp_flow(self) -> None:
        auth_hdr = {"Authorization": f"Bearer {self.secret_token}"}

        # 1. initialize -> returns Mcp-Session-Id
        st, hdrs, body = self._http_req(
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
            headers=auth_hdr,
        )
        self.assertEqual(st, 200)
        sid = hdrs.get("Mcp-Session-Id") or hdrs.get("mcp-session-id")
        self.assertTrue(sid, "Expected Mcp-Session-Id header")
        self.assertEqual(json.loads(body)["result"]["serverInfo"]["name"], "db-mcp-server")

        # 2. notifications/initialized -> 202
        st, _, _ = self._http_req(
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers={**auth_hdr, "Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 202)

        # 3. tools/call run_diagnostic_tool
        st, _, body = self._http_req(
            "POST",
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "run_diagnostic_tool",
                    "arguments": {"source_id": "demo_sqlite", "tool_name": "sqlite_demo_slow_queries"},
                },
            },
            headers={**auth_hdr, "Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        parsed = json.loads(body)
        self.assertFalse(parsed["result"]["isError"])
        tool_out = json.loads(parsed["result"]["content"][0]["text"])
        self.assertEqual(tool_out["row_count"], 4)

        # 4. /metrics with auth
        st, _, mbody = self._http_req("GET", "/metrics", headers=auth_hdr)
        self.assertEqual(st, 200)
        self.assertGreaterEqual(json.loads(mbody)["counters"]["ok_calls"], 1)

        # 5. DELETE /mcp terminates session -> 204
        st, _, _ = self._http_req("DELETE", "/mcp", headers={**auth_hdr, "Mcp-Session-Id": sid})
        self.assertEqual(st, 204)

    def test_legacy_sse_endpoint_and_messages(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("GET", "/sse", headers={"Authorization": f"Bearer {self.secret_token}"})
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)

        # Read initial `event: endpoint`
        event_line = resp.readline().decode("utf-8").strip()
        data_line = resp.readline().decode("utf-8").strip()
        _blank = resp.readline()
        self.assertEqual(event_line, "event: endpoint")
        self.assertTrue(data_line.startswith("data: /messages?session_id="))
        post_path = data_line.split("data: ", 1)[1].strip()

        # Send JSON-RPC ping to /messages?session_id=...
        st, _, _ = self._http_req(
            "POST",
            post_path,
            {"jsonrpc": "2.0", "id": 99, "method": "ping"},
            headers={"Authorization": f"Bearer {self.secret_token}"},
        )
        self.assertEqual(st, 202)

        # Receive `event: message` on SSE stream
        msg_event = resp.readline().decode("utf-8").strip()
        msg_data = resp.readline().decode("utf-8").strip()
        conn.close()
        self.assertEqual(msg_event, "event: message")
        rpc = json.loads(msg_data.split("data: ", 1)[1])
        self.assertEqual(rpc["id"], 99)
        self.assertEqual(rpc["result"], {})

    def test_stdio_subprocess_end_to_end(self) -> None:
        # Ensure demo DB exists in workspace for server.py stdio test
        demo_ws_db = self.base_dir / "data" / "demo_dba.db"
        if not demo_ws_db.exists():
            _create_demo_sqlite_db(demo_ws_db)

        proc = subprocess.Popen(
            [sys.executable, str(self.base_dir / "server.py"), "--transport", "stdio"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            cwd=str(self.base_dir),
        )
        try:
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_sources", "arguments": {}}},
            ]
            assert proc.stdin is not None and proc.stdout is not None
            for r in reqs:
                proc.stdin.write(json.dumps(r) + "\n")
            proc.stdin.flush()
            proc.stdin.close()

            out_lines = [ln.strip() for ln in proc.stdout.read().splitlines() if ln.strip()]
            proc.wait(timeout=10)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(len(out_lines), 2)  # 2 requests (notification emits nothing)
            r1 = json.loads(out_lines[0])
            r2 = json.loads(out_lines[1])
            self.assertEqual(r1["id"], 1)
            self.assertEqual(r2["id"], 2)
            sources_out = json.loads(r2["result"]["content"][0]["text"])
            self.assertGreaterEqual(sources_out["count"], 1)
        finally:
            if proc.poll() is None:
                proc.kill()

    def test_chunked_transfer_encoding_and_invalid_params_code(self) -> None:
        """Verify HTTP/1.1 Transfer-Encoding: chunked POST and non-dict params -> -32602."""
        auth_hdr = {
            "Authorization": f"Bearer {self.secret_token}",
            "Content-Type": "application/json",
            "Transfer-Encoding": "chunked",
        }
        # 1. Valid chunked JSON-RPC ping split into 2 chunks
        payload = json.dumps({"jsonrpc": "2.0", "id": 77, "method": "ping"}).encode("utf-8")
        mid = len(payload) // 2
        p1, p2 = payload[:mid], payload[mid:]
        chunked_raw = (
            f"{len(p1):x}\r\n".encode("ascii") + p1 + b"\r\n"
            + f"{len(p2):x}\r\n".encode("ascii") + p2 + b"\r\n"
            + b"0\r\n\r\n"
        )
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.putrequest("POST", "/mcp")
        for k, v in auth_hdr.items():
            conn.putheader(k, v)
        conn.endheaders()
        conn.send(chunked_raw)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8")
        conn.close()
        self.assertEqual(resp.status, 200)
        rpc = json.loads(body)
        self.assertEqual(rpc["id"], 77)
        self.assertEqual(rpc["result"], {})

        # 2. Non-dict params -> standard -32602 Invalid params (NOT -32603)
        for bad_params in ("invalid", [1, 2, 3], 42):
            st, _, body = self._http_req(
                "POST",
                "/mcp",
                {"jsonrpc": "2.0", "id": 78, "method": "tools/call", "params": bad_params},
                headers={"Authorization": f"Bearer {self.secret_token}"},
            )
            self.assertEqual(st, 200)
            err = json.loads(body)["error"]
            self.assertEqual(err["code"], -32602, f"Expected -32602 for params={bad_params!r}, got {err}")

    def test_origin_validation_and_dynamic_cors(self) -> None:
        """Verify MCP 2025-06-18 Origin validation (loopback allowed, unknown rejected, allowlist echoed)."""
        auth_hdr = {"Authorization": f"Bearer {self.secret_token}"}

        # 1. Default server allows localhost Origin and echoes it (not '*')
        st, hdrs, _ = self._http_req(
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 81, "method": "ping"},
            headers={**auth_hdr, "Origin": "http://localhost:3000"},
        )
        self.assertEqual(st, 200)
        lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
        self.assertEqual(lower_hdrs.get("access-control-allow-origin"), "http://localhost:3000")

        # 2. Disallowed external Origin is rejected with 403 (DNS Rebinding defense)
        st, hdrs, _ = self._http_req(
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 82, "method": "ping"},
            headers={**auth_hdr, "Origin": "https://evil.example.com"},
        )
        self.assertEqual(st, 403)
        lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
        self.assertIsNone(lower_hdrs.get("access-control-allow-origin"))

        # 3. OPTIONS preflight with disallowed Origin -> 403; with allowed loopback Origin -> 204
        st, _, _ = self._http_req("OPTIONS", "/mcp", headers={"Origin": "https://evil.example.com"})
        self.assertEqual(st, 403)
        st, hdrs, _ = self._http_req("OPTIONS", "/mcp", headers={"Origin": "http://127.0.0.1:8080"})
        self.assertEqual(st, 204)
        lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
        self.assertEqual(lower_hdrs.get("access-control-allow-origin"), "http://127.0.0.1:8080")

        # 4. Explicit allowed_origins configured on server permits that origin
        self.httpd.allowed_origins = ["https://agent.internal.local"]
        st, hdrs, _ = self._http_req(
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 83, "method": "ping"},
            headers={**auth_hdr, "Origin": "https://agent.internal.local"},
        )
        self.assertEqual(st, 200)
        lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
        self.assertEqual(lower_hdrs.get("access-control-allow-origin"), "https://agent.internal.local")

    def test_trusted_proxies_ip_resolution_and_allowlist(self) -> None:
        """Verify trusted_proxies honors X-Forwarded-For / X-Real-IP for ip_allowlist & audit.jsonl."""
        proxy_audit_path = self.tmp_path / "proxy_audit.jsonl"
        real_cfg = load_app_config(self.base_dir)
        sources = {
            "demo_sqlite": SourceConfig(
                source_id="demo_sqlite",
                kind="sqlite",
                env="demo",
                restrict_level="readonly_sql",
                description="Proxy test sqlite",
                sqlite_path=str(self.demo_db),
                timeout_sec=10,
                max_rows=50,
            ),
        }
        app_cfg = AppConfig(
            base_dir=self.base_dir,
            config_dir=self.base_dir / "config",
            server=real_cfg.server,
            sources=sources,
            tools=real_cfg.tools,
        )
        audit = AuditLogger(proxy_audit_path)
        handler = MCPProtocolHandler(DBAMcpEngine(app_cfg, audit))
        # Trust local Nginx (127.0.0.1/32), only allow real clients in RFC 5737 198.51.100.0/24
        auth = AuthPolicy(
            enabled=True,
            tokens=[self.secret_token],
            token_source="test",
            reason="proxy test",
            ip_allowlist=["198.51.100.0/24"],
            trusted_proxies=["127.0.0.1/32"],
        )
        srv = DBMCPHttpServer(("127.0.0.1", 0), handler, auth)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            def req(headers: dict) -> tuple[int, str]:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                raw = json.dumps({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "list_sources", "arguments": {}},
                }).encode("utf-8")
                c.request("POST", "/mcp", body=raw, headers={"Content-Type": "application/json", **headers})
                r = c.getresponse()
                txt = r.read().decode("utf-8")
                c.close()
                return r.status, txt

            base_h = {"Authorization": f"Bearer {self.secret_token}"}
            # 1. X-Forwarded-For with allowed client IP -> 200 and recorded in audit.jsonl
            st, _ = req({**base_h, "X-Forwarded-For": "198.51.100.34, 127.0.0.1"})
            self.assertEqual(st, 200)
            lines = [json.loads(ln) for ln in proxy_audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(lines[-1]["client_ip"], "198.51.100.34")

            # 2. X-Real-IP with allowed client IP -> 200
            st, _ = req({**base_h, "X-Real-IP": "198.51.100.55"})
            self.assertEqual(st, 200)
            lines = [json.loads(ln) for ln in proxy_audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(lines[-1]["client_ip"], "198.51.100.55")

            # 3. X-Forwarded-For with disallowed client IP -> 403
            st, _ = req({**base_h, "X-Forwarded-For": "203.0.113.99, 127.0.0.1"})
            self.assertEqual(st, 403)

            # 4. Without trusted_proxies, spoofed X-Forwarded-For is ignored
            untrusted = AuthPolicy(
                enabled=True,
                tokens=[self.secret_token],
                token_source="test",
                reason="no proxy",
                ip_allowlist=["198.51.100.0/24"],
                trusted_proxies=[],
            )
            self.assertEqual(untrusted.resolve_client_ip("127.0.0.1", {"X-Forwarded-For": "198.51.100.1"}), "127.0.0.1")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_session_ttl_token_path_audit_rotation_and_sqlite_unc_uri(self) -> None:
        """Verify SSE session TTL cleanup, data/mcp_token.txt persistence, audit rotation, and SQLite UNC URI."""
        # 1. Session TTL expiration
        store = _SSESessionStore(ttl_sec=1)
        sid = store.create("c1")
        self.assertIsNotNone(store.get(sid))
        removed = store.cleanup_expired(now=time.time() + 10)
        self.assertEqual(removed, 1)
        self.assertEqual(store.count(), 0)

        # 2. Token persistence prefers data/mcp_token.txt & supports legacy root fallback
        tok_dir = self.tmp_path / "tok_new"
        tok1, src1 = load_or_create_token(tok_dir)
        self.assertTrue((tok_dir / "data" / "mcp_token.txt").exists())
        self.assertIn("data", src1)
        tok1_again, _ = load_or_create_token(tok_dir)
        self.assertEqual(tok1, tok1_again)

        tok_legacy = self.tmp_path / "tok_legacy"
        tok_legacy.mkdir(parents=True, exist_ok=True)
        (tok_legacy / "mcp_token.txt").write_text("legacy-token-1234567890abcdef\n", encoding="utf-8")
        tok2, src2 = load_or_create_token(tok_legacy)
        self.assertEqual(tok2, "legacy-token-1234567890abcdef")
        self.assertIn("mcp_token.txt", src2)

        # 3. Audit log rotation creates .1, .2 backups
        rot_log = self.tmp_path / "rot_audit.jsonl"
        rot_audit = AuditLogger(rot_log, max_bytes=250, backup_count=3)
        for i in range(8):
            rot_audit.record(client_id="c", tool_name="ping", source_id=f"s{i}", status="ok")
        self.assertTrue(rot_log.exists())
        self.assertTrue(Path(f"{rot_log}.1").exists())

        # 4. SQLite UNC path URI uses 4 slashes and percent-encodes spaces/Chinese
        unc_uri = SQLiteAdapter._build_readonly_uri(PureWindowsPath(r"\\nas01.local\share\中文 dir\demo.db"))
        self.assertTrue(unc_uri.startswith("file:////nas01.local/share/"), f"Unexpected UNC URI: {unc_uri}")
        self.assertTrue(unc_uri.endswith("?mode=ro"))
        self.assertIn("%20", unc_uri)

        # 5. Stdio UTF-8 works for Chinese output even WITHOUT PYTHONUTF8=1
        demo_ws_db = self.base_dir / "data" / "demo_dba.db"
        if not demo_ws_db.exists():
            _create_demo_sqlite_db(demo_ws_db)
        env_no_utf8 = {k: v for k, v in os.environ.items() if k.upper() != "PYTHONUTF8"}
        proc = subprocess.Popen(
            [sys.executable, str(self.base_dir / "server.py"), "--transport", "stdio"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(self.base_dir),
            env=env_no_utf8,
        )
        try:
            req = {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "execute_readonly_sql",
                    "arguments": {"source_id": "demo_sqlite", "sql": "SELECT '中文测试' AS txt"},
                },
            }
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write((json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8"))
            proc.stdin.flush()
            proc.stdin.close()
            raw_out = proc.stdout.read()
            proc.wait(timeout=10)
            self.assertEqual(proc.returncode, 0)
            decoded = raw_out.decode("utf-8").strip()
            resp = json.loads(decoded)
            self.assertFalse(resp["result"]["isError"])
            self.assertIn("中文测试", resp["result"]["content"][0]["text"])
            # Also confirm compact JSON (no pretty-print indentation)
            self.assertNotIn("\n  ", resp["result"]["content"][0]["text"])
        finally:
            if proc.poll() is None:
                proc.kill()


if __name__ == "__main__":
    unittest.main()
