# -*- coding: utf-8 -*-
"""End-to-End Multi-Agent MCP Client Integration & Protocol Acceptance Tests.

Zero third-party test dependencies (Python stdlib unittest only).
Launches REAL `server.py` HTTP and Stdio subprocesses against an isolated
temporary config/database/audit directory and cleans up all child processes
and temporary files automatically.

Covers:
  - Scenario A: Antigravity / MCP 2025-06-18 & 2025-03-26 Streamable HTTP full lifecycle
  - Scenario B: Claude Code CLI HTTP / SSE-only Accept mode, X-MCP-Token, strict source block
  - Scenario C: Legacy SSE 2024-11-05 (Cursor legacy / Dify / Cherry Studio)
  - Scenario D: Stdio client (local Antigravity / Claude Desktop / Codex / Cline)
  - Scenario E: Multi-agent 8-thread concurrent load, isolation & audit.jsonl integrity
  - Scenario F: Protocol edge cases & compatibility (Accept, empty params, bad JSON, CORS, 401/200)
"""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


BASE_DIR = Path(__file__).resolve().parent.parent


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _init_fixture_sqlite_db(db_path: Path) -> None:
    """Create the standard demo SQLite fixture database using stdlib sqlite3."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            CREATE TABLE slow_queries (
                id INTEGER PRIMARY KEY,
                db_name TEXT NOT NULL,
                sql_id TEXT NOT NULL,
                elapsed_ms REAL NOT NULL,
                executions INTEGER NOT NULL,
                wait_event TEXT NOT NULL,
                sql_text TEXT NOT NULL
            );
            CREATE INDEX idx_slow_db_elapsed ON slow_queries(db_name, elapsed_ms);
            INSERT INTO slow_queries VALUES
                (1, 'orders_db',    '8k9m2x1a3b4c5', 14820.5, 108, 'db file scattered read',        'SELECT * FROM app_orders WHERE order_id = :1'),
                (2, 'billing_db',   '4c330bq95mbg8',  3210.0,  15, 'enq: TX - row lock contention', 'UPDATE billing_ledger SET status = :1 WHERE batch_id = :2'),
                (3, 'events_db',    '9a1vqf9bs9c9c',   890.4, 420, 'direct path read',              'SELECT payload FROM event_stream WHERE created_at > :1'),
                (4, 'analytics_db', '190tynb3udnh0',  2475.0,  88, 'gc buffer busy acquire',        'INSERT INTO sensor_metrics VALUES (:1, :2)');

            CREATE TABLE demo_users (
                user_id INTEGER PRIMARY KEY,
                username TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL
            );
            INSERT INTO demo_users VALUES
                (1, 'dba_readonly', 'super_secret_hash_should_be_redacted', 'readonly'),
                (2, 'app_svc', 'another_secret_token_value', 'service');

            CREATE TABLE secret_db_credentials (
                id INTEGER PRIMARY KEY,
                account_name TEXT NOT NULL,
                secret_pwd TEXT NOT NULL
            );
            INSERT INTO secret_db_credentials VALUES (1, 'sys', 'never_ever_return_this');
            """
        )
        conn.commit()
    finally:
        conn.close()


def _parse_single_sse_event(body: str) -> Tuple[str, str]:
    """Parse a single SSE response payload into (event_type, data_text)."""
    event_type = ""
    data_lines: List[str] = []
    for raw_line in body.splitlines():
        line = raw_line.strip("\r")
        if line.startswith("event:"):
            event_type = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            data_lines.append(line.split(":", 1)[1].strip())
    return event_type, "\n".join(data_lines)


def _read_next_sse_event(resp: http.client.HTTPResponse) -> Tuple[str, str]:
    """Read one non-comment SSE event block from an open HTTPResponse stream."""
    event_type = ""
    data_lines: List[str] = []
    while True:
        raw = resp.readline()
        if not raw:
            raise EOFError("SSE stream closed before complete event arrived")
        line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
        if line == "":
            if event_type or data_lines:
                return event_type, "\n".join(data_lines)
            continue
        if line.startswith(":"):
            # SSE comment / keepalive
            continue
        if line.startswith("event:"):
            event_type = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            data_lines.append(line.split(":", 1)[1].strip())


class TestAgentClientsE2E(unittest.TestCase):
    """End-to-end acceptance tests against live `server.py` HTTP and Stdio processes."""

    tmpdir: tempfile.TemporaryDirectory
    tmp_path: Path
    cfg_dir: Path
    audit_path: Path
    http_proc: subprocess.Popen
    port: int
    token: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory(prefix="db_mcp_e2e_")
        cls.tmp_path = Path(cls.tmpdir.name)
        cls.cfg_dir = cls.tmp_path / "config"
        cls.cfg_dir.mkdir(parents=True, exist_ok=True)

        cls.demo_db = cls.tmp_path / "demo_dba.db"
        _init_fixture_sqlite_db(cls.demo_db)

        cls.audit_path = cls.tmp_path / "audit.jsonl"
        cls.assets_path = cls.tmp_path / "assets_fixture.json"
        cls.assets_path.write_text(
            json.dumps(
                [
                    {
                        "db_name": "billing_db",
                        "db_type": "Oracle",
                        "env_type": "prod",
                        "version": "19.24.0.0",
                        "ha_type": "RAC",
                        "scan_ip": "192.0.2.20",
                        "port": 1521,
                        "description": "核心计费库 (Core Billing DB)",
                        "password": "MUST_NEVER_BE_RETURNED_ASSET_PWD",
                        "secret_token": "MUST_NEVER_BE_RETURNED_TOKEN",
                    },
                    {
                        "db_name": "crm_mysql",
                        "db_type": "MySQL",
                        "env_type": "prod",
                        "version": "8.0.36",
                        "ha_type": "Dual-Master",
                        "vip": "198.51.100.41",
                        "port": 3306,
                        "description": "CRM Workflow Database",
                        "password": "ANOTHER_SECRET_ASSET_PWD",
                    },
                ],
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )

        # Copy production curated tools.yaml untouched
        shutil.copyfile(BASE_DIR / "config" / "tools.yaml", cls.cfg_dir / "tools.yaml")

        cls.port = _find_free_port()
        cls.token = "e2e-agent-verifier-secret-token-2026"

        (cls.cfg_dir / "server.yaml").write_text(
            "\n".join(
                [
                    "http:",
                    '  host: "127.0.0.1"',
                    f"  port: {cls.port}",
                    "auth:",
                    '  mode: "on"',
                    "  tokens: []",
                    "  ip_allowlist:",
                    '    - "127.0.0.1/32"',
                    "mcp:",
                    '  tool_exposure: "auto"',
                    "defaults:",
                    '  restrict_level: "strict"',
                    "  timeout_sec: 15",
                    "  max_rows: 100",
                    "security:",
                    "  max_sql_length: 20000",
                    "  max_cell_chars: 2000",
                    "  denied_tables:",
                    '    - "secret_db_credentials"',
                    '    - "mysql.user"',
                    '    - "pg_authid"',
                    "  denied_table_prefixes:",
                    '    - "secret_db_"',
                    "audit:",
                    f'  log_path: "{cls.audit_path.as_posix()}"',
                    "assets:",
                    f'  inventory_json: "{cls.assets_path.as_posix()}"',
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        (cls.cfg_dir / "sources.yaml").write_text(
            "\n".join(
                [
                    "sources:",
                    "  demo_sqlite:",
                    "    kind: sqlite",
                    "    enabled: true",
                    "    env: demo",
                    "    restrict_level: readonly_sql",
                    '    description: "E2E readonly_sql SQLite demo source"',
                    f'    sqlite_path: "{cls.demo_db.as_posix()}"',
                    "    timeout_sec: 10",
                    "    max_rows: 100",
                    '    tags: ["demo", "e2e"]',
                    "  prod_strict_sqlite:",
                    "    kind: sqlite",
                    "    enabled: true",
                    "    env: prod",
                    "    restrict_level: strict",
                    '    description: "E2E strict SQLite source (curated tools only)"',
                    f'    sqlite_path: "{cls.demo_db.as_posix()}"',
                    "    timeout_sec: 10",
                    "    max_rows: 50",
                    '    tags: ["prod", "strict", "e2e"]',
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        # Launch REAL server.py HTTP subprocess
        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["DB_MCP_AUTH"] = "on"
        env["DB_MCP_TOKEN"] = cls.token

        cls.http_log_path = cls.tmp_path / "http_server_stderr.log"
        cls.http_log_fh = cls.http_log_path.open("w", encoding="utf-8")
        cls.http_proc = subprocess.Popen(
            [
                sys.executable,
                str(BASE_DIR / "server.py"),
                "--transport",
                "http",
                "--host",
                "127.0.0.1",
                "--port",
                str(cls.port),
                "--config-dir",
                str(cls.cfg_dir),
            ],
            cwd=str(BASE_DIR),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=cls.http_log_fh,
        )

        # Wait until /healthz reports OK
        deadline = time.monotonic() + 15.0
        last_err = ""
        while time.monotonic() < deadline:
            if cls.http_proc.poll() is not None:
                cls.http_log_fh.flush()
                stderr_txt = cls.http_log_path.read_text(encoding="utf-8", errors="replace")
                raise RuntimeError(
                    f"HTTP server.py exited prematurely with code {cls.http_proc.returncode}:\n{stderr_txt}"
                )
            try:
                conn = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=2)
                conn.request("GET", "/healthz")
                resp = conn.getresponse()
                body = resp.read().decode("utf-8", errors="replace")
                conn.close()
                if resp.status == 200 and json.loads(body).get("status") == "ok":
                    return
            except Exception as exc:
                last_err = str(exc)
            time.sleep(0.1)

        cls._stop_http_server()
        raise RuntimeError(f"Timed out waiting for HTTP server.py on port {cls.port}: {last_err}")

    @classmethod
    def _stop_http_server(cls) -> None:
        proc = getattr(cls, "http_proc", None)
        if proc is not None and proc.poll() is None:
            if os.name == "nt":
                # On Windows venvs, .venv\Scripts\python.exe is a launcher stub spawning a child python.exe;
                # kill the entire process tree (/T) so no child keeps stderr log handles open.
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
            else:
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        fh = getattr(cls, "http_log_fh", None)
        if fh is not None and not fh.closed:
            fh.close()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._stop_http_server()
        for _ in range(5):
            try:
                cls.tmpdir.cleanup()
                return
            except PermissionError:
                time.sleep(0.2)
        try:
            cls.tmpdir.cleanup()
        except PermissionError:
            pass

    # ------------------------------------------------------------------
    # HTTP Helper Methods
    # ------------------------------------------------------------------

    def _http_raw(
        self,
        method: str,
        path: str,
        raw_body: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 15.0,
    ) -> Tuple[int, Dict[str, str], str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            hdrs = dict(headers or {})
            conn.request(method, path, body=raw_body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read().decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, data
        finally:
            conn.close()

    def _http_json(
        self,
        method: str,
        path: str,
        payload: Optional[Any] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 15.0,
    ) -> Tuple[int, Dict[str, str], str]:
        hdrs = dict(headers or {})
        raw = None
        if payload is not None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        return self._http_raw(method, path, raw_body=raw, headers=hdrs, timeout=timeout)

    def _call_mcp_tool(
        self,
        req_id: int,
        tool_name: str,
        arguments: Dict[str, Any],
        headers: Dict[str, str],
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        st, hdrs, body = self._http_json(
            "POST",
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            },
            headers=headers,
        )
        self.assertEqual(st, 200, f"tools/call {tool_name} failed: HTTP {st} body={body}")
        self.assertIn("application/json", hdrs.get("content-type", ""))
        rpc = json.loads(body)
        self.assertEqual(rpc.get("jsonrpc"), "2.0")
        self.assertEqual(rpc.get("id"), req_id)
        self.assertIn("result", rpc, f"Expected result in RPC response: {rpc}")
        result = rpc["result"]
        parsed_content = json.loads(result["content"][0]["text"])
        return result, parsed_content

    # ------------------------------------------------------------------
    # Scenario A: Antigravity / MCP 2025-06-18 & 2025-03-26 Streamable HTTP
    # ------------------------------------------------------------------

    def test_scenario_a_antigravity_streamable_http_full_lifecycle(self) -> None:
        """Verify MCP 2025-06-18 & 2025-03-26 Streamable HTTP full workflow."""
        # A1. Verify protocol negotiation for 2025-03-26 first, then terminate its session
        hdrs_0326 = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json, text/event-stream",
            "Mcp-Protocol-Version": "2025-03-26",
        }
        st, rh, body = self._http_json(
            "POST",
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 100,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "antigravity-e2e-0326", "version": "1.0"},
                },
            },
            headers=hdrs_0326,
        )
        self.assertEqual(st, 200)
        init_0326 = json.loads(body)
        self.assertEqual(init_0326["result"]["protocolVersion"], "2025-03-26")
        sid_0326 = rh.get("mcp-session-id", "")
        self.assertTrue(sid_0326)
        st_del, _, _ = self._http_raw(
            "DELETE", "/mcp", headers={**hdrs_0326, "Mcp-Session-Id": sid_0326}
        )
        self.assertEqual(st_del, 204)

        # A2. Full lifecycle on MCP 2025-06-18
        base_hdrs = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json, text/event-stream",
            "Mcp-Protocol-Version": "2025-06-18",
        }
        st, rh, body = self._http_json(
            "POST",
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "antigravity-e2e", "version": "2.0"},
                },
            },
            headers=base_hdrs,
        )
        self.assertEqual(st, 200)
        init_res = json.loads(body)["result"]
        self.assertEqual(init_res["protocolVersion"], "2025-06-18")
        self.assertEqual(init_res["serverInfo"]["name"], "db-mcp-server")
        self.assertIn("tools", init_res["capabilities"])
        self.assertIn("resources", init_res["capabilities"])
        self.assertIn("prompts", init_res["capabilities"])
        sid = rh.get("mcp-session-id", "")
        self.assertTrue(sid, "initialize must return Mcp-Session-Id header")
        sess_hdrs = {**base_hdrs, "Mcp-Session-Id": sid}

        # notifications/initialized -> 202 empty
        st, _, body = self._http_json(
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers=sess_hdrs,
        )
        self.assertEqual(st, 202)
        self.assertEqual(body, "")

        # tools/list -> validate readOnlyHint & JSON Schema validity
        st, _, body = self._http_json(
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            headers=sess_hdrs,
        )
        self.assertEqual(st, 200)
        tools = json.loads(body)["result"]["tools"]
        tool_names = {t["name"] for t in tools}
        expected_core = {
            "list_sources",
            "list_diagnostic_tools",
            "run_diagnostic_tool",
            "explain_query",
            "describe_object",
            "execute_readonly_sql",
            "search_assets",
            "server_status",
            "sqlite_demo_slow_queries",
        }
        self.assertTrue(expected_core.issubset(tool_names), f"Missing expected tools: {expected_core - tool_names}")
        for tool in tools:
            self.assertIn("annotations", tool, f"Tool {tool['name']} missing annotations")
            self.assertTrue(tool["annotations"].get("readOnlyHint"), f"Tool {tool['name']} readOnlyHint must be True")
            self.assertFalse(tool["annotations"].get("destructiveHint"), f"Tool {tool['name']} destructiveHint must be False")
            schema = tool.get("inputSchema")
            self.assertIsInstance(schema, dict, f"Tool {tool['name']} inputSchema must be dict")
            self.assertEqual(schema.get("type"), "object")
            self.assertIsInstance(schema.get("properties"), dict)
            if "required" in schema:
                self.assertIsInstance(schema["required"], list)
                for req_prop in schema["required"]:
                    self.assertIn(req_prop, schema["properties"])

        # tools/call: list_sources
        res, data = self._call_mcp_tool(3, "list_sources", {}, sess_hdrs)
        self.assertFalse(res["isError"])
        self.assertEqual(data["count"], 2)
        src_map = {s["source_id"]: s for s in data["sources"]}
        self.assertEqual(src_map["demo_sqlite"]["restrict_level"], "readonly_sql")
        self.assertEqual(src_map["prod_strict_sqlite"]["restrict_level"], "strict")
        self.assertNotIn("password", json.dumps(data))

        # tools/call: list_diagnostic_tools
        res, data = self._call_mcp_tool(4, "list_diagnostic_tools", {"kind": "sqlite"}, sess_hdrs)
        self.assertFalse(res["isError"])
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["tools"][0]["tool_name"], "sqlite_demo_slow_queries")

        # tools/call: run_diagnostic_tool
        res, data = self._call_mcp_tool(
            5,
            "run_diagnostic_tool",
            {
                "source_id": "demo_sqlite",
                "tool_name": "sqlite_demo_slow_queries",
                "params": {"min_elapsed_ms": 2000, "limit": 5},
            },
            sess_hdrs,
        )
        self.assertFalse(res["isError"])
        self.assertEqual(data["row_count"], 3)
        self.assertEqual(data["rows"][0]["db_name"], "orders_db")

        # tools/call: sqlite_demo_slow_queries top-level shortcut tool
        res, data = self._call_mcp_tool(
            6,
            "sqlite_demo_slow_queries",
            {"source_id": "demo_sqlite", "min_elapsed_ms": 3000, "limit": 10},
            sess_hdrs,
        )
        self.assertFalse(res["isError"])
        self.assertEqual(data["row_count"], 2)
        self.assertEqual(data["tool_name"], "sqlite_demo_slow_queries")

        # tools/call: explain_query
        res, data = self._call_mcp_tool(
            7,
            "explain_query",
            {"source_id": "demo_sqlite", "sql": "SELECT * FROM slow_queries WHERE db_name = 'billing_db'"},
            sess_hdrs,
        )
        self.assertFalse(res["isError"])
        self.assertEqual(data["mode"], "non_executing_explain")
        self.assertGreaterEqual(data["row_count"], 1)

        # tools/call: describe_object
        res, data = self._call_mcp_tool(
            8,
            "describe_object",
            {"source_id": "demo_sqlite", "object_name": "slow_queries"},
            sess_hdrs,
        )
        self.assertFalse(res["isError"])
        col_names = [c["name"] for c in data["columns"]]
        self.assertIn("sql_id", col_names)
        self.assertIn("elapsed_ms", col_names)
        idx_names = [i["name"] for i in data["indexes"]]
        self.assertIn("idx_slow_db_elapsed", idx_names)

        # tools/call: search_assets (verify UTF-8 Chinese match & sensitive field stripping)
        res, data = self._call_mcp_tool(
            9,
            "search_assets",
            {"keyword": "billing_db"},
            sess_hdrs,
        )
        self.assertFalse(res["isError"])
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["items"][0]["db_name"], "billing_db")
        self.assertIn("核心计费库", data["items"][0]["description"])
        self.assertNotIn("password", data["items"][0])
        self.assertNotIn("MUST_NEVER_BE_RETURNED", json.dumps(data))

        # tools/call: server_status
        res, data = self._call_mcp_tool(10, "server_status", {}, sess_hdrs)
        self.assertFalse(res["isError"])
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["sources_count"], 2)
        self.assertEqual(data["curated_tools_count"], 28)

        # resources/list & resources/read
        st, _, body = self._http_json(
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 11, "method": "resources/list", "params": {}},
            headers=sess_hdrs,
        )
        self.assertEqual(st, 200)
        uris = [r["uri"] for r in json.loads(body)["result"]["resources"]]
        self.assertEqual(uris, ["dbmcp://sources", "dbmcp://tools", "dbmcp://status"])

        for idx, uri in enumerate(uris, start=12):
            st, _, body = self._http_json(
                "POST",
                "/mcp",
                {"jsonrpc": "2.0", "id": idx, "method": "resources/read", "params": {"uri": uri}},
                headers=sess_hdrs,
            )
            self.assertEqual(st, 200)
            contents = json.loads(body)["result"]["contents"]
            self.assertEqual(len(contents), 1)
            self.assertEqual(contents[0]["uri"], uri)
            self.assertEqual(contents[0]["mimeType"], "application/json")
            self.assertIsInstance(json.loads(contents[0]["text"]), dict)

        # prompts/list & prompts/get
        st, _, body = self._http_json(
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 15, "method": "prompts/list", "params": {}},
            headers=sess_hdrs,
        )
        self.assertEqual(st, 200)
        prompt_names = [p["name"] for p in json.loads(body)["result"]["prompts"]]
        self.assertEqual(prompt_names, ["dba_incident_triage", "sql_tuning_evidence_pack"])

        st, _, body = self._http_json(
            "POST",
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 16,
                "method": "prompts/get",
                "params": {
                    "name": "dba_incident_triage",
                    "arguments": {"source_id": "prod_strict_sqlite", "symptom": "row lock spike"},
                },
            },
            headers=sess_hdrs,
        )
        self.assertEqual(st, 200)
        p_msg = json.loads(body)["result"]["messages"][0]["content"]["text"]
        self.assertIn("prod_strict_sqlite", p_msg)
        self.assertIn("row lock spike", p_msg)

        st, _, body = self._http_json(
            "POST",
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 17,
                "method": "prompts/get",
                "params": {
                    "name": "sql_tuning_evidence_pack",
                    "arguments": {"source_id": "demo_sqlite", "sql_or_id": "4c330bq95mbg8"},
                },
            },
            headers=sess_hdrs,
        )
        self.assertEqual(st, 200)
        p_msg2 = json.loads(body)["result"]["messages"][0]["content"]["text"]
        self.assertIn("4c330bq95mbg8", p_msg2)

        # DELETE /mcp terminates session -> 204
        st, _, _ = self._http_raw("DELETE", "/mcp", headers=sess_hdrs)
        self.assertEqual(st, 204)

    # ------------------------------------------------------------------
    # Scenario B: Claude Code CLI HTTP / SSE-only Accept + X-MCP-Token + strict source
    # ------------------------------------------------------------------

    def test_scenario_b_claude_code_sse_accept_and_strict_source(self) -> None:
        """Verify Accept: text/event-stream, X-MCP-Token auth, and strict source blocking."""
        hdrs = {
            "X-MCP-Token": self.token,
            "Accept": "text/event-stream",
            "Mcp-Protocol-Version": "2025-03-26",
        }

        # 1. initialize returns SSE-framed response
        st, rh, body = self._http_json(
            "POST",
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 201,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "claude-code-cli", "version": "1.0"},
                },
            },
            headers=hdrs,
        )
        self.assertEqual(st, 200)
        self.assertTrue(rh.get("content-type", "").startswith("text/event-stream"))
        self.assertEqual(rh.get("cache-control"), "no-cache")
        sid = rh.get("mcp-session-id", "")
        self.assertTrue(sid)
        ev, data_str = _parse_single_sse_event(body)
        self.assertEqual(ev, "message")
        init_rpc = json.loads(data_str)
        self.assertEqual(init_rpc["id"], 201)
        self.assertEqual(init_rpc["result"]["serverInfo"]["name"], "db-mcp-server")

        sess_hdrs = {**hdrs, "Mcp-Session-Id": sid}

        # 2. strict source rejects execute_readonly_sql with isError=True (protocol intact!)
        st, rh, body = self._http_json(
            "POST",
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 202,
                "method": "tools/call",
                "params": {
                    "name": "execute_readonly_sql",
                    "arguments": {
                        "source_id": "prod_strict_sqlite",
                        "sql": "SELECT * FROM slow_queries",
                    },
                },
            },
            headers=sess_hdrs,
        )
        self.assertEqual(st, 200)
        self.assertTrue(rh.get("content-type", "").startswith("text/event-stream"))
        ev, data_str = _parse_single_sse_event(body)
        self.assertEqual(ev, "message")
        rpc_blocked = json.loads(data_str)
        self.assertEqual(rpc_blocked["id"], 202)
        self.assertTrue(rpc_blocked["result"]["isError"])
        err_obj = json.loads(rpc_blocked["result"]["content"][0]["text"])
        self.assertEqual(err_obj["status"], "blocked")
        self.assertIn("strict", err_obj["error"].lower())

        # 3. Same strict source STILL allows curated diagnostic tool cleanly
        st, rh, body = self._http_json(
            "POST",
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 203,
                "method": "tools/call",
                "params": {
                    "name": "run_diagnostic_tool",
                    "arguments": {
                        "source_id": "prod_strict_sqlite",
                        "tool_name": "sqlite_demo_slow_queries",
                        "params": {"limit": 2},
                    },
                },
            },
            headers=sess_hdrs,
        )
        self.assertEqual(st, 200)
        self.assertTrue(rh.get("content-type", "").startswith("text/event-stream"))
        ev, data_str = _parse_single_sse_event(body)
        self.assertEqual(ev, "message")
        rpc_ok = json.loads(data_str)
        self.assertFalse(rpc_ok["result"]["isError"])
        payload_ok = json.loads(rpc_ok["result"]["content"][0]["text"])
        self.assertEqual(payload_ok["row_count"], 2)

        # Clean up session
        st, _, _ = self._http_raw("DELETE", "/mcp", headers=sess_hdrs)
        self.assertEqual(st, 204)

    # ------------------------------------------------------------------
    # Scenario C: Legacy SSE 2024-11-05 (Cursor legacy / Dify / Cherry Studio)
    # ------------------------------------------------------------------

    def test_scenario_c_legacy_sse_2024_11_05_full_flow(self) -> None:
        """Connect GET /sse, read endpoint, run initialize -> tools/list -> tools/call via POST /messages."""
        sse_conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            sse_conn.request(
                "GET",
                "/sse",
                headers={
                    "Authorization": f"Bearer {self.token}",
                    "Accept": "text/event-stream",
                },
            )
            sse_resp = sse_conn.getresponse()
            self.assertEqual(sse_resp.status, 200)
            self.assertIn("text/event-stream", sse_resp.getheader("Content-Type", ""))

            # 1. Read initial endpoint event
            ev, post_path = _read_next_sse_event(sse_resp)
            self.assertEqual(ev, "endpoint")
            self.assertTrue(post_path.startswith("/messages?session_id="), f"Unexpected endpoint: {post_path}")

            auth_hdr = {"Authorization": f"Bearer {self.token}"}

            # 2. initialize
            st, _, _ = self._http_json(
                "POST",
                post_path,
                {
                    "jsonrpc": "2.0",
                    "id": 301,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "cursor-legacy-sse", "version": "0.45"},
                    },
                },
                headers=auth_hdr,
            )
            self.assertEqual(st, 202)
            ev1, d1 = _read_next_sse_event(sse_resp)
            self.assertEqual(ev1, "message")
            rpc1 = json.loads(d1)
            self.assertEqual(rpc1["id"], 301)
            self.assertEqual(rpc1["result"]["protocolVersion"], "2024-11-05")

            # 3. notifications/initialized (202, no SSE message expected)
            st, _, _ = self._http_json(
                "POST",
                post_path,
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                headers=auth_hdr,
            )
            self.assertEqual(st, 202)

            # 4. tools/list
            st, _, _ = self._http_json(
                "POST",
                post_path,
                {"jsonrpc": "2.0", "id": 302, "method": "tools/list", "params": {}},
                headers=auth_hdr,
            )
            self.assertEqual(st, 202)
            ev2, d2 = _read_next_sse_event(sse_resp)
            self.assertEqual(ev2, "message")
            rpc2 = json.loads(d2)
            self.assertEqual(rpc2["id"], 302)
            names = {t["name"] for t in rpc2["result"]["tools"]}
            self.assertIn("run_diagnostic_tool", names)
            self.assertIn("sqlite_demo_slow_queries", names)

            # 5. tools/call
            st, _, _ = self._http_json(
                "POST",
                post_path,
                {
                    "jsonrpc": "2.0",
                    "id": 303,
                    "method": "tools/call",
                    "params": {
                        "name": "run_diagnostic_tool",
                        "arguments": {
                            "source_id": "demo_sqlite",
                            "tool_name": "sqlite_demo_slow_queries",
                        },
                    },
                },
                headers=auth_hdr,
            )
            self.assertEqual(st, 202)
            ev3, d3 = _read_next_sse_event(sse_resp)
            self.assertEqual(ev3, "message")
            rpc3 = json.loads(d3)
            self.assertEqual(rpc3["id"], 303)
            self.assertFalse(rpc3["result"]["isError"])
            tool_out = json.loads(rpc3["result"]["content"][0]["text"])
            self.assertEqual(tool_out["row_count"], 4)

            # 6. Invalid session_id returns 404
            st_bad, _, _ = self._http_json(
                "POST",
                "/messages?session_id=nonexistent_sid_000",
                {"jsonrpc": "2.0", "id": 304, "method": "ping"},
                headers=auth_hdr,
            )
            self.assertEqual(st_bad, 404)
        finally:
            sse_conn.close()

    # ------------------------------------------------------------------
    # Scenario D: Stdio Client (Antigravity / Claude Desktop / Codex / Cline)
    # ------------------------------------------------------------------

    def test_scenario_d_stdio_client_security_and_clean_stdout(self) -> None:
        """Spawn real `server.py --transport stdio`, verify multi-turn RPC, SQLi block, redaction, stdout purity."""
        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        proc = subprocess.Popen(
            [
                sys.executable,
                str(BASE_DIR / "server.py"),
                "--transport",
                "stdio",
                "--config-dir",
                str(self.cfg_dir),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            cwd=str(BASE_DIR),
            env=env,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

        def send_and_recv(req: Dict[str, Any]) -> Dict[str, Any]:
            proc.stdin.write(json.dumps(req, ensure_ascii=False) + "\n")
            proc.stdin.flush()
            raw_line = proc.stdout.readline()
            self.assertTrue(raw_line, f"EOF while waiting for response to {req}")
            parsed = json.loads(raw_line)
            self.assertEqual(parsed.get("jsonrpc"), "2.0")
            return parsed

        try:
            # Round 1: initialize
            r1 = send_and_recv(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "codex-stdio", "version": "1.0"}},
                }
            )
            self.assertEqual(r1["id"], 1)
            self.assertEqual(r1["result"]["serverInfo"]["name"], "db-mcp-server")

            # Round 2: notifications/initialized (must emit NO stdout line)
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
            proc.stdin.flush()

            # Round 3: ping (confirms notification did not emit a spurious response before id=2)
            r2 = send_and_recv({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            self.assertEqual(r2["id"], 2)
            self.assertEqual(r2["result"], {})

            # Round 4: sensitive column redaction (password_hash -> <REDACTED>)
            r3 = send_and_recv(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "execute_readonly_sql",
                        "arguments": {
                            "source_id": "demo_sqlite",
                            "sql": "SELECT user_id, username, password_hash, role FROM demo_users ORDER BY user_id",
                        },
                    },
                }
            )
            self.assertFalse(r3["result"]["isError"])
            raw_text = r3["result"]["content"][0]["text"]
            self.assertNotIn("super_secret_hash_should_be_redacted", raw_text)
            self.assertNotIn("another_secret_token_value", raw_text)
            users_data = json.loads(raw_text)
            self.assertEqual(users_data["row_count"], 2)
            for row in users_data["rows"]:
                self.assertEqual(row["password_hash"], "<REDACTED>")

            # Round 5: sensitive account table blocked (direct & double-quoted)
            for req_id, sql in (
                (4, "SELECT * FROM secret_db_credentials"),
                (5, 'SELECT * FROM "secret_db_credentials"'),
                (6, "SELECT * FROM slow_queries; DROP TABLE slow_queries"),
                (7, "DELETE FROM slow_queries WHERE id = 1"),
            ):
                r_blk = send_and_recv(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "tools/call",
                        "params": {
                            "name": "execute_readonly_sql",
                            "arguments": {"source_id": "demo_sqlite", "sql": sql},
                        },
                    }
                )
                self.assertEqual(r_blk["id"], req_id)
                self.assertTrue(r_blk["result"]["isError"], f"Expected SQL blocked: {sql}")
                blk_txt = r_blk["result"]["content"][0]["text"]
                self.assertNotIn("never_ever_return_this", blk_txt)
                self.assertEqual(json.loads(blk_txt)["status"], "blocked")

            # Round 6: describe_object on denied sensitive table also blocked
            r8 = send_and_recv(
                {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {
                        "name": "describe_object",
                        "arguments": {"source_id": "demo_sqlite", "object_name": "secret_db_credentials"},
                    },
                }
            )
            self.assertTrue(r8["result"]["isError"])
            self.assertEqual(json.loads(r8["result"]["content"][0]["text"])["status"], "blocked")

            # Close stdin gracefully and verify zero leftover non-JSON output on stdout, logs on stderr
            proc.stdin.close()
            remaining_stdout = proc.stdout.read()
            stderr_output = proc.stderr.read()
            proc.wait(timeout=10)

            self.assertEqual(proc.returncode, 0)
            self.assertEqual(remaining_stdout.strip(), "", f"Unexpected trailing stdout pollution: {remaining_stdout!r}")
            self.assertIn("DB-MCP stdio transport ready", stderr_output)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                try:
                    if stream and not stream.closed:
                        stream.close()
                except OSError:
                    pass

    # ------------------------------------------------------------------
    # Scenario E: Multi-Agent 8-Thread Concurrent Load & Audit Integrity
    # ------------------------------------------------------------------

    def test_scenario_e_concurrent_multi_agent_load_and_audit_integrity(self) -> None:
        """Run 8 concurrent agent threads (normal + SQLi), assert zero cross-talk & 100% audit.jsonl integrity."""
        expected_by_id = {
            1: "orders_db",
            2: "billing_db",
            3: "events_db",
            4: "analytics_db",
        }

        before_count = 0
        if self.audit_path.exists():
            before_count = len(
                [ln for ln in self.audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            )

        def agent_worker(worker_idx: int) -> List[str]:
            hdrs = {
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/json, text/event-stream",
                "Mcp-Protocol-Version": "2025-06-18",
            }
            target_id = (worker_idx % 4) + 1
            expected_db = expected_by_id[target_id]
            limit_val = (worker_idx % 4) + 1
            base_req_id = 1000 + worker_idx * 10

            # 1. Distinct row lookup -> proves zero cross-thread result mix-up
            res1, d1 = self._call_mcp_tool(
                base_req_id + 1,
                "execute_readonly_sql",
                {
                    "source_id": "demo_sqlite",
                    "sql": f"SELECT id, db_name FROM slow_queries WHERE id = {target_id}",
                },
                hdrs,
            )
            if res1["isError"] or d1["row_count"] != 1 or d1["rows"][0]["id"] != target_id or d1["rows"][0]["db_name"] != expected_db:
                return [f"worker {worker_idx} row mismatch: expected ({target_id}, {expected_db}), got {d1}"]

            # 2. Curated tool with worker-specific limit
            res2, d2 = self._call_mcp_tool(
                base_req_id + 2,
                "run_diagnostic_tool",
                {
                    "source_id": "demo_sqlite",
                    "tool_name": "sqlite_demo_slow_queries",
                    "params": {"limit": limit_val},
                },
                hdrs,
            )
            if res2["isError"] or d2["row_count"] != limit_val:
                return [f"worker {worker_idx} limit mismatch: expected {limit_val}, got {d2}"]

            # 3. Malicious injection blocked cleanly
            malicious_sql = (
                "SELECT 1 FROM slow_queries; DROP TABLE slow_queries"
                if worker_idx % 2 == 0
                else "SELECT * FROM secret_db_credentials"
            )
            res3, d3 = self._call_mcp_tool(
                base_req_id + 3,
                "execute_readonly_sql",
                {"source_id": "demo_sqlite", "sql": malicious_sql},
                hdrs,
            )
            if not res3["isError"] or d3.get("status") != "blocked":
                return [f"worker {worker_idx} injection not blocked: {res3} {d3}"]

            # 4. Metadata describe_object
            res4, d4 = self._call_mcp_tool(
                base_req_id + 4,
                "describe_object",
                {"source_id": "demo_sqlite", "object_name": "slow_queries"},
                hdrs,
            )
            if res4["isError"] or len(d4.get("columns") or []) != 7:
                return [f"worker {worker_idx} describe_object mismatch: {d4}"]

            return []

        num_threads = 8
        calls_per_thread = 4
        all_errors: List[str] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=num_threads) as pool:
            futs = [pool.submit(agent_worker, i) for i in range(num_threads)]
            for fut in concurrent.futures.as_completed(futs):
                all_errors.extend(fut.result())

        self.assertEqual(all_errors, [], f"Concurrent agent errors: {all_errors}")

        # Validate audit.jsonl line count & 100% valid JSON format
        self.assertTrue(self.audit_path.exists(), "audit.jsonl was not created")
        raw_lines = [ln for ln in self.audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        delta = len(raw_lines) - before_count
        self.assertEqual(
            delta,
            num_threads * calls_per_thread,
            f"Expected {num_threads * calls_per_thread} new audit entries, got {delta}",
        )

        required_keys = {"ts", "client_id", "client_ip", "tool", "source_id", "params", "sql_hash", "row_count", "duration_ms", "status"}
        parsed_entries: List[Dict[str, Any]] = []
        for idx, line in enumerate(raw_lines):
            entry = json.loads(line)
            self.assertTrue(required_keys.issubset(entry.keys()), f"Audit line {idx} missing keys: {required_keys - set(entry.keys())}")
            parsed_entries.append(entry)

        new_entries = parsed_entries[before_count:]
        ok_cnt = sum(1 for e in new_entries if e["status"] == "ok")
        blk_cnt = sum(1 for e in new_entries if e["status"] == "blocked")
        self.assertEqual(ok_cnt, num_threads * 3)
        self.assertEqual(blk_cnt, num_threads * 1)

        # Verify /metrics and /api/audit/recent endpoints reflect the recorded calls
        st, _, mbody = self._http_raw("GET", "/metrics", headers={"Authorization": f"Bearer {self.token}"})
        self.assertEqual(st, 200)
        metrics = json.loads(mbody)
        self.assertGreaterEqual(metrics["counters"]["ok_calls"], num_threads * 3)
        self.assertGreaterEqual(metrics["counters"]["blocked_calls"], num_threads)

        st, _, abody = self._http_raw(
            "GET", "/api/audit/recent?limit=32", headers={"Authorization": f"Bearer {self.token}"}
        )
        self.assertEqual(st, 200)
        self.assertEqual(len(json.loads(abody)["entries"]), 32)

    # ------------------------------------------------------------------
    # Scenario F: Protocol Edge Cases & Compatibility
    # ------------------------------------------------------------------

    def test_scenario_f_protocol_edge_cases_and_compatibility(self) -> None:
        """Verify missing Accept, empty/null params, bad JSON, unknown tool, CORS OPTIONS, 401/200."""
        auth_only = {"Authorization": f"Bearer {self.token}"}

        # F1. Unauthenticated /healthz -> 200
        st, _, body = self._http_raw("GET", "/healthz")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["status"], "ok")

        # F2. Unauthenticated /mcp, /sse, /metrics -> 401 with WWW-Authenticate
        for method, path, raw in (
            ("POST", "/mcp", b'{"jsonrpc":"2.0","id":1,"method":"ping"}'),
            ("GET", "/sse", None),
            ("GET", "/metrics", None),
        ):
            st, rh, _ = self._http_raw(method, path, raw_body=raw)
            self.assertEqual(st, 401, f"Expected 401 for unauthenticated {method} {path}")
            self.assertIn("bearer", rh.get("www-authenticate", "").lower())

        # F3. CORS OPTIONS preflight & MCP 2025-06-18 Origin DNS Rebinding defense
        # Allowed loopback Origin -> 204 + echoed Access-Control-Allow-Origin + full CORS headers
        st, rh, _ = self._http_raw(
            "OPTIONS",
            "/mcp",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Authorization, Content-Type, Mcp-Session-Id, Mcp-Protocol-Version",
            },
        )
        self.assertEqual(st, 204)
        self.assertEqual(rh.get("access-control-allow-origin"), "http://localhost:3000")
        self.assertEqual(rh.get("vary"), "Origin")
        allow_methods = rh.get("access-control-allow-methods", "")
        for m in ("GET", "POST", "DELETE", "OPTIONS"):
            self.assertIn(m, allow_methods)
        allow_headers = rh.get("access-control-allow-headers", "").lower()
        for h in ("authorization", "x-mcp-token", "mcp-session-id", "mcp-protocol-version", "accept"):
            self.assertIn(h, allow_headers)
        self.assertIn("mcp-session-id", rh.get("access-control-expose-headers", "").lower())

        # Unlisted external Origin -> 403 Forbidden (DNS Rebinding protection)
        st_bad_origin, _, _ = self._http_raw(
            "OPTIONS",
            "/mcp",
            headers={"Origin": "https://evil.untrusted.example"},
        )
        self.assertEqual(st_bad_origin, 403)

        # F4. Missing Accept header on POST /mcp -> still returns 200 JSON
        st, rh, body = self._http_json(
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 601, "method": "ping"},
            headers=auth_only,
        )
        self.assertEqual(st, 200)
        self.assertIn("application/json", rh.get("content-type", ""))
        self.assertEqual(json.loads(body)["result"], {})

        # F5. Missing / empty / null params on tools/list -> all succeed cleanly
        for idx, req_obj in enumerate(
            (
                {"jsonrpc": "2.0", "id": 602, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 603, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 604, "method": "tools/list", "params": None},
            ),
            start=1,
        ):
            st, _, body = self._http_json("POST", "/mcp", req_obj, headers=auth_only)
            self.assertEqual(st, 200, f"Empty params variant #{idx} failed: {body}")
            self.assertIn("tools", json.loads(body)["result"])

        # F6. Malformed JSON & empty body -> 400 with JSON-RPC -32700
        for raw_bad in (b"{not valid json", b""):
            st, _, body = self._http_raw(
                "POST",
                "/mcp",
                raw_body=raw_bad,
                headers={**auth_only, "Content-Type": "application/json"},
            )
            self.assertEqual(st, 400)
            rpc_err = json.loads(body)
            self.assertEqual(rpc_err["error"]["code"], -32700)

        # F7. Unknown tool name -> JSON-RPC -32602
        st, _, body = self._http_json(
            "POST",
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 605,
                "method": "tools/call",
                "params": {"name": "no_such_tool_999", "arguments": {}},
            },
            headers=auth_only,
        )
        self.assertEqual(st, 200)
        rpc = json.loads(body)
        self.assertEqual(rpc["error"]["code"], -32602)
        self.assertIn("Unknown tool", rpc["error"]["message"])

        # F8. Unknown method -> JSON-RPC -32601; wrong jsonrpc version -> -32600; non-dict params -> -32602
        st, _, body = self._http_json(
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 606, "method": "nonexistent/method"},
            headers=auth_only,
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["error"]["code"], -32601)

        st, _, body = self._http_json(
            "POST",
            "/mcp",
            {"jsonrpc": "1.0", "id": 607, "method": "ping"},
            headers=auth_only,
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["error"]["code"], -32600)

        st, _, body = self._http_json(
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 608, "method": "tools/call", "params": "invalid"},
            headers=auth_only,
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["error"]["code"], -32602)

        # F8b. HTTP/1.1 Transfer-Encoding: chunked POST /mcp -> 200
        chunk_conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            payload_bytes = b'{"jsonrpc":"2.0","id":609,"method":"ping"}'
            chunked_wire = f"{len(payload_bytes):x}\r\n".encode("ascii") + payload_bytes + b"\r\n0\r\n\r\n"
            chunk_conn.putrequest("POST", "/mcp")
            chunk_conn.putheader("Authorization", f"Bearer {self.token}")
            chunk_conn.putheader("Content-Type", "application/json")
            chunk_conn.putheader("Transfer-Encoding", "chunked")
            chunk_conn.endheaders()
            chunk_conn.send(chunked_wire)
            c_resp = chunk_conn.getresponse()
            c_body = c_resp.read().decode("utf-8", errors="replace")
            self.assertEqual(c_resp.status, 200, f"Chunked POST failed: {c_resp.status} {c_body}")
            self.assertEqual(json.loads(c_body)["result"], {})
        finally:
            chunk_conn.close()

        # F9. Streamable GET /mcp SSE keepalive stream handshake
        get_conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            get_conn.request(
                "GET",
                "/mcp",
                headers={**auth_only, "Accept": "text/event-stream"},
            )
            resp = get_conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertIn("text/event-stream", resp.getheader("Content-Type", ""))
            self.assertTrue(resp.getheader("Mcp-Session-Id"))
            ready_line = resp.readline().decode("utf-8", errors="replace").strip()
            self.assertEqual(ready_line, ": db-mcp stream ready")
        finally:
            get_conn.close()


if __name__ == "__main__":
    unittest.main()
