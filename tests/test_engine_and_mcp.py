# -*- coding: utf-8 -*-
"""End-to-end Engine, Restrict-Level, Redaction, Audit, and MCP JSON-RPC Protocol Tests."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from db_mcp.audit import AuditLogger
from db_mcp.config_loader import AppConfig, SourceConfig, load_app_config
from db_mcp.engine import DBAMcpEngine, EngineError
from db_mcp.mcp_protocol import MCPProtocolHandler
from server import _create_demo_sqlite_db


class TestEngineAndMcpProtocol(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmpdir.name)
        self.demo_db = self.tmp_path / "demo.db"
        _create_demo_sqlite_db(self.demo_db)

        base_dir = Path(__file__).resolve().parent.parent
        real_cfg = load_app_config(base_dir)

        sources = {
            "demo_ro": SourceConfig(
                source_id="demo_ro",
                kind="sqlite",
                env="demo",
                restrict_level="readonly_sql",
                description="Readonly SQL demo",
                sqlite_path=str(self.demo_db),
                timeout_sec=10,
                max_rows=50,
            ),
            "demo_strict": SourceConfig(
                source_id="demo_strict",
                kind="sqlite",
                env="prod",
                restrict_level="strict",
                description="Strict prod-like demo (curated tools only)",
                sqlite_path=str(self.demo_db),
                timeout_sec=10,
                max_rows=50,
            ),
        }
        self.app_cfg = AppConfig(
            base_dir=base_dir,
            config_dir=base_dir / "config",
            server=real_cfg.server,
            sources=sources,
            tools=real_cfg.tools,
        )
        self.audit_log = self.tmp_path / "audit.jsonl"
        self.audit = AuditLogger(self.audit_log)
        self.engine = DBAMcpEngine(self.app_cfg, self.audit)
        self.mcp = MCPProtocolHandler(self.engine)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_curated_tool_and_parameter_validation(self) -> None:
        res = self.engine.run_diagnostic_tool(
            "demo_strict",
            "sqlite_demo_slow_queries",
            params={"min_elapsed_ms": 2000, "limit": 10},
        )
        self.assertEqual(res["row_count"], 3)
        self.assertEqual(res["rows"][0]["db_name"], "orders_db")

        # Unknown parameter must be blocked
        with self.assertRaises(EngineError) as ctx:
            self.engine.run_diagnostic_tool("demo_strict", "sqlite_demo_slow_queries", params={"evil": 1})
        self.assertEqual(ctx.exception.status, "blocked")

    def test_strict_source_blocks_adhoc_sql(self) -> None:
        with self.assertRaises(EngineError) as ctx:
            self.engine.execute_readonly_sql("demo_strict", "SELECT * FROM slow_queries")
        self.assertEqual(ctx.exception.status, "blocked")
        self.assertIn("strict", str(ctx.exception))

    def test_readonly_sql_and_secret_redaction_and_denylist(self) -> None:
        # Allowed query with sensitive column -> password_hash MUST be redacted!
        res = self.engine.execute_readonly_sql("demo_ro", "SELECT user_id, username, password_hash, role FROM demo_users")
        self.assertEqual(res["row_count"], 2)
        for row in res["rows"]:
            self.assertEqual(row["password_hash"], "<REDACTED>")

        # Sensitive table hard-blocked even on readonly_sql source
        with self.assertRaises(EngineError) as ctx:
            self.engine.execute_readonly_sql("demo_ro", "SELECT * FROM secret_db_credentials")
        self.assertEqual(ctx.exception.status, "blocked")

        # Write query blocked
        with self.assertRaises(EngineError) as ctx2:
            self.engine.execute_readonly_sql("demo_ro", "DELETE FROM slow_queries")
        self.assertEqual(ctx2.exception.status, "blocked")

    def test_explain_and_describe(self) -> None:
        exp = self.engine.explain_query("demo_strict", "SELECT * FROM slow_queries WHERE db_name = 'orders_db'")
        self.assertGreaterEqual(exp["row_count"], 1)
        self.assertEqual(exp["mode"], "non_executing_explain")

        desc = self.engine.describe_object("demo_strict", "slow_queries")
        col_names = [c["name"] for c in desc["columns"]]
        self.assertIn("sql_id", col_names)
        self.assertIn("elapsed_ms", col_names)

        # Describing sensitive table must also be blocked!
        with self.assertRaises(EngineError):
            self.engine.describe_object("demo_ro", "secret_db_credentials")

    def test_mcp_jsonrpc_lifecycle(self) -> None:
        # 1. initialize
        init_resp = self.mcp.handle_message({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}},
        })
        self.assertEqual(init_resp["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "db-mcp-server")
        self.assertIn("gv$*", init_resp["result"]["instructions"])

        # 2. notification returns None
        self.assertIsNone(self.mcp.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))

        # 3. tools/list contains readOnlyHint annotations & sqlite curated tool
        tlist = self.mcp.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in tlist["result"]["tools"]]
        self.assertIn("list_sources", names)
        self.assertIn("run_diagnostic_tool", names)
        self.assertIn("sqlite_demo_slow_queries", names)
        for t in tlist["result"]["tools"]:
            self.assertTrue(t["annotations"]["readOnlyHint"])
            self.assertFalse(t["annotations"]["destructiveHint"])

        # 4. tools/call top-level curated tool shortcut
        call_resp = self.mcp.handle_message({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "sqlite_demo_slow_queries",
                "arguments": {"source_id": "demo_strict", "min_elapsed_ms": 10000},
            },
        })
        self.assertFalse(call_resp["result"]["isError"])
        body = json.loads(call_resp["result"]["content"][0]["text"])
        self.assertEqual(body["row_count"], 1)
        self.assertEqual(body["rows"][0]["db_name"], "orders_db")

        # 4b. Verify compact multi-line JSON formatting for multi-row payloads (avoids single-line client compaction)
        multi_resp = self.mcp.handle_message({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "sqlite_demo_slow_queries",
                "arguments": {"source_id": "demo_strict", "min_elapsed_ms": 0},
            },
        })
        raw_text = multi_resp["result"]["content"][0]["text"]
        self.assertGreaterEqual(raw_text.count("\n"), 4)
        self.assertEqual(json.loads(raw_text)["row_count"], 4)

        # 5. resources/list + resources/read + prompts/get
        rlist = self.mcp.handle_message({"jsonrpc": "2.0", "id": 4, "method": "resources/list"})
        self.assertGreaterEqual(len(rlist["result"]["resources"]), 3)
        rread = self.mcp.handle_message({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "resources/read",
            "params": {"uri": "dbmcp://sources"},
        })
        self.assertIn("demo_strict", rread["result"]["contents"][0]["text"])

        pget = self.mcp.handle_message({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "prompts/get",
            "params": {"name": "dba_incident_triage", "arguments": {"source_id": "demo_strict", "symptom": "lock"}},
        })
        self.assertIn("demo_strict", pget["result"]["messages"][0]["content"]["text"])

        # 6. Audit JSONL was written cleanly
        lines = self.audit_log.read_text(encoding="utf-8").strip().splitlines()
        self.assertGreaterEqual(len(lines), 1)
        self.assertNotIn("super_secret_hash", self.audit_log.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
