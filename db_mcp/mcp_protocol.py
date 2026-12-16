# -*- coding: utf-8 -*-
"""Full JSON-RPC 2.0 MCP Protocol Handler (2025-06-18 / 2025-03-26 / 2024-11-05).

Zero external MCP framework dependency — works on any offline/intranet Python 3.10+ server.
Supports:
- initialize / notifications/initialized / ping
- tools/list / tools/call (with readOnlyHint annotations & optional top-level curated tool exposure)
- resources/list / resources/read
- prompts/list / prompts/get
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional, Set

from . import __server_name__, __version__
from .engine import DBAMcpEngine, EngineError

SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-03-26"

READONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}


def _format_tool_payload(data: Any) -> str:
    """Serialize tool response as valid, compact multi-line JSON.

    Keeps token footprint near-minimal (no indentation bloat) while placing each
    element of list fields (rows, sources, tools, items) on its own line so MCP
    clients with strict single-line length limits do not prematurely compact/truncate
    medium-sized results into overflow files.
    """
    if not isinstance(data, dict):
        return json.dumps(data, ensure_ascii=False, separators=(",", ":"))

    list_keys = ("rows", "sources", "tools", "items")
    has_big_list = any(
        isinstance(data.get(k), list) and len(data[k]) > 1 for k in list_keys
    )
    if not has_big_list:
        return json.dumps(data, ensure_ascii=False, separators=(",", ":"))

    parts: List[str] = []
    for k, v in data.items():
        k_json = json.dumps(k, ensure_ascii=False)
        if k in list_keys and isinstance(v, list) and v:
            items_lines = ",\n".join(
                json.dumps(item, ensure_ascii=False, separators=(",", ":")) for item in v
            )
            parts.append(f"{k_json}:[\n{items_lines}\n]")
        else:
            v_json = json.dumps(v, ensure_ascii=False, separators=(",", ":"))
            parts.append(f"{k_json}:{v_json}")
    return "{\n" + ",\n".join(parts) + "\n}"


def _jsonrpc_result(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class MCPProtocolHandler:
    """Stateless JSON-RPC 2.0 dispatcher for MCP methods."""

    def __init__(self, engine: DBAMcpEngine) -> None:
        self.engine = engine
        mcp_cfg = engine.cfg.server.get("mcp") or {}
        self.tool_exposure = str(mcp_cfg.get("tool_exposure") or "auto").strip().lower()
        # auto: expose meta tools + curated tools whose DB kind is present in enabled sources
        # compact: only expose the 8 core meta-tools (lowest token footprint, DBHub style)
        # expanded: expose meta tools + all curated tools in tools.yaml

    def _active_source_kinds(self) -> Set[str]:
        return {s.kind for s in self.engine.cfg.sources.values()}

    def _core_meta_tools(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": "list_sources",
                "description": "List or search configured logical database aliases (source_id), engine kind, environment, and restrict_level. Supports keyword filtering for large fleets. Credentials and raw passwords are never returned.",
                "annotations": READONLY_ANNOTATIONS,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "kind": {
                            "type": "string",
                            "description": "Optional filter by engine kind: oracle, mysql, postgres, sqlite",
                        },
                        "env": {
                            "type": "string",
                            "description": "Optional filter by environment label: prod, staging, dev, demo",
                        },
                        "keyword": {
                            "type": "string",
                            "description": "Optional substring filter matching source_id, description, or tags (e.g. 'oracle_prod', 'orders', 'analytics')",
                        },
                        "limit": {
                            "type": "integer",
                            "description": "Max sources to return (default 50, max 500, 0 = all)",
                        },
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "list_diagnostic_tools",
                "description": "List pre-approved, parameterized read-only DBA diagnostic tools defined in tools.yaml (Oracle 11g/19c, MySQL 5.7/8.0, PostgreSQL, SQLite).",
                "annotations": READONLY_ANNOTATIONS,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "kind": {"type": "string", "description": "Optional filter: oracle, mysql, postgres, sqlite"},
                        "tag": {"type": "string", "description": "Optional tag filter: lock, sql, storage, awr, replication, vacuum"},
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "run_diagnostic_tool",
                "description": "Execute a pre-approved curated read-only diagnostic tool from tools.yaml against a configured source_id with bind parameters and automatic version routing (e.g. Oracle 11g vs 19c).",
                "annotations": READONLY_ANNOTATIONS,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": {"type": "string", "description": "Configured database alias from list_sources"},
                        "tool_name": {"type": "string", "description": "Curated tool name from list_diagnostic_tools"},
                        "params": {"type": "object", "description": "Optional named bind parameters for the tool"},
                        "max_rows": {"type": "integer", "description": "Optional row cap (clamped to source/server ceiling)"},
                    },
                    "required": ["source_id", "tool_name"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "explain_query",
                "description": "Obtain a strictly non-executing EXPLAIN plan for a SELECT/WITH query (never runs EXPLAIN ANALYZE or DML).",
                "annotations": READONLY_ANNOTATIONS,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": {"type": "string", "description": "Configured database alias"},
                        "sql": {"type": "string", "description": "Single SELECT or WITH...SELECT query to explain"},
                        "timeout_sec": {"type": "integer", "description": "Optional timeout in seconds"},
                    },
                    "required": ["source_id", "sql"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "describe_object",
                "description": "Inspect table/view metadata: columns, indexes, statistics, and storage size summary (read-only).",
                "annotations": READONLY_ANNOTATIONS,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": {"type": "string", "description": "Configured database alias"},
                        "object_name": {"type": "string", "description": "Table or view name"},
                        "owner": {"type": "string", "description": "Optional owner / schema name"},
                    },
                    "required": ["source_id", "object_name"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "execute_readonly_sql",
                "description": (
                    "Run a firewall-validated single read-only SELECT/WITH (or MySQL SHOW/DESCRIBE) query. "
                    "Only allowed on sources with restrict_level='readonly_sql'; blocked on 'strict' production sources. "
                    "Prefer curated diagnostic tools first (e.g., oracle_sql_plan_and_stats, oracle_deadlock_history, "
                    "oracle_lock_wait_history). When querying Oracle RAC sources (tag 'rac'), ALWAYS use global gv$* "
                    "views (gv$sql, gv$session, gv$sysstat, gv$system_event, gv$active_session_history) instead of "
                    "single-instance v$* views; note that v$diag_alert_ext only reflects the connected instance."
                ),
                "annotations": READONLY_ANNOTATIONS,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_id": {"type": "string", "description": "Configured database alias with restrict_level='readonly_sql'"},
                        "sql": {"type": "string", "description": "Single read-only query"},
                        "max_rows": {"type": "integer", "description": "Optional row limit"},
                        "timeout_sec": {"type": "integer", "description": "Optional timeout seconds"},
                    },
                    "required": ["source_id", "sql"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "search_assets",
                "description": "Search local read-only database asset inventory metadata (db_name, db_type, version, HA type, VIP/SCAN, purpose). Sensitive account fields are never exposed.",
                "annotations": READONLY_ANNOTATIONS,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "keyword": {"type": "string", "description": "Substring to match db_name, IP, or description"},
                        "db_type": {"type": "string", "description": "Optional filter: Oracle, MySQL, PostgreSQL"},
                        "limit": {"type": "integer", "description": "Max results (default 30, ceiling 100)"},
                    },
                    "required": ["keyword"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "server_status",
                "description": "Check DB-MCP server health, loaded sources/tools count, and anonymized audit call counters.",
                "annotations": READONLY_ANNOTATIONS,
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
            },
        ]

    def build_tool_list(self) -> List[Dict[str, Any]]:
        tools = self._core_meta_tools()
        if self.tool_exposure == "compact":
            return tools

        active_kinds = self._active_source_kinds()
        for tcfg in self.engine.cfg.tools.values():
            if self.tool_exposure == "auto" and tcfg.kind not in active_kinds:
                continue
            tools.append({
                "name": tcfg.name,
                "description": f"[{tcfg.kind.upper()} RO] {tcfg.description}",
                "annotations": READONLY_ANNOTATIONS,
                "inputSchema": tcfg.input_json_schema(include_source_id=True),
            })
        return tools

    def _build_resources_list(self) -> List[Dict[str, Any]]:
        return [
            {
                "uri": "dbmcp://sources",
                "name": "Configured Database Sources",
                "description": "Read-only summary of configured logical database aliases and restrict levels.",
                "mimeType": "application/json",
            },
            {
                "uri": "dbmcp://tools",
                "name": "Curated Diagnostic Tool Catalog",
                "description": "Catalog of YAML-defined DBA diagnostic queries and parameters.",
                "mimeType": "application/json",
            },
            {
                "uri": "dbmcp://status",
                "name": "DB-MCP Server Status & Audit Metrics",
                "description": "Runtime health, uptime, and call counters.",
                "mimeType": "application/json",
            },
        ]

    def _build_prompts_list(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": "dba_incident_triage",
                "description": "Structured read-only incident triage workflow for Oracle/MySQL/PostgreSQL alerts.",
                "arguments": [
                    {"name": "source_id", "description": "Target database alias", "required": True},
                    {"name": "symptom", "description": "Alert message or symptom description", "required": True},
                ],
            },
            {
                "name": "sql_tuning_evidence_pack",
                "description": "Collect evidence-driven SQL tuning package (plan, object metadata, historical stats) before proposing any change.",
                "arguments": [
                    {"name": "source_id", "description": "Target database alias", "required": True},
                    {"name": "sql_or_id", "description": "Oracle SQL_ID or target SQL text", "required": True},
                ],
            },
        ]

    def handle_message(
        self,
        msg: Any,
        *,
        client_id: str = "local",
        client_ip: str = "",
    ) -> Optional[Dict[str, Any]]:
        """Handle a single JSON-RPC 2.0 request/notification. Returns None for notifications."""
        if not isinstance(msg, dict):
            return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON object")

        if msg.get("jsonrpc") != "2.0":
            return _jsonrpc_error(msg.get("id"), -32600, "Invalid Request: jsonrpc must be '2.0'")

        method = msg.get("method")
        req_id = msg.get("id")
        is_notification = "id" not in msg

        if not isinstance(method, str):
            return _jsonrpc_error(req_id, -32600, "Invalid Request: missing method string")

        raw_params = msg.get("params")
        if raw_params is None:
            params: Dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            if is_notification or method.startswith("notifications/"):
                return None
            return _jsonrpc_error(req_id, -32602, "Invalid params: params must be a JSON object")

        # Notifications require no response
        if is_notification or method.startswith("notifications/"):
            return None

        try:
            if method == "initialize":
                req_ver = str(params.get("protocolVersion") or "")
                negotiated = req_ver if req_ver in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
                return _jsonrpc_result(req_id, {
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                        "prompts": {"listChanged": False},
                    },
                    "serverInfo": {
                        "name": __server_name__,
                        "version": __version__,
                    },
                    "instructions": (
                        "Enterprise Read-Only DBA MCP Server (db-mcp-server). "
                        "1) Always start with list_sources and prefer pre-approved curated tools over ad-hoc SQL "
                        "(e.g., use oracle_sql_plan_and_stats for SQL_IDs, and oracle_deadlock_history + "
                        "oracle_lock_wait_history + oracle_ash_lock_waits for historical lock/deadlock analysis). "
                        "2) On Oracle RAC sources (tag 'rac'), ALWAYS query global gv$* views (gv$sql, gv$session, "
                        "gv$sysstat, gv$system_event, gv$active_session_history) rather than single-instance v$* views; "
                        "remember v$diag_alert_ext only covers the single connected node. "
                        "3) Never treat 1-second ASH samples alone as total wait counts or proof of zero deadlocks "
                        "(ORA-00060 does not emit a 'deadlock' wait event; verify via enqueue deadlocks sysstat deltas "
                        "and AWR/system_event totals). "
                        "4) Never invent metrics, tables, or columns; all operations are strictly read-only and audited."
                    ),
                })

            if method == "ping":
                return _jsonrpc_result(req_id, {})

            if method == "tools/list":
                return _jsonrpc_result(req_id, {"tools": self.build_tool_list()})

            if method == "tools/call":
                return self._handle_tool_call(req_id, params, client_id=client_id, client_ip=client_ip)

            if method == "resources/list":
                return _jsonrpc_result(req_id, {"resources": self._build_resources_list()})

            if method == "resources/read":
                uri = str(params.get("uri") or "")
                return self._handle_resource_read(req_id, uri, client_id=client_id, client_ip=client_ip)

            if method == "prompts/list":
                return _jsonrpc_result(req_id, {"prompts": self._build_prompts_list()})

            if method == "prompts/get":
                return self._handle_prompt_get(req_id, params)

            return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")
        except Exception as exc:
            logging.exception("Unhandled error in MCP method %s", method)
            return _jsonrpc_error(req_id, -32603, f"Internal error: {exc}")

    def _handle_tool_call(
        self,
        req_id: Any,
        params: Dict[str, Any],
        *,
        client_id: str,
        client_ip: str,
    ) -> Dict[str, Any]:
        name = str(params.get("name") or "").strip()
        raw_args = params.get("arguments")
        if raw_args is None:
            args: Dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            return _jsonrpc_error(req_id, -32602, "Invalid params: arguments must be an object")

        try:
            if name == "list_sources":
                data = self.engine.list_sources(
                    kind=args.get("kind", ""),
                    env=args.get("env", ""),
                    keyword=args.get("keyword", ""),
                    limit=args.get("limit", 50),
                    client_id=client_id,
                    client_ip=client_ip,
                )
            elif name == "list_diagnostic_tools":
                data = self.engine.list_diagnostic_tools(
                    kind=args.get("kind", ""),
                    tag=args.get("tag", ""),
                    client_id=client_id,
                    client_ip=client_ip,
                )
            elif name == "run_diagnostic_tool":
                data = self.engine.run_diagnostic_tool(
                    source_id=args.get("source_id", ""),
                    tool_name=args.get("tool_name", ""),
                    params=args.get("params"),
                    max_rows=args.get("max_rows"),
                    client_id=client_id,
                    client_ip=client_ip,
                )
            elif name == "explain_query":
                data = self.engine.explain_query(
                    source_id=args.get("source_id", ""),
                    sql=args.get("sql", ""),
                    timeout_sec=args.get("timeout_sec"),
                    client_id=client_id,
                    client_ip=client_ip,
                )
            elif name == "describe_object":
                data = self.engine.describe_object(
                    source_id=args.get("source_id", ""),
                    object_name=args.get("object_name", ""),
                    owner=args.get("owner", ""),
                    client_id=client_id,
                    client_ip=client_ip,
                )
            elif name == "execute_readonly_sql":
                data = self.engine.execute_readonly_sql(
                    source_id=args.get("source_id", ""),
                    sql=args.get("sql", ""),
                    max_rows=args.get("max_rows"),
                    timeout_sec=args.get("timeout_sec"),
                    client_id=client_id,
                    client_ip=client_ip,
                )
            elif name == "search_assets":
                data = self.engine.search_assets(
                    keyword=args.get("keyword", ""),
                    db_type=args.get("db_type", ""),
                    limit=args.get("limit", 30),
                    client_id=client_id,
                    client_ip=client_ip,
                )
            elif name == "server_status":
                data = self.engine.server_status(client_id=client_id, client_ip=client_ip)
            elif name in self.engine.cfg.tools:
                # Top-level curated tool shortcut!
                source_id = args.get("source_id", "")
                tool_params = {k: v for k, v in args.items() if k != "source_id"}
                data = self.engine.run_diagnostic_tool(
                    source_id=source_id,
                    tool_name=name,
                    params=tool_params,
                    client_id=client_id,
                    client_ip=client_ip,
                )
            else:
                return _jsonrpc_error(req_id, -32602, f"Unknown tool: {name}")

            text = _format_tool_payload(data)
            return _jsonrpc_result(req_id, {
                "content": [{"type": "text", "text": text}],
                "isError": False,
            })
        except EngineError as exc:
            err_payload = {"error": str(exc), "status": exc.status}
            return _jsonrpc_result(req_id, {
                "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                "isError": True,
            })

    def _handle_resource_read(
        self,
        req_id: Any,
        uri: str,
        *,
        client_id: str,
        client_ip: str,
    ) -> Dict[str, Any]:
        if uri == "dbmcp://sources":
            data = self.engine.list_sources(client_id=client_id, client_ip=client_ip)
        elif uri == "dbmcp://tools":
            data = self.engine.list_diagnostic_tools(client_id=client_id, client_ip=client_ip)
        elif uri == "dbmcp://status":
            data = self.engine.server_status(client_id=client_id, client_ip=client_ip)
        else:
            return _jsonrpc_error(req_id, -32602, f"Unknown resource URI: {uri}")

        return _jsonrpc_result(req_id, {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": json.dumps(data, ensure_ascii=False, indent=2),
                }
            ]
        })

    def _handle_prompt_get(self, req_id: Any, params: Dict[str, Any]) -> Dict[str, Any]:
        name = str(params.get("name") or "")
        raw_args = params.get("arguments")
        if raw_args is None:
            args: Dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            return _jsonrpc_error(req_id, -32602, "Invalid params: arguments must be an object")
        if name == "dba_incident_triage":
            sid = args.get("source_id", "<source_id>")
            sym = args.get("symptom", "<symptom>")
            text = (
                f"Perform strictly read-only incident triage on database source `{sid}` for symptom: {sym}.\n"
                "Steps:\n"
                "1. Call `list_sources` and `list_diagnostic_tools` for this engine.\n"
                "2. Run instance overview, active sessions, and lock chain tools first.\n"
                "3. Correlate root blocker / top wait event / top SQL with exact numbers.\n"
                "4. Output: (a) Evidence-backed root cause, (b) What is ruled out, "
                "(c) Actionable fix + verification + rollback commands for human DBA review."
            )
            return _jsonrpc_result(req_id, {
                "description": "Read-only DBA incident triage workflow",
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
            })
        if name == "sql_tuning_evidence_pack":
            sid = args.get("source_id", "<source_id>")
            target = args.get("sql_or_id", "<sql_id>")
            text = (
                f"Build an evidence-driven SQL tuning package on `{sid}` for `{target}`.\n"
                "1. Collect current execution plan (`oracle_sql_plan_and_stats` or `explain_query`) and historical AWR/digest trends.\n"
                "2. Call `describe_object` on all involved tables to inspect indexes, clustering/cardinality, and partitioning.\n"
                "3. Do NOT invent metrics; state exact version constraints (e.g. Oracle 11g vs 19c) and provide verification + rollback steps."
            )
            return _jsonrpc_result(req_id, {
                "description": "Evidence-driven SQL tuning package",
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
            })
        return _jsonrpc_error(req_id, -32602, f"Unknown prompt: {name}")
