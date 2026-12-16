#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Enterprise Read-Only DBA MCP Server CLI Entrypoint.

Examples:
  # Local stdio (Antigravity / Claude Desktop / Cursor)
  python server.py --transport stdio

  # Internal server Streamable HTTP + Legacy SSE (auto-enables Bearer token on 0.0.0.0!)
  python server.py --transport http --host 0.0.0.0 --port 8095

  # Validate YAML configs without starting server
  python server.py --check-config
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from db_mcp import __server_name__, __version__
from db_mcp.audit import AuditLogger
from db_mcp.config_loader import load_app_config
from db_mcp.engine import DBAMcpEngine
from db_mcp.mcp_protocol import MCPProtocolHandler
from db_mcp.security import resolve_auth_policy
from db_mcp.transport_http import run_http_server
from db_mcp.transport_stdio import run_stdio_server


def _configure_logging(level_name: str) -> None:
    # Always log to stderr so stdio transport stdout remains pure JSON-RPC 2.0
    level = getattr(logging, (level_name or "INFO").upper(), logging.INFO)
    logging.basicConfig(
        stream=sys.stderr,
        level=level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="db-mcp-server",
        description="Enterprise Read-Only DBA MCP Server (Oracle / MySQL / PostgreSQL / SQLite)",
    )
    parser.add_argument(
        "--transport",
        choices=("http", "stdio"),
        default=os.environ.get("DB_MCP_TRANSPORT", "http"),
        help="Transport protocol: 'http' (Streamable HTTP + SSE) or 'stdio' (default: http)",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("DB_MCP_HOST", ""),
        help="HTTP bind host (default from config/server.yaml or 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("DB_MCP_PORT", "0") or "0"),
        help="HTTP bind port (default from config/server.yaml or 8095)",
    )
    parser.add_argument(
        "--config-dir",
        default=os.environ.get("DB_MCP_CONFIG_DIR", ""),
        help="Path to config directory containing server.yaml, sources.yaml, tools.yaml",
    )
    parser.add_argument(
        "--log-level",
        default=os.environ.get("DB_MCP_LOG_LEVEL", "INFO"),
        help="Logging level (DEBUG, INFO, WARNING, ERROR)",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate configuration and print loaded sources/tools summary, then exit",
    )
    parser.add_argument(
        "--init-demo-db",
        action="store_true",
        help="Create/refresh the local demo SQLite database (data/demo_dba.db) for zero-dependency testing",
    )
    args = parser.parse_args(argv)
    _configure_logging(args.log_level)

    base_dir = Path(__file__).resolve().parent
    config_dir = Path(args.config_dir).resolve() if args.config_dir else (base_dir / "config")

    if args.init_demo_db:
        _create_demo_sqlite_db(base_dir / "data" / "demo_dba.db")
        print(f"Demo SQLite DB initialized at {base_dir / 'data' / 'demo_dba.db'}")
        if not args.check_config:
            return 0

    app_cfg = load_app_config(base_dir=base_dir, config_dir=config_dir)

    if args.check_config:
        summary = {
            "server": __server_name__,
            "version": __version__,
            "config_dir": str(config_dir),
            "sources": [s.public_summary() for s in app_cfg.sources.values()],
            "curated_tools_count": len(app_cfg.tools),
            "curated_tools": sorted(app_cfg.tools.keys()),
        }
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0

    audit_cfg = app_cfg.server.get("audit") or {}
    log_rel = str(audit_cfg.get("log_path") or "logs/audit.jsonl")
    log_path = Path(log_rel) if Path(log_rel).is_absolute() else (base_dir / log_rel)
    audit = AuditLogger(log_path=log_path)

    engine = DBAMcpEngine(app_cfg=app_cfg, audit=audit)
    protocol_handler = MCPProtocolHandler(engine=engine)

    if args.transport == "stdio":
        run_stdio_server(protocol_handler)
        return 0

    srv_http = app_cfg.server.get("http") or {}
    host = args.host or str(srv_http.get("host") or "127.0.0.1")
    port = args.port or int(srv_http.get("port") or 8095)
    auth_policy = resolve_auth_policy(host=host, base_dir=base_dir, server_cfg=app_cfg.server)
    run_http_server(host=host, port=port, protocol_handler=protocol_handler, auth_policy=auth_policy)
    return 0


def _create_demo_sqlite_db(db_path: Path) -> None:
    import sqlite3

    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    cur.executescript(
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
    conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
