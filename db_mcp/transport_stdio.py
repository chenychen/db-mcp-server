# -*- coding: utf-8 -*-
"""Stdio JSON-RPC 2.0 MCP Transport (for local Antigravity / Claude Desktop / Cursor / VS Code)."""

from __future__ import annotations

import json
import logging
import sys

from .mcp_protocol import MCPProtocolHandler


def run_stdio_server(handler: MCPProtocolHandler) -> None:
    """Read newline-delimited JSON-RPC 2.0 messages from stdin and write responses to stdout.

    All logging MUST go to stderr so stdout stays pure JSON-RPC framing.
    """
    for stream in (sys.stdin, sys.stdout):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception as exc:
                logging.warning("Failed to reconfigure stdio stream encoding to UTF-8: %s", exc)

    logging.info("DB-MCP stdio transport ready (waiting on stdin)...")
    stdin = sys.stdin
    stdout = sys.stdout

    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            stdout.flush()
            continue

        if isinstance(payload, list):
            responses = []
            for item in payload:
                r = handler.handle_message(item, client_id="stdio", client_ip="127.0.0.1")
                if r is not None:
                    responses.append(r)
            if responses:
                stdout.write(json.dumps(responses, ensure_ascii=False) + "\n")
                stdout.flush()
        else:
            r = handler.handle_message(payload, client_id="stdio", client_ip="127.0.0.1")
            if r is not None:
                stdout.write(json.dumps(r, ensure_ascii=False) + "\n")
                stdout.flush()
