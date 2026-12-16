# Changelog

All notable changes to `db-mcp-server` are documented in this file.

## [1.0.0] - 2026-12-16

### Added
- **Multi-Engine Read-Only MCP Server**: Native adapters for Oracle (11.2.0.4 / 12c / 19c RAC thick & thin modes), MySQL (5.7 / 8.0 / 8.4 LTS), PostgreSQL (14-17, `psycopg3` & `psycopg2`), and SQLite (zero-dependency demo & CI).
- **Three MCP Transports (Zero Heavy Frameworks)**:
  - Streamable HTTP (`POST/GET/DELETE /mcp`, MCP `2025-06-18` & `2025-03-26`, chunked transfer & SSE response support)
  - Legacy HTTP+SSE (`GET /sse` + `POST /messages`, MCP `2024-11-05`)
  - Stdio (`--transport stdio` with forced UTF-8 and pure `stderr` logging)
- **6-Layer Read-Only Security Defense**: Origin DNS-rebinding checks, `trusted_proxies`, CIDR IP allowlist, auto Bearer/`X-MCP-Token` auth, `strict` vs `readonly_sql` restrict levels, `SqlGuard` lexical + AST firewall, engine-level `READ ONLY` transactions & timeouts, automatic secret redaction, and rotating JSONL + DB-side dual audit trail.
- **28 Curated Declarative YAML Diagnostic Tools**:
  - 14 Oracle RAC-aware tools including `oracle_deadlock_history` (AWR + live `gv$sysstat` deltas), `oracle_lock_wait_history` (AWR + live `gv$system_event` deltas), and `oracle_ash_lock_waits` (ASH lock/concurrency waits with `time_waited_ms` and blocker details)
  - 7 MySQL tools (5.7 / 8.0 / 8.4 auto version routing)
  - 6 PostgreSQL tools (14-17)
  - 1 SQLite demo tool
- **Client-Friendly Compact Multi-Line JSON Output**: Places each record of `rows`/`sources`/`tools`/`items` on its own line (valid JSON, minimal tokens) to prevent single-line compaction/truncation in strict MCP clients.
- **Local Override & Fleet Sync**: Automatic loading of gitignored `config/sources.local.yaml` (and `DB_MCP_SOURCES_FILE`) plus generic `scripts/sync_sources.py` for importing Oracle `tnsnames.ora` and CMDB JSON inventories with zero plaintext passwords.
