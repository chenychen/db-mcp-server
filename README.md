<div align="center">

# db-mcp-server

<!-- mcp-name: io.github.chenychen/db-mcp-server -->

**Enterprise Read-Only DBA Model Context Protocol (MCP) Server**

*Oracle (11g / 12c / 19c RAC) · MySQL (5.7 / 8.0 / 8.4 LTS) · PostgreSQL (14–17) · SQLite*

[![PyPI](https://img.shields.io/pypi/v/readonly-db-mcp-server.svg)](https://pypi.org/project/readonly-db-mcp-server/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)
[![MCP](https://img.shields.io/badge/MCP-2025--06--18%20%7C%202025--03--26%20%7C%202024--11--05-10B981.svg)](https://modelcontextprotocol.io/)
[![Read-Only](https://img.shields.io/badge/Security-6--Layer%20Read--Only%20Defense-DC2626.svg)](./SECURITY.md)
[![M8ven Score](https://m8ven.ai/badge/mcp/chenychen-db-mcp-server-wgfche?v=9a576bf465cab2b5283f7b299e37e7d4)](https://m8ven.ai/mcp/chenychen-db-mcp-server-wgfche?s=readme)
[![Glama Score](https://glama.ai/mcp/servers/chenychen/db-mcp-server/badges/score.svg)](https://glama.ai/mcp/servers/chenychen/db-mcp-server)
[![MCP Registry](https://img.shields.io/badge/MCP%20Registry-io.github.chenychen%2Fdb--mcp--server-10B981.svg)](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.chenychen/db-mcp-server)
[![DB MCP on mcprush](https://mcprush.com/badge/chenychen-db-mcp/score.svg)](https://mcprush.com/to/chenychen-db-mcp?ref=badge)

**English** | [简体中文](./README.zh-CN.md)

</div>

---

`db-mcp-server` is a lightweight, zero-heavy-framework, **strictly read-only** MCP server built for production database administration, incident triage, and SQL performance tuning.

Inspired by **Google MCP Toolbox for Databases (`genai-toolbox`)** declarative YAML tool orchestration and **Oracle SQLcl MCP** credential isolation & restrict-level governance, it lets AI agents (Claude Code, Cursor, Antigravity, Alma, Windsurf, Cline, Dify, etc.) safely inspect heterogeneous production databases **without ever exposing raw passwords or allowing destructive queries**.

---

## Why `db-mcp-server`?

| Capability | `db-mcp-server` | Typical Single-DB / Raw-SQL MCPs |
| :--- | :--- | :--- |
| **Multi-Engine + Legacy Support** | Oracle 11.2.0.4 / 12c / 19c RAC (Thick & Thin), MySQL 5.7 / 8.0 / 8.4, PostgreSQL 14–17, SQLite | Usually single engine or drops Oracle 11g / MySQL 5.7 |
| **Zero Heavy Dependencies** | Pure Python stdlib HTTP/SSE/Stdio MCP stack + `PyYAML` + `sqlparse` (air-gapped ready) | Heavy frameworks, Node/JVM runtimes, or online-only binaries |
| **Defense-in-Depth Security** | 6 hard layers (network/Origin + `strict` mode + AST/lexical SQL firewall + DB `READ ONLY` + redaction + dual audit) | Relies on LLM system prompts or thin regex checks |
| **Built-In DBA Playbook** | **28 curated, version-routed YAML tools** (RAC lock chains, AWR deadlock/lock deltas, ASH, XPLAN, InnoDB locks, PG bloat/slots) | Generic `run_sql` only, forcing LLMs to guess `v$` vs `gv$` views |
| **All 3 MCP Transports** | Streamable HTTP (`/mcp`), Legacy HTTP+SSE (`/sse`), and local Stdio (`--transport stdio`) | Single transport only |
| **Client-Friendly Output** | Compact multi-line JSON (valid JSON, minimal tokens, avoids single-line client truncation) | Massive indented JSON or single giant line that triggers client compaction |

---

## Architecture & 6-Layer Read-Only Defense

```mermaid
flowchart LR
    Client["AI Agent / MCP Client<br/>Claude Code · Cursor · Antigravity · Alma · Cline"]
    subgraph Server["db-mcp-server (Zero-Framework Python MCP Stack)"]
        L1["L1: Transport & Auth<br/>Streamable HTTP / SSE / Stdio<br/>Origin · CIDR · Trusted Proxies · Bearer"]
        L2["L2: Governance & Restrict Level<br/>strict (YAML tools only) vs readonly_sql<br/>Typed Bind Params · Hard Caps"]
        L3["L3: SqlGuard Firewall<br/>Single-Stmt · Obfuscation Scan<br/>Verb Allowlist · Auth Catalog Denylist"]
        L4["L4: Engine Read-Only Layer<br/>SET TRANSACTION READ ONLY<br/>Call Timeout · Auto Version Routing"]
        L5["L5: Redaction & Audit<br/>&lt;REDACTED&gt; · Bounded Fetch<br/>Rotating audit.jsonl + DB Tagging"]
    end
    DB[("Oracle 11g/19c RAC<br/>MySQL 5.7/8.0/8.4<br/>PostgreSQL 14-17<br/>SQLite Demo")]

    Client --> L1 --> L2 --> L3 --> L4 --> DB
    DB --> L5 --> Client
```

1. **L1 — Network & Protocol Hardening**: MCP `2025-06-18` `Origin` validation (DNS rebinding defense), explicit `auth.trusted_proxies` header verification, optional CIDR IP allowlist, automatic Bearer / `X-MCP-Token` enforcement on non-loopback binds (auto-persisted to `data/mcp_token.txt`), and SSE session TTL cleanup.
2. **L2 — Credential Isolation & Restrict Levels**: Credentials are lazily resolved from environment variables or a restricted-ACL JSON file and are never returned to the LLM. Production sources default to `restrict_level: strict` (blocks all ad-hoc SQL; permits only curated YAML tools, non-executing `EXPLAIN`, and `describe_object`).
3. **L3 — `SqlGuard` Lexical + AST Firewall**: Rejects stacked queries, MySQL `/*!...*/` executable comments, PostgreSQL nested `/* /*` and `$$` dollar-quoting, Oracle `q'[...]'`, 57+ DML/DDL/DCL/admin keywords, locking reads (`FOR UPDATE`/`SHARE`), privileged DB packages/functions, and sensitive auth catalogs (`mysql.user`, `sys.user$`, `pg_authid`, plus configurable custom tables/prefixes).
4. **L4 — Database-Engine Read-Only & Timeout Circuit Breakers**: Oracle `SET TRANSACTION READ ONLY` + `call_timeout` + `rollback()`; MySQL `SET SESSION TRANSACTION READ ONLY` + `MAX_EXECUTION_TIME`; PostgreSQL `default_transaction_read_only=on` + `statement_timeout`; SQLite `?mode=ro` + `PRAGMA query_only=ON`. `explain_query` never executes `EXPLAIN ANALYZE`.
5. **L5 — Bounded Fetch, Redaction & Compact Multi-Line JSON**: `fetchmany(max_rows + 1)` prevents OOM, bounded Oracle LOB reads, `max_cell_chars` truncation, automatic `<REDACTED>` masking of credential-like columns/values, and compact per-row multi-line JSON.
6. **L6 — Dual-Side Audit Trail**: Thread-safe rotating `logs/audit.jsonl` (records `sql_hash`, redacted params, client IP, duration, row count) paired with database-side session tagging (`DBMS_APPLICATION_INFO`, SQL comments, PG `application_name`).

---

## Installation & Quick Start

### Option 1: Install from PyPI (`pip`)

Published on PyPI as **`readonly-db-mcp-server`** (Official MCP Registry ID: `io.github.chenychen/db-mcp-server`):

```bash
# Core only (SQLite)
pip install readonly-db-mcp-server

# Or include the database engine drivers you need:
pip install "readonly-db-mcp-server[oracle]"    # + Oracle (python-oracledb)
pip install "readonly-db-mcp-server[mysql]"     # + MySQL (PyMySQL + cryptography for 8.0+)
pip install "readonly-db-mcp-server[postgres]"  # + PostgreSQL (psycopg3)
pip install "readonly-db-mcp-server[all]"       # + All engines (Oracle + MySQL + PostgreSQL)
```

Prepare a config directory containing [`config/server.yaml`](./config/server.yaml), [`config/tools.yaml`](./config/tools.yaml), and your `sources.local.yaml` (see [`config/sources.example.yaml`](./config/sources.example.yaml)), then validate and start via the installed `db-mcp-server` CLI:

```bash
db-mcp-server --config-dir /path/to/config --check-config
db-mcp-server --config-dir /path/to/config --transport stdio
# Or Streamable HTTP + Legacy SSE:
db-mcp-server --config-dir /path/to/config --transport http --host 127.0.0.1 --port 8095
```

### Option 2: Clone & Run the Built-In SQLite Demo (3 Minutes, Zero External DB)

```bash
git clone https://github.com/chenychen/db-mcp-server.git
cd db-mcp-server

python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# Install core + the database drivers you need:
pip install -e .                 # Core only (SQLite demo & tests)
# pip install -e ".[oracle]"     # + Oracle (python-oracledb)
# pip install -e ".[mysql]"      # + MySQL (PyMySQL + cryptography for 8.0+)
# pip install -e ".[postgres]"   # + PostgreSQL (psycopg3)
# pip install -e ".[all]"        # + All engines (Oracle + MySQL + PostgreSQL)

# Initialize the local SQLite demo fixture and verify config
PYTHONUTF8=1 python server.py --init-demo-db
PYTHONUTF8=1 python server.py --check-config
```

### Run the Full Automated Acceptance Suite

```bash
PYTHONUTF8=1 python tests/run_tests.py
```

Covers SQL firewall bypasses, all 28 curated YAML tools (including Oracle 11g & MySQL 5.7/8.4 variants), `strict` vs `readonly_sql` enforcement, secret redaction, Origin/CIDR/`trusted_proxies`, Streamable HTTP (`2025-06-18` & `2025-03-26`), Legacy SSE (`2024-11-05`), Stdio, and 8-thread concurrency.

### Connect Your Real Databases Safely

Keep your private database inventory **out of Git** by placing it in gitignored `config/sources.local.yaml` (automatically merged with `config/sources.yaml` at startup) or setting `DB_MCP_SOURCES_FILE`:

```bash
cp .env.example .env
cp config/sources.example.yaml config/sources.local.yaml
# Edit .env (read-only credentials) and config/sources.local.yaml (your instances)
```

> For step-by-step **Python driver installation, Oracle Instant Client (11g/19c Thick mode), and least-privilege read-only DDL scripts** for Oracle, MySQL, and PostgreSQL, see [Database Setup & Onboarding Guide](./docs/en/DATABASE_SETUP_GUIDE.md).

For large Oracle/MySQL/PostgreSQL fleets, generate `config/sources.local.yaml` directly from `tnsnames.ora` and/or a CMDB JSON export with zero plaintext passwords:

```bash
python scripts/sync_sources.py \
  --tnsnames /opt/oracle/network/admin/tnsnames.ora \
  --inventory-json /path/to/db_inventory.json
```

---

## Connecting MCP Clients

### Option A: Local Stdio (Claude Desktop / Antigravity / Alma / Cursor / Cline)

If installed from PyPI (`pip install readonly-db-mcp-server`):

```json
{
  "mcpServers": {
    "db-mcp-server": {
      "command": "db-mcp-server",
      "args": ["--transport", "stdio", "--config-dir", "/path/to/config"],
      "env": {
        "PYTHONUTF8": "1",
        "DB_MCP_LOG_LEVEL": "WARNING"
      }
    }
  }
}
```

Or if running directly from a cloned repository (uses `./config` automatically):

```json
{
  "mcpServers": {
    "db-mcp-server": {
      "command": "python",
      "args": ["/path/to/db-mcp-server/server.py", "--transport", "stdio"],
      "env": {
        "PYTHONUTF8": "1",
        "DB_MCP_LOG_LEVEL": "WARNING"
      }
    }
  }
}
```

### Option B: Shared Server via Streamable HTTP (Recommended for Teams)

Start the HTTP server (binding to `0.0.0.0` automatically enforces Bearer token authentication and persists a random token to `data/mcp_token.txt` if `DB_MCP_TOKEN` is unset):

```bash
python server.py --transport http --host 0.0.0.0 --port 8095
```

- **Claude Code**:
  ```bash
  claude mcp add --transport http db-mcp-server http://192.0.2.10:8095/mcp \
    --header "Authorization: Bearer YOUR_DB_MCP_TOKEN"
  ```
- **Antigravity / Cursor / Windsurf / Alma (Streamable HTTP)**:
  ```json
  {
    "mcpServers": {
      "db-mcp-server": {
        "serverUrl": "http://192.0.2.10:8095/mcp",
        "headers": {
          "Authorization": "Bearer YOUR_DB_MCP_TOKEN"
        }
      }
    }
  }
  ```
- **Legacy HTTP+SSE Clients (Dify / Cherry Studio / Older Cursor)**: Use endpoint `http://192.0.2.10:8095/sse` with the same `Authorization: Bearer <TOKEN>` (or `X-MCP-Token: <TOKEN>`) header.
- **Health & Ops Endpoints**: `GET /healthz` (unauthenticated liveness), `GET /metrics` (authenticated counters), `GET /api/audit/recent` (authenticated recent audit trail).

---

## Built-In Tools, Resources & Prompts

### 8 Core Meta-Tools
`list_sources` (supports `kind`, `env`, `keyword`, `limit` pagination) · `list_diagnostic_tools` · `run_diagnostic_tool` · `explain_query` · `describe_object` · `execute_readonly_sql` (blocked on `strict` sources) · `search_assets` · `server_status`

### 28 Curated Read-Only Diagnostic Tools (`config/tools.yaml`)

| Engine | Count | Curated Tools |
| :--- | :---: | :--- |
| **Oracle (11g / 12c / 19c RAC)** | **14** | `oracle_instance_overview`, `oracle_active_sessions` *(11g)*, `oracle_lock_chain`, **`oracle_deadlock_history`** *(AWR + live `gv$sysstat`)*, **`oracle_lock_wait_history`** *(AWR + live `gv$system_event`)*, **`oracle_ash_lock_waits`** *(11g)*, `oracle_tablespace_usage`, `oracle_top_sql_ash` *(11g)*, `oracle_sql_plan_and_stats`, `oracle_awr_sql_history`, `oracle_invalid_unusable_indexes`, `oracle_top_segments` *(11g + LOB map)*, `oracle_xplan_cursor`, `oracle_asm_diskgroups` |
| **MySQL (5.7 / 8.0 / 8.4 LTS)** | **7** | `mysql_server_overview`, `mysql_active_processlist`, `mysql_innodb_lock_waits` *(5.7/8.0)*, `mysql_replication_status` *(8.4 `SHOW REPLICA STATUS`)*, `mysql_long_running_transactions`, `mysql_top_digest_sql`, `mysql_table_sizes` |
| **PostgreSQL (14–17)** | **6** | `pg_server_overview`, `pg_active_and_locks`, `pg_top_sql_statements`, `pg_bloat_and_autovacuum`, `pg_stat_io_summary` *(PG 16+)*, `pg_replication_slots` |
| **SQLite (Demo / CI)** | **1** | `sqlite_demo_slow_queries` |

### Resources & Prompts
- **Resources**: `dbmcp://sources`, `dbmcp://tools`, `dbmcp://status`
- **Prompts**: `dba_incident_triage`, `sql_tuning_evidence_pack`

---

## Deployment Options

- **Docker Compose** (hardened non-root, read-only rootfs, `no-new-privileges`):
  ```bash
  cp .env.example .env
  cp config/sources.example.yaml config/sources.local.yaml
  docker compose up -d --build
  curl -fsS http://127.0.0.1:8095/healthz
  ```
- **Linux `systemd` + Nginx HTTPS/SSE Reverse Proxy**: Ready-to-use templates in [`deploy/db-mcp.service`](./deploy/db-mcp.service), [`deploy/start_linux.sh`](./deploy/start_linux.sh), and [`deploy/nginx_db_mcp.conf`](./deploy/nginx_db_mcp.conf).
- **Windows Server Service**: Startup and NSSM / Task Scheduler registration scripts in [`deploy/start_windows.ps1`](./deploy/start_windows.ps1) and [`deploy/install_windows_service.ps1`](./deploy/install_windows_service.ps1).
- **Air-Gapped / Offline Packaging**: Run `bash deploy/offline_pack.sh` on a build host to bundle wheels, optional Oracle Instant Client, and `SHA256SUMS`.

---

## Documentation

| Guide | English | 简体中文 |
| :--- | :---: | :---: |
| **Database Drivers, Instant Client & Read-Only Account Setup (Oracle / MySQL / PG)** | [docs/en/DATABASE_SETUP_GUIDE.md](./docs/en/DATABASE_SETUP_GUIDE.md) | [docs/zh-CN/DATABASE_SETUP_GUIDE.md](./docs/zh-CN/DATABASE_SETUP_GUIDE.md) |
| **Architecture & 6-Layer Security Whitepaper** | [docs/en/ARCHITECTURE_AND_SECURITY.md](./docs/en/ARCHITECTURE_AND_SECURITY.md) | [docs/zh-CN/ARCHITECTURE_AND_SECURITY.md](./docs/zh-CN/ARCHITECTURE_AND_SECURITY.md) |
| **Custom YAML Tools, Deployment & Client Setup** | [docs/en/CUSTOM_TOOLS_AND_DEPLOYMENT.md](./docs/en/CUSTOM_TOOLS_AND_DEPLOYMENT.md) | [docs/zh-CN/CUSTOM_TOOLS_AND_DEPLOYMENT.md](./docs/zh-CN/CUSTOM_TOOLS_AND_DEPLOYMENT.md) |
| **Security Policy & Vulnerability Disclosure** | [SECURITY.md](./SECURITY.md) | — |
| **Contributing Guide** | [CONTRIBUTING.md](./CONTRIBUTING.md) | — |

---

## License

Licensed under the [Apache License 2.0](./LICENSE).
