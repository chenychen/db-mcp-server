# Architecture & 6-Layer Read-Only Security Whitepaper

[English](./ARCHITECTURE_AND_SECURITY.md) | [简体中文](../zh-CN/ARCHITECTURE_AND_SECURITY.md)

## 1. Request Lifecycle

```mermaid
sequenceDiagram
    autonumber
    participant Agent as AI Agent / MCP Client
    participant HTTP as Transport (HTTP/SSE/Stdio)
    participant Auth as AuthPolicy (L1)
    participant Proto as MCPProtocolHandler
    participant Engine as DBAMcpEngine (L2)
    participant Guard as SqlGuard (L3)
    participant Adapter as DB Adapter (L4)
    participant Audit as AuditLogger (L6)

    Agent->>HTTP: JSON-RPC 2.0 tools/call
    HTTP->>Auth: Validate Origin, Trusted Proxy, CIDR, Bearer/X-MCP-Token
    Auth-->>HTTP: Authenticated (client_id, client_ip)
    HTTP->>Proto: Dispatch tool call
    Proto->>Engine: Resolve source_id & restrict_level
    alt restrict_level == strict & ad-hoc SQL
        Engine-->>Agent: Blocked (use curated YAML tools only)
    end
    Engine->>Guard: Lexical + AST + Auth-Catalog Firewall Check
    Guard-->>Engine: Allowed
    Engine->>Adapter: SET TRANSACTION READ ONLY + Timeout + Bind Params
    Adapter-->>Engine: Bounded rows (fetchmany(max_rows+1)) + Redaction
    Engine->>Audit: Append JSONL (sql_hash, redacted params, duration)
    Engine-->>Proto: Compact multi-line JSON payload
    Proto-->>Agent: MCP tool response
```

## 2. Six Layers of Read-Only Defense

| Layer | Mechanism | What It Prevents |
| :--- | :--- | :--- |
| **L1: Network & Auth** | `Origin` allowlist, explicit `trusted_proxies`, CIDR `ip_allowlist`, constant-time Bearer / `X-MCP-Token` | DNS rebinding, spoofed `X-Forwarded-For`, unauthorized LAN access |
| **L2: Restrict Level & Governance** | `strict` (YAML tools only) vs `readonly_sql`; typed bind parameter validation (range, regex, enum); hard caps (`max_rows <= 1000`, `timeout_sec <= 120s`) | Unbounded full-table dumps, ad-hoc SQL on critical prod DBs, prompt-injected extra params |
| **L3: `SqlGuard` Firewall** | Single-statement check; obfuscation scanner (`/*!...*/`, nested `/* /*`, PG `$$`, Oracle `q'[...]'`); strict leading verb allowlist; 57+ forbidden keywords; locking-read & privileged-package denylist; double-quoted identifier & Oracle `$` fragment reassembly | Stacked queries, comment smuggling, `FOR UPDATE`, `UTL_HTTP`/`PG_TERMINATE_BACKEND`/`LOAD_FILE`, querying `mysql.user`/`sys.user$`/`pg_authid` |
| **L4: Engine Read-Only Layer** | Oracle `SET TRANSACTION READ ONLY` + `call_timeout` + `rollback()`; MySQL `SET SESSION TRANSACTION READ ONLY` + `MAX_EXECUTION_TIME`; PG `default_transaction_read_only=on` + `statement_timeout`; SQLite `?mode=ro` + `PRAGMA query_only=ON` | Side-effecting functions, long-running runaway queries, accidental DML |
| **L5: Redaction & Output Safety** | `fetchmany(max_rows + 1)`, bounded Oracle LOB reads, `max_cell_chars` truncation, column-name & value-pattern `<REDACTED>` masking, compact multi-line JSON | OOM crashes, accidental secret/token leakage in result rows, single-line client compaction |
| **L6: Dual Audit Trail** | Thread-safe rotating `logs/audit.jsonl` (50 MB x 10 files) + DB-side session tagging (`DBMS_APPLICATION_INFO`, SQL comments, PG `application_name`) | Unattributed queries during security reviews or incident forensics |

## 3. Cross-Version & RAC Awareness

- **Oracle RAC (`gv$*` discipline)**: All built-in Oracle tools query cluster-wide `gv$*` views (`gv$instance`, `gv$session`, `gv$sql`, `gv$sysstat`, `gv$system_event`, `gv$active_session_history`). MCP `initialize.instructions` and `execute_readonly_sql` explicitly instruct agents to avoid single-instance `v$*` views on RAC targets.
- **Oracle 11g vs 12c/19c**: Tools using `FETCH FIRST :limit ROWS ONLY` automatically route to `statement_11g` (`ROWNUM <= :limit`) when the connected database version is `< 12.1`.
- **MySQL 5.7 vs 8.0 vs 8.4 LTS**: `mysql_innodb_lock_waits` routes between `information_schema.innodb_lock_waits` (5.7) and `performance_schema.data_lock_waits` (8.0+); `mysql_replication_status` automatically switches to `SHOW REPLICA STATUS` on MySQL 8.4+.
- **Historical Deadlock & Lock Verification**: `oracle_deadlock_history` merges AWR `dba_hist_sysstat` hourly deltas with live `gv$sysstat` (`enqueue deadlocks`), and `oracle_lock_wait_history` merges `dba_hist_system_event` with live `gv$system_event` so millisecond-level lock waits missed by 1-second ASH sampling are never overlooked.

## 4. Minimum Least-Privilege Read-Only Accounts

- **Oracle**: `CREATE SESSION`, `SELECT_CATALOG_ROLE` (or targeted `SELECT` grants on `GV_$*`, `DBA_HIST_*`, `DBA_TABLESPACES`, `DBA_DATA_FILES`, `DBA_FREE_SPACE`, `DBA_SEGMENTS`, `DBA_LOBS`, `DBA_INDEXES`, `DBA_OBJECTS`, `DBA_USERS`, `V_$ASM_DISKGROUP`), plus `SELECT` only on non-sensitive dictionary metadata. Never grant `DBA` or `SYSDBA`.
- **MySQL**: `USAGE`, `PROCESS`, `REPLICATION CLIENT`, `SELECT ON performance_schema.*`, `SELECT ON information_schema.*` (and `SHOW VIEW` where `EXPLAIN` is required). Never grant `SELECT ON mysql.user` or `SUPER`.
- **PostgreSQL**: Member of `pg_monitor` (or `pg_read_all_stats`), `USAGE` on target schemas as needed for `EXPLAIN`. Never grant `SUPERUSER` or `pg_read_server_files`.
