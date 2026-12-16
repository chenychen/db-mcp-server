# Security Policy

## Defense-in-Depth Security Model

`db-mcp-server` is designed strictly for **read-only database diagnostics and observability**. It enforces read-only boundaries in code and at the database engine layer rather than relying on LLM prompts:

1. **Transport & Network Hardening**: MCP `2025-06-18` `Origin` validation (DNS rebinding defense), optional CIDR IP allowlist, explicit `trusted_proxies` header verification, and automatic Bearer / `X-MCP-Token` enforcement on non-loopback binds.
2. **Restrict-Level Isolation**: Production sources default to `restrict_level: strict`, blocking ad-hoc SQL completely and allowing only pre-approved parameterized YAML tools, non-executing `EXPLAIN`, and object metadata inspection.
3. **Read-Only SQL Firewall (`SqlGuard`)**: Single-statement enforcement, lexical obfuscation detection (`/*!...*/`, nested `/* /*`, PostgreSQL `$$`, Oracle `q'[...]'`), strict verb allowlist, 57+ forbidden DDL/DML/DCL/admin keywords, dangerous package/function denylist, and sensitive auth catalog blocking (`mysql.user`, `sys.user$`, `pg_authid`, plus user-configured tables/prefixes).
4. **Database-Layer Read-Only Transactions & Timeouts**: `SET TRANSACTION READ ONLY` + call/statement timeouts across Oracle, MySQL, PostgreSQL, and SQLite (`?mode=ro` + `PRAGMA query_only=ON`).
5. **Result Redaction & Caps**: Bounded row fetching (`<= 1000`), cell truncation, and automatic `<REDACTED>` masking for credential-like columns and secret patterns.
6. **Dual Audit Trail**: Structured JSONL server audit logs (`logs/audit.jsonl`, storing SQL hashes and redacted parameters) plus database-side session tagging.

## Best Practices for Operators

- Always create dedicated **least-privilege read-only database accounts** (never connect with `SYS`, `SYSTEM`, `root`, or `postgres` superuser).
- Keep real production inventories in gitignored `config/sources.local.yaml` or an external `DB_MCP_SOURCES_FILE`.
- Never paste real database passwords, connection strings, tokens, or internal production IPs into GitHub Issues or Pull Requests.

## Reporting a Vulnerability

If you discover a SQL firewall bypass, authentication flaw, or credential leak:

- **Do not** open a public GitHub Issue with exploit details.
- Report privately via GitHub **Security Advisories** (*Security -> Advisories -> Report a vulnerability*) on this repository.
- Include the engine dialect, minimal reproduction payload, and expected vs. actual behavior. We aim to acknowledge reports within 48 hours.
