# Contributing to db-mcp-server

Thank you for considering contributing to `db-mcp-server`! Contributions that improve cross-version DBA diagnostics, SQL firewall coverage, transport reliability, or documentation are welcome.

## Development Setup

```bash
git clone https://github.com/chenychen/db-mcp-server.git
cd db-mcp-server
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install PyYAML sqlparse
```

No external database server is required to run the full test suite (it uses the built-in SQLite fixture plus live HTTP/SSE/Stdio integration tests).

## Running Checks Before Opening a PR

```bash
PYTHONUTF8=1 python server.py --init-demo-db
PYTHONUTF8=1 python server.py --check-config
PYTHONUTF8=1 python tests/run_tests.py
```

All tests must pass, and every curated SQL query (including `statement_11g`, `statement_57`, `statement_84` variants) must pass `SqlGuard` validation.

## Adding a Curated Diagnostic Tool (`config/tools.yaml`)

1. Ensure the query is **100% read-only** and uses **named bind parameters only** (`:param` for Oracle/SQLite, `%(param)s` for MySQL/PostgreSQL).
2. For Oracle tools, prefer RAC-aware **`gv$*`** views over single-instance `v$*` views, and include `statement_11g` whenever using 12c+ syntax such as `FETCH FIRST :limit ROWS ONLY`.
3. For MySQL tools, include `statement_57` or `statement_84` if system views or `SHOW` syntax differ across 5.7 / 8.0 / 8.4 LTS.
4. Update the expected curated tool count assertion in `tests/test_sql_guard.py` and `tests/test_agent_clients_e2e.py`, and document the new tool in `README.md` and `README.zh-CN.md`.

## Hygiene Rules

- Never commit real credentials, tokens, internal hostnames, or RFC1918 production IPs (`10.x`, `172.16-31.x`, `192.168.x`); use RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) in examples and tests.
- Keep `README.md` (English) and `README.zh-CN.md` (Simplified Chinese) synchronized when changing public behavior.
