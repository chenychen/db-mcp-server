# Custom YAML Tools, Deployment & Client Setup Guide

[English](./CUSTOM_TOOLS_AND_DEPLOYMENT.md) | [简体中文](../zh-CN/CUSTOM_TOOLS_AND_DEPLOYMENT.md)

## 1. Adding a Custom Curated Tool (`config/tools.yaml`)

No Python changes are required. Append a declarative entry under `tools:` in `config/tools.yaml`:

```yaml
  oracle_temp_usage:
    kind: oracle
    description: "Top sessions consuming Oracle TEMP tablespace across RAC nodes."
    tags: ["oracle", "storage", "temp", "rac"]
    parameters:
      - name: limit
        type: integer
        description: "Top N sessions (default 20, max 100)"
        default: 20
        minimum: 1
        maximum: 100
    statement: |
      SELECT u.inst_id, s.sid, s.serial#, s.username, s.sql_id, u.tablespace,
             ROUND(SUM(u.blocks) * 8 / 1024, 1) AS temp_mb
      FROM gv$tempseg_usage u
      JOIN gv$session s
        ON u.inst_id = s.inst_id AND u.session_addr = s.saddr
      GROUP BY u.inst_id, s.sid, s.serial#, s.username, s.sql_id, u.tablespace
      ORDER BY temp_mb DESC
      FETCH FIRST :limit ROWS ONLY
    statement_11g: |
      SELECT * FROM (
        SELECT u.inst_id, s.sid, s.serial#, s.username, s.sql_id, u.tablespace,
               ROUND(SUM(u.blocks) * 8 / 1024, 1) AS temp_mb
        FROM gv$tempseg_usage u
        JOIN gv$session s
          ON u.inst_id = s.inst_id AND u.session_addr = s.saddr
        GROUP BY u.inst_id, s.sid, s.serial#, s.username, s.sql_id, u.tablespace
        ORDER BY temp_mb DESC
      ) WHERE ROWNUM <= :limit
```

Validate immediately with:

```bash
PYTHONUTF8=1 python server.py --check-config
PYTHONUTF8=1 python tests/run_tests.py
```

## 2. Managing Private Sources Safely

- Keep `config/sources.yaml` clean (only `demo_sqlite`).
- Store your real instances in **`config/sources.local.yaml`** (gitignored, automatically merged on startup) or set `DB_MCP_SOURCES_FILE=/secure/path/sources.yaml`.
- Use `config/server.yaml -> security.denied_tables` and `security.denied_table_prefixes` to block organization-specific CMDB or credential tables.
- Batch-import Oracle `tnsnames.ora` and/or CMDB JSON exports:
  ```bash
  python scripts/sync_sources.py \
    --tnsnames /opt/oracle/network/admin/tnsnames.ora \
    --inventory-json /path/to/inventory.json
  ```

## 3. Production Deployment

### Docker Compose
```bash
cp .env.example .env && chmod 600 .env
cp config/sources.example.yaml config/sources.local.yaml
docker compose up -d --build
curl -fsS http://127.0.0.1:8095/healthz
```

### Linux `systemd` + Nginx HTTPS/SSE Proxy
```bash
sudo mkdir -p /opt/db-mcp && sudo cp -r . /opt/db-mcp
sudo cp deploy/db-mcp.service /etc/systemd/system/db-mcp.service
sudo systemctl daemon-reload && sudo systemctl enable --now db-mcp
```
When deploying behind Nginx (`deploy/nginx_db_mcp.conf`), configure `auth.trusted_proxies: ["127.0.0.1/32"]` and explicit `http.allowed_origins` in `config/server.yaml` so real client IPs and CORS/Origin checks work accurately.

### Windows Server (PowerShell / NSSM / Task Scheduler)
```powershell
Copy-Item .env.example .env
Copy-Item config\sources.example.yaml config\sources.local.yaml
# Foreground test:
.\deploy\start_windows.ps1 -BindHost 0.0.0.0 -Port 8095
# Register persistent Windows service (Administrator PowerShell):
.\deploy\install_windows_service.ps1 -OpenFirewall
```

### Air-Gapped / Offline Packaging
On a connected build host matching the target OS/Python ABI:
```bash
bash deploy/offline_pack.sh
```
Transfer the generated tarball + `SHA256SUMS` into the offline network and install via `pip install --no-index --find-links wheelhouse -r requirements.txt`.

## 4. Verifying HTTP Endpoints via `curl`

```bash
# Unauthenticated liveness probe
curl -fsS http://192.0.2.10:8095/healthz

# Authenticated MCP initialize + tools/list
curl -fsS -X POST http://192.0.2.10:8095/mcp \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_DB_MCP_TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_sources","arguments":{}}}'

# Authenticated metrics
curl -fsS -H "Authorization: Bearer YOUR_DB_MCP_TOKEN" http://192.0.2.10:8095/metrics
```
