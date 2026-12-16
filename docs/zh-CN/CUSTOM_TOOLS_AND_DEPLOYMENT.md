# 自定义 YAML 工具、生产部署与客户端接入指南

[English](../en/CUSTOM_TOOLS_AND_DEPLOYMENT.md) | [简体中文](./CUSTOM_TOOLS_AND_DEPLOYMENT.md)

## 1. 零代码新增自定义诊断工具（`config/tools.yaml`）

无需修改任何 Python 源码，在 `config/tools.yaml` 的 `tools:` 下直接追加声明式定义即可：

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

新增后执行校验与防火墙自检：

```bash
PYTHONUTF8=1 python server.py --check-config
PYTHONUTF8=1 python tests/run_tests.py
```

## 2. 私有数据源安全管理

- 保持仓库内 `config/sources.yaml` 干净（仅保留 `demo_sqlite`）。
- 真实生产/测试实例请写入已被 `.gitignore` 忽略的 **`config/sources.local.yaml`**（启动时自动合并），或通过环境变量 `DB_MCP_SOURCES_FILE=/secure/path/sources.yaml` 指定。
- 若有内部 CMDB / 密码表需要额外禁用，直接在 `config/server.yaml` 的 `security.denied_tables` 与 `security.denied_table_prefixes` 中追加。
- 支持从 `tnsnames.ora` 和/或 CMDB JSON 批量生成零明文密码的 `config/sources.local.yaml`：
  ```bash
  python scripts/sync_sources.py \
    --tnsnames /opt/oracle/network/admin/tnsnames.ora \
    --inventory-json /path/to/inventory.json
  ```

## 3. 生产环境部署

### Docker Compose
```bash
cp .env.example .env && chmod 600 .env
cp config/sources.example.yaml config/sources.local.yaml
docker compose up -d --build
curl -fsS http://127.0.0.1:8095/healthz
```

### Linux `systemd` + Nginx HTTPS/SSE 反向代理
```bash
sudo mkdir -p /opt/db-mcp && sudo cp -r . /opt/db-mcp
sudo cp deploy/db-mcp.service /etc/systemd/system/db-mcp.service
sudo systemctl daemon-reload && sudo systemctl enable --now db-mcp
```
若前置 Nginx（参考 `deploy/nginx_db_mcp.conf`），请在 `config/server.yaml` 配置 `auth.trusted_proxies: ["127.0.0.1/32"]` 以及明确的 `http.allowed_origins`，确保审计记录真实客户端 IP 且 `Origin` 防护生效。

### Windows Server（PowerShell / NSSM / 计划任务）
```powershell
Copy-Item .env.example .env
Copy-Item config\sources.example.yaml config\sources.local.yaml
# 前台测试启动：
.\deploy\start_windows.ps1 -BindHost 0.0.0.0 -Port 8095
# 管理员 PowerShell 注册开机常驻服务并放行端口：
.\deploy\install_windows_service.ps1 -OpenFirewall
```

### 完全离线内网打包
在与目标系统/Python ABI 一致的联网构建机运行：
```bash
bash deploy/offline_pack.sh
```
将产出的压缩包与 `SHA256SUMS` 拷入离线网段，通过 `pip install --no-index --find-links wheelhouse -r requirements.txt` 完成安装。

## 4. 使用 `curl` 快速验收接口

```bash
# 免鉴权健康检查
curl -fsS http://192.0.2.10:8095/healthz

# 鉴权调用 MCP 工具
curl -fsS -X POST http://192.0.2.10:8095/mcp \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_DB_MCP_TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_sources","arguments":{}}}'

# 查看鉴权指标统计
curl -fsS -H "Authorization: Bearer YOUR_DB_MCP_TOKEN" http://192.0.2.10:8095/metrics
```
