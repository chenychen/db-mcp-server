<div align="center">

# db-mcp-server

**企业级只读 DBA Model Context Protocol (MCP) 服务端**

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

[English](./README.md) | **简体中文**

</div>

---

`db-mcp-server` 是一个轻量、零重型框架依赖、**严格只读**的 DBA MCP 服务端，专为生产数据库故障排查、性能诊断与异构数据库可观测场景打造，同时支持联网环境与完全离线内网部署。

项目借鉴了 **Google MCP Toolbox for Databases (`genai-toolbox`)** 的声明式 YAML 工具编排理念，以及 **Oracle SQLcl MCP** 的凭据隔离与 `restrict_level` 分级治理模型，让各类 AI Agent（Claude Code、Cursor、Antigravity、Alma、Windsurf、Cline、Dify 等）能够安全诊断生产数据库——**绝不向模型暴露原始密码，也绝不依赖 Prompt 来阻止破坏性 SQL**。

---

## 为什么选择 `db-mcp-server`？

| 核心维度 | `db-mcp-server` | 常见单库 / 裸 SQL MCP |
| :--- | :--- | :--- |
| **多引擎与老版本兼容** | 原生覆盖 Oracle 11.2.0.4 / 12c / 19c RAC（厚/薄模式）、MySQL 5.7 / 8.0 / 8.4、PostgreSQL 14–17、SQLite | 多仅支持单一数据库，或直接放弃 Oracle 11g / MySQL 5.7 |
| **零重框架、离线友好** | 纯 Python 标准库实现完整 MCP 协议与 HTTP/SSE/Stdio，仅需 `PyYAML` + `sqlparse` | 依赖重型 Web 框架、Node/JVM 运行时或联网包管理器 |
| **6 层纵深只读防线** | 网络与 `Origin` 防护 + `strict` 分级门禁 + 词法/AST SQL 防火墙 + 引擎 `READ ONLY` + 自动脱敏 + 双侧审计 | 仅靠 Prompt 提醒或简单正则过滤 |
| **内置资深 DBA 诊断剧本** | **28 个声明式版本路由 YAML 工具**（RAC 锁链、AWR+实时死锁/锁等待增量、ASH、XPLAN、InnoDB 锁、PG 膨胀/复制槽） | 仅暴露裸 `run_sql`，模型容易写错 `v$`/`gv$` 或漏查 AWR |
| **三模传输全栈兼容** | Streamable HTTP（`/mcp`）、Legacy HTTP+SSE（`/sse`）与本地 Stdio（`--transport stdio`） | 仅支持单一传输模式 |
| **客户端友好多行输出** | 合法紧凑多行 JSON（省 Token 的同时避免单行超长触发客户端 600 字符截断归档） | 冗长缩进耗 Token，或几 KB 挤在 1 行触发客户端强制截断 |

---

## 系统架构与 6 层只读安全防线

```mermaid
flowchart LR
    Client["AI Agent / MCP 客户端<br/>Claude Code · Cursor · Antigravity · Alma · Cline"]
    subgraph Server["db-mcp-server（纯 Python 零重框架 MCP 协议栈）"]
        L1["L1: 传输与接入防线<br/>Streamable HTTP / SSE / Stdio<br/>Origin · CIDR · 可信反代 · Bearer"]
        L2["L2: 逻辑隔离与分级门禁<br/>strict（仅预审 YAML）vs readonly_sql<br/>强类型绑定参数 · 硬顶限流"]
        L3["L3: SqlGuard 防火墙<br/>单语句强校验 · 混淆注释拦截<br/>动词白名单 · 敏感账密表黑名单"]
        L4["L4: 数据库引擎只读熔断<br/>SET TRANSACTION READ ONLY<br/>调用超时 · 跨版本 SQL 自动路由"]
        L5["L5: 自动脱敏与双侧审计<br/>&lt;REDACTED&gt; · 有界拉取<br/>滚动 audit.jsonl + 库侧会话打标"]
    end
    DB[("Oracle 11g/19c RAC<br/>MySQL 5.7/8.0/8.4<br/>PostgreSQL 14-17<br/>SQLite 演示库")]

    Client --> L1 --> L2 --> L3 --> L4 --> DB
    DB --> L5 --> Client
```

1. **L1 — 网络与接入防线**：MCP `2025-06-18` `Origin` 校验（防 DNS Rebinding）、`auth.trusted_proxies` 严格解析反代真实客户端 IP、可选 CIDR IP 白名单、监听非回环地址时自动强制 Bearer / `X-MCP-Token` 鉴权（未设 `DB_MCP_TOKEN` 时自动生成并持久化至 `data/mcp_token.txt`）、SSE 会话 TTL 自动回收。
2. **L2 — 凭据隔离与分级门禁**：数据库账号密码仅在建连瞬间从环境变量或外部受限 JSON 解析，绝不回传模型。生产数据源默认 `restrict_level: strict`（硬禁用任意 ad-hoc SQL，仅放行 `tools.yaml` 预审参数化工具、非执行 `EXPLAIN` 与 `describe_object`）。
3. **L3 — `SqlGuard` 词法 + AST 双引擎防火墙**：拦截多语句堆叠、MySQL `/*!...*/` 条件注释、PostgreSQL 嵌套注释 `/* /*` 与 `$$` Dollar-quoting、Oracle `q'[...]'`、57+ DML/DDL/DCL/管理关键字、锁读（`FOR UPDATE`/`SHARE`）、高危内置包/函数以及不可削弱的系统账密目录（`mysql.user`、`sys.user$`、`pg_authid` 等，并支持自定义表与表前缀黑名单）。
4. **L4 — 数据库引擎层只读事务与超时熔断**：Oracle `SET TRANSACTION READ ONLY` + `call_timeout` + `rollback()`；MySQL `SET SESSION TRANSACTION READ ONLY` + `MAX_EXECUTION_TIME`；PostgreSQL `default_transaction_read_only=on` + `statement_timeout`；SQLite `?mode=ro` + `PRAGMA query_only=ON`。`explain_query` 绝不执行 `EXPLAIN ANALYZE`。
5. **L5 — 有界拉取、自动脱敏与多行紧凑 JSON**：`fetchmany(max_rows + 1)` 防 OOM、Oracle LOB 有界读取、`max_cell_chars` 截断、敏感列与密钥值自动 `<REDACTED>` 掩码，以及按行换行的紧凑 JSON 响应。
6. **L6 — 服务端 + 数据库双侧审计**：线程安全自动轮转的 `logs/audit.jsonl`（记录 `sql_hash`、脱敏参数、客户端 IP、耗时与行数），同步在数据库侧通过 `DBMS_APPLICATION_INFO`、SQL 注释与 PG `application_name` 打标溯源。

---

## 安装与 3 分钟快速上手

### 方式 1：通过 PyPI 直接安装（`pip`）

已发布至 PyPI（包名 **`readonly-db-mcp-server`**，官方 MCP Registry 标识：`io.github.chenychen/db-mcp-server`）：

```bash
# 仅核心（内置 SQLite 支持）
pip install readonly-db-mcp-server

# 按需一并安装对应数据库驱动：
pip install "readonly-db-mcp-server[oracle]"    # + Oracle（python-oracledb）
pip install "readonly-db-mcp-server[mysql]"     # + MySQL（PyMySQL + cryptography，适配 8.0+）
pip install "readonly-db-mcp-server[postgres]"  # + PostgreSQL（psycopg3）
pip install "readonly-db-mcp-server[all]"       # + 全引擎（Oracle + MySQL + PostgreSQL）
```

准备好配置目录（放入本仓库的 [`config/server.yaml`](./config/server.yaml)、[`config/tools.yaml`](./config/tools.yaml) 以及你的 `sources.local.yaml`，参考 [`config/sources.example.yaml`](./config/sources.example.yaml)），即可通过内置命令行 `db-mcp-server` 校验并启动：

```bash
db-mcp-server --config-dir /path/to/config --check-config
db-mcp-server --config-dir /path/to/config --transport stdio
# 或以 Streamable HTTP + Legacy SSE 模式启动：
db-mcp-server --config-dir /path/to/config --transport http --host 127.0.0.1 --port 8095
```

### 方式 2：源码克隆并体验内置 SQLite 演示库（零外部数据库依赖）

```bash
git clone https://github.com/chenychen/db-mcp-server.git
cd db-mcp-server

python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# 安装核心依赖及所需数据库驱动：
pip install -e .                 # 仅核心（内置 SQLite 演示库与单测）
# pip install -e ".[oracle]"     # + Oracle（python-oracledb）
# pip install -e ".[mysql]"      # + MySQL（PyMySQL + cryptography，适配 8.0+）
# pip install -e ".[postgres]"   # + PostgreSQL（psycopg3）
# pip install -e ".[all]"        # + 全引擎（Oracle + MySQL + PostgreSQL）

# 初始化内置 SQLite 演示库并校验配置
PYTHONUTF8=1 python server.py --init-demo-db
PYTHONUTF8=1 python server.py --check-config
```

### 运行全量安全、协议与多客户端自动化验收测试

```bash
PYTHONUTF8=1 python tests/run_tests.py
```

测试覆盖 SQL 防火墙绕过攻击、全部 28 个内置预审工具（含 Oracle 11g 与 MySQL 5.7/8.4 变体）、`strict` 与 `readonly_sql` 隔离、敏感字段脱敏、`Origin`/CIDR/`trusted_proxies`、Streamable HTTP（`2025-06-18` & `2025-03-26`）、Legacy SSE（`2024-11-05`）、Stdio 与 8 线程并发零串味。

### 安全接入真实生产/测试数据库

请始终将真实数据库清单放在已被 `.gitignore` 屏蔽的 **`config/sources.local.yaml`**（启动时自动与 `config/sources.yaml` 合并）或通过环境变量 `DB_MCP_SOURCES_FILE` 指定：

```bash
cp .env.example .env
cp config/sources.example.yaml config/sources.local.yaml
# 按需编辑 .env（只读凭据）与 config/sources.local.yaml（你的实例清单）
```

> **Oracle（Instant Client 厚模式 / 11g / 19c RAC）、MySQL（5.7 / 8.0 / 8.4）、PostgreSQL（14–17）** 的完整 Python 驱动安装、客户端配置、最小权限建只读账号 DDL 与报错速查，详见 [数据库驱动安装与接入指引](./docs/zh-CN/DATABASE_SETUP_GUIDE.md)。

如果有大批 Oracle / MySQL / PostgreSQL 实例，可直接用通用同步脚本从 `tnsnames.ora` 和/或 CMDB JSON 一键生成零明文密码的 `config/sources.local.yaml`：

```bash
python scripts/sync_sources.py \
  --tnsnames /opt/oracle/network/admin/tnsnames.ora \
  --inventory-json /path/to/db_inventory.json
```

---

## 主流 MCP 客户端接入

### 方式 A：本机 Stdio 直连（Claude Desktop / Antigravity / Alma / Cursor / Cline）

通过 PyPI 安装（`pip install readonly-db-mcp-server`）时：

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

或从源码目录直接运行（自动读取仓库内 `./config`）：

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

### 方式 B：内网共享服务 Streamable HTTP（推荐团队部署）

启动 HTTP 服务（监听 `0.0.0.0` 时自动启用 Bearer Token 鉴权；未配置 `DB_MCP_TOKEN` 会自动生成并保存到 `data/mcp_token.txt`）：

```bash
python server.py --transport http --host 0.0.0.0 --port 8095
```

- **Claude Code**：
  ```bash
  claude mcp add --transport http db-mcp-server http://192.0.2.10:8095/mcp \
    --header "Authorization: Bearer YOUR_DB_MCP_TOKEN"
  ```
- **Antigravity / Cursor / Windsurf / Alma（Streamable HTTP）**：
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
- **旧版 HTTP+SSE 客户端（Dify / Cherry Studio / 旧版 Cursor）**：端点改为 `http://192.0.2.10:8095/sse`，携带相同 `Authorization: Bearer <TOKEN>`（或 `X-MCP-Token: <TOKEN>`）请求头。
- **内置运维端点**：`GET /healthz`（免鉴权存活探针）、`GET /metrics`（鉴权指标统计）、`GET /api/audit/recent`（鉴权近期审计流水）。

---

## 内置能力一览（8 元工具 + 28 预审诊断工具）

### 8 个核心元工具
`list_sources`（支持 `kind`、`env`、`keyword`、`limit` 分页检索） · `list_diagnostic_tools` · `run_diagnostic_tool` · `explain_query` · `describe_object` · `execute_readonly_sql`（仅 `readonly_sql` 源开放） · `search_assets` · `server_status`

### 28 个预审只读诊断工具（`config/tools.yaml`）

| 数据库引擎 | 数量 | 内置预审工具 |
| :--- | :---: | :--- |
| **Oracle (11g / 12c / 19c RAC)** | **14** | `oracle_instance_overview`、`oracle_active_sessions` *(11g 路由)*、`oracle_lock_chain`、**`oracle_deadlock_history`** *(AWR + 实时 `gv$sysstat` 双节点死锁增量)*、**`oracle_lock_wait_history`** *(AWR + 实时 `gv$system_event` 全量锁等待)*、**`oracle_ash_lock_waits`** *(11g 路由)*、`oracle_tablespace_usage`、`oracle_top_sql_ash` *(11g 路由)*、`oracle_sql_plan_and_stats`、`oracle_awr_sql_history`、`oracle_invalid_unusable_indexes`、`oracle_top_segments` *(11g + LOB 反查)*、`oracle_xplan_cursor`、`oracle_asm_diskgroups` |
| **MySQL (5.7 / 8.0 / 8.4 LTS)** | **7** | `mysql_server_overview`、`mysql_active_processlist`、`mysql_innodb_lock_waits` *(5.7/8.0 路由)*、`mysql_replication_status` *(8.4 `SHOW REPLICA STATUS` 路由)*、`mysql_long_running_transactions`、`mysql_top_digest_sql`、`mysql_table_sizes` |
| **PostgreSQL (14–17)** | **6** | `pg_server_overview`、`pg_active_and_locks`、`pg_top_sql_statements`、`pg_bloat_and_autovacuum`、`pg_stat_io_summary` *(PG 16+)*、`pg_replication_slots` |
| **SQLite (演示 / CI)** | **1** | `sqlite_demo_slow_queries` |

### 只读 Resources 与排查 Prompts
- **Resources**：`dbmcp://sources`、`dbmcp://tools`、`dbmcp://status`
- **Prompts**：`dba_incident_triage`、`sql_tuning_evidence_pack`

---

## 生产部署方式

- **Docker Compose**（非 root 用户、只读根文件系统、`no-new-privileges`）：
  ```bash
  cp .env.example .env
  cp config/sources.example.yaml config/sources.local.yaml
  docker compose up -d --build
  curl -fsS http://127.0.0.1:8095/healthz
  ```
- **Linux `systemd` + Nginx HTTPS/SSE 反代**：开箱模板见 [`deploy/db-mcp.service`](./deploy/db-mcp.service)、[`deploy/start_linux.sh`](./deploy/start_linux.sh) 与 [`deploy/nginx_db_mcp.conf`](./deploy/nginx_db_mcp.conf)。
- **Windows Server 常驻服务**：启动与 NSSM / 计划任务注册脚本见 [`deploy/start_windows.ps1`](./deploy/start_windows.ps1) 与 [`deploy/install_windows_service.ps1`](./deploy/install_windows_service.ps1)。
- **纯离线内网打包**：在联网构建机执行 `bash deploy/offline_pack.sh`，一键生成包含 `wheelhouse/`、可选 Oracle Instant Client 与 `SHA256SUMS` 的离线交付包。

---

## 详细文档导航

| 文档主题 | English | 简体中文 |
| :--- | :---: | :---: |
| **数据库驱动安装、Instant Client 与最小权限只读账号指引（Oracle / MySQL / PG）** | [docs/en/DATABASE_SETUP_GUIDE.md](./docs/en/DATABASE_SETUP_GUIDE.md) | [docs/zh-CN/DATABASE_SETUP_GUIDE.md](./docs/zh-CN/DATABASE_SETUP_GUIDE.md) |
| **系统架构与 6 层只读安全白皮书** | [docs/en/ARCHITECTURE_AND_SECURITY.md](./docs/en/ARCHITECTURE_AND_SECURITY.md) | [docs/zh-CN/ARCHITECTURE_AND_SECURITY.md](./docs/zh-CN/ARCHITECTURE_AND_SECURITY.md) |
| **自定义 YAML 工具、生产部署与多客户端接入指南** | [docs/en/CUSTOM_TOOLS_AND_DEPLOYMENT.md](./docs/en/CUSTOM_TOOLS_AND_DEPLOYMENT.md) | [docs/zh-CN/CUSTOM_TOOLS_AND_DEPLOYMENT.md](./docs/zh-CN/CUSTOM_TOOLS_AND_DEPLOYMENT.md) |
| **安全策略与漏洞披露** | [SECURITY.md](./SECURITY.md) | — |
| **贡献指南** | [CONTRIBUTING.md](./CONTRIBUTING.md) | — |

---

## 开源协议

本项目基于 [Apache License 2.0](./LICENSE) 协议开源。
