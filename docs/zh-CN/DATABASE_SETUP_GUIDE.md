# 数据库驱动安装、最小权限只读账号与接入指引（Oracle / MySQL / PostgreSQL）

[English](../en/DATABASE_SETUP_GUIDE.md) | [简体中文](./DATABASE_SETUP_GUIDE.md)

本文档提供从零开始的端到端实操指引：包括 **Python 与各数据库驱动安装（在线与离线）**、**Oracle Instant Client 厚模式配置（Linux / Windows / Docker）**、**Oracle / MySQL / PostgreSQL 最小权限只读账号 DDL**、**`config/sources.local.yaml` 配置示例** 以及常见报错排坑。

---

## 1. Python 环境与驱动安装

`db-mcp-server` 需要 **Python 3.10+**（已在 3.10 / 3.11 / 3.12 / 3.13 通过全量 CI 验证）。

### 第一步：创建独立虚拟环境

```bash
# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
```

```powershell
# Windows PowerShell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
```

### 第二步：按需安装核心依赖与数据库驱动

仅需安装你要连接的数据库对应驱动（也可以一次性全装）：

```bash
# 仅核心依赖（运行内置 SQLite 演示库与全量自动化测试）
pip install -e .

# 仅接入 Oracle（python-oracledb）
pip install -e ".[oracle]"

# 仅接入 MySQL（PyMySQL + cryptography，解决 8.0+ caching_sha256_password 认证）
pip install -e ".[mysql]"

# 仅接入 PostgreSQL（psycopg3 二进制轮子）
pip install -e ".[postgres]"

# 全引擎一次性安装（Oracle + MySQL + PostgreSQL）
pip install -e ".[all]"
```

也可以直接用 `pip install` 手动安装对应包：

```bash
# 核心必装
pip install "PyYAML>=6.0" "sqlparse>=0.4.4"
# Oracle 驱动
pip install "oracledb>=2.0.0"
# MySQL 驱动（MySQL 8.0/8.4 默认 caching_sha256_password 必须装 cryptography！）
pip install "PyMySQL>=1.1.0" "cryptography>=41.0.0"
# PostgreSQL 驱动（自动兼容 psycopg3 或 psycopg2-binary）
pip install "psycopg[binary]>=3.1.0"
```

### 纯离线 / 内网环境安装驱动

在与目标服务器相同操作系统和 Python 版本的联网构建机上下载离线 wheel 包：

```bash
mkdir -p wheelhouse
pip download -d wheelhouse PyYAML sqlparse oracledb PyMySQL cryptography "psycopg[binary]"
```

将 `wheelhouse/` 拷贝至离线服务器后安装：

```bash
pip install --no-index --find-links wheelhouse PyYAML sqlparse oracledb PyMySQL cryptography "psycopg[binary]"
```

---

## 2. Oracle 接入指引（11.2.0.4 / 12c / 19c RAC）

### 2.1 Thin（薄模式）vs Thick（厚模式）选型

| 模式 | 支持的 Oracle 版本 | 是否需要 Instant Client | `tnsnames.ora` 别名 |
| :--- | :--- | :---: | :---: |
| **Thin**（`oracle_thick_mode: false`） | **12.1+**（12c / 19c / 21c / 23ai） | 不需要（纯 Python） | 推荐直接填 `host` + `port` + `service_name` |
| **Thick**（`oracle_thick_mode: true`，默认） | **11.2.0.4** 及 12c / 19c RAC | **必须**（19c/21c 客户端） | 完整支持 `tnsnames.ora` / SCAN / TAF |

> **关键提示**：`python-oracledb` 的 Thin 模式**不支持 Oracle 11.2.0.4**（连 11g 会报 `DPY-3010`）。只要你的环境包含 11g 库，或希望复用 `tnsnames.ora` 别名，请保持 `oracle_thick_mode: true` 并配置 Instant Client。

### 2.2 安装 Oracle Instant Client（厚模式）

- **Linux（Ubuntu / Debian / RHEL / Rocky）**：
  ```bash
  # 1. 安装 OCI 依赖的系统动态库
  # Debian / Ubuntu：
  sudo apt-get update && sudo apt-get install -y libaio1 libnsl2 unzip
  # RHEL / Rocky / AlmaLinux 8/9：
  # sudo dnf install -y libaio libnsl unzip

  # 2. 解压 Oracle Instant Client Basic（19c 或 21c，注意架构匹配）
  sudo mkdir -p /opt/oracle
  sudo unzip instantclient-basic-linux.x64-19.25.0.0.0dbru.zip -d /opt/oracle

  # 3. 注册共享库路径（若已配 ORACLE_CLIENT_LIB_DIR 可选）
  echo "/opt/oracle/instantclient_19_25" | sudo tee /etc/ld.so.conf.d/oracle-instantclient.conf
  sudo ldconfig
  ```
  在 `.env` 中配置：
  ```dotenv
  ORACLE_CLIENT_LIB_DIR=/opt/oracle/instantclient_19_25
  TNS_ADMIN=/opt/oracle/network/admin
  ```

- **Windows**：
  1. 下载并解压 **Oracle Instant Client Basic (Windows x64)** 至如 `C:\oracle\instantclient_19_25`（也可直接复用已安装的 Oracle Client `BIN` 目录）。
  2. 确保已安装 Microsoft Visual C++ Redistributable (2015–2022 x64)。
  3. 在 `.env` 中配置：
     ```dotenv
     ORACLE_CLIENT_LIB_DIR=C:\oracle\instantclient_19_25
     TNS_ADMIN=C:\oracle\network\admin
     ```

- **Docker**：取消 `docker-compose.yml` 中 Instant Client 与 `TNS_ADMIN` 挂载行的注释即可（`Dockerfile` 已预装 `libaio1` 和 `libnsl2`）。

### 2.3 创建最小权限只读 Oracle 账号

以 `SYS` 或高权 DBA 账号执行（将 `<STRONG_PASSWORD>` 替换为强密码）：

```sql
-- 专用只读诊断账号（严禁直接使用 SYS / SYSTEM / DBA！）
CREATE USER dba_mcp_ro IDENTIFIED BY "<STRONG_PASSWORD>"
  DEFAULT TABLESPACE USERS
  TEMPORARY TABLESPACE TEMP
  QUOTA 0 ON USERS;

-- 基础登录 + 只读数据字典与性能视图（V$/GV$/DBA_HIST_*）
GRANT CREATE SESSION TO dba_mcp_ro;
GRANT SELECT_CATALOG_ROLE TO dba_mcp_ro;

-- 可选：仅当需要对特定业务表执行 EXPLAIN PLAN 时按需授予单表只读权限（严禁盲目授予 SELECT ANY TABLE）
-- GRANT SELECT ON app_schema.orders TO dba_mcp_ro;
```

> **说明**：`SELECT_CATALOG_ROLE` 覆盖 `GV$SESSION`、`GV$SQL`、`GV$SYSSTAT`、`GV$SYSTEM_EVENT`、`GV$ACTIVE_SESSION_HISTORY`、`DBA_HIST_*`、`DBA_DATA_FILES`、`DBA_FREE_SPACE`、`DBA_SEGMENTS`、`DBA_INDEXES` 与 `V$ASM_DISKGROUP` 等全部诊断视图，但不授予任何业务表数据读取或写入权限。

### 2.4 在 `config/sources.local.yaml` 中配置 Oracle

```yaml
sources:
  # 方式 A：通过 tnsnames.ora 别名连接（推荐用于 RAC / 11g / 19c）
  oracle_prod_rac:
    kind: oracle
    enabled: true
    env: prod
    restrict_level: strict
    description: "生产 Oracle 19c RAC"
    dsn: "ORCL_PROD_TNS"
    oracle_thick_mode: true
    oracle_lib_dir: "${ORACLE_CLIENT_LIB_DIR:-}"
    user_env: "ORACLE_RO_USER"
    password_env: "ORACLE_RO_PASSWORD"
    timeout_sec: 30
    max_rows: 200
    tags: ["oracle", "prod", "19c", "rac"]

  # 方式 B：直连 host/port/service_name（12c+ 可免客户端用 Thin 模式）
  oracle_staging:
    kind: oracle
    enabled: true
    env: staging
    restrict_level: readonly_sql
    description: "预发 Oracle 19c（Thin 模式）"
    host: "192.0.2.10"
    port: 1521
    service_name: "orcl_stg"
    oracle_thick_mode: false
    user_env: "ORACLE_RO_USER"
    password_env: "ORACLE_RO_PASSWORD"
    timeout_sec: 30
    max_rows: 200
    tags: ["oracle", "staging", "19c"]
```

### 2.5 Oracle 常见报错速查

| 报错信息 | 常见原因 | 解决方案 |
| :--- | :--- | :--- |
| `DPY-3010: connections to this database server version are not supported ... in thin mode` | 目标是 Oracle 11.2.0.4 但当前走了 Thin 模式 | 改 `oracle_thick_mode: true` 并正确设置 `ORACLE_CLIENT_LIB_DIR` |
| `DPI-1047: Cannot locate a 64-bit Oracle Client library` | 未装 Instant Client、位数不匹配或缺少 `libaio1` / VC++ 运行库 | 确认 `ORACLE_CLIENT_LIB_DIR` 指向包含 `libclntsh.so` / `oci.dll` 的目录 |
| `ORA-12154: TNS:could not resolve the connect identifier` | 未设 `TNS_ADMIN` 或别名不在 `tnsnames.ora` 中 | 在 `.env` 设置 `TNS_ADMIN`，或改用直连 `host` + `port` + `service_name` |
| 查 `DBA_HIST_*` / `GV$*` 报 `ORA-00942` | 只读账号缺少 `SELECT_CATALOG_ROLE` | 授予 `SELECT_CATALOG_ROLE`（或按需定向授予 `GV_$` / `DBA_HIST_*` 视图权限） |

---

## 3. MySQL 接入指引（5.7 / 8.0 / 8.4 LTS）

### 3.1 安装 Python 驱动

```bash
pip install "PyMySQL>=1.1.0" "cryptography>=41.0.0"
```

> **为什么必须装 `cryptography`？** MySQL 8.0+ 默认使用 `caching_sha256_password` 认证插件，不装 `cryptography` 会直接报错 `RuntimeError: 'cryptography' package is required`。

### 3.2 创建最小权限只读 MySQL 账号

在 MySQL 5.7 / 8.0 / 8.4 上执行（将 `'192.0.2.%'` 收敛为你的 MCP 服务器所在网段）：

```sql
-- 专用只读运维监控账号（严禁授予 SUPER 或 mysql.user 查询权限！）
CREATE USER 'dba_mcp_ro'@'192.0.2.%' IDENTIFIED BY '<STRONG_PASSWORD>';

-- 查看活跃线程、InnoDB 锁与主从复制状态
GRANT PROCESS, REPLICATION CLIENT ON *.* TO 'dba_mcp_ro'@'192.0.2.%';

-- 读取 performance_schema（TOP Digest 慢 SQL、8.0+ InnoDB 锁等待、MDL 锁）
GRANT SELECT ON performance_schema.* TO 'dba_mcp_ro'@'192.0.2.%';

-- 可选：仅当需要对业务表执行 EXPLAIN 时，按需授予指定业务库只读权限
-- GRANT SELECT, SHOW VIEW ON app_db.* TO 'dba_mcp_ro'@'192.0.2.%';

FLUSH PRIVILEGES;
```

> **跨版本自动路由**：`db-mcp-server` 连库后会自动识别 MySQL 版本：
> - **MySQL 5.7**：`mysql_innodb_lock_waits` 自动查 `information_schema.innodb_lock_waits`。
> - **MySQL 8.0**：`mysql_innodb_lock_waits` 自动查 `performance_schema.data_lock_waits`。
> - **MySQL 8.4 LTS**：`mysql_replication_status` 自动从 `SHOW SLAVE STATUS` 切换为 `SHOW REPLICA STATUS`。

### 3.3 在 `config/sources.local.yaml` 中配置 MySQL

```yaml
sources:
  mysql_prod_01:
    kind: mysql
    enabled: true
    env: prod
    restrict_level: strict
    description: "生产 MySQL 8.0 主库"
    host: "198.51.100.20"
    port: 3306
    database: "information_schema"
    user_env: "MYSQL_RO_USER"
    password_env: "MYSQL_RO_PASSWORD"
    timeout_sec: 20
    max_rows: 200
    tags: ["mysql", "prod", "8.0"]
```

---

## 4. PostgreSQL 接入指引（14–17）

### 4.1 安装 Python 驱动

`db-mcp-server` 自动兼容 **psycopg3**（推荐）与 **psycopg2**：

```bash
pip install "psycopg[binary]>=3.1.0"
# 或使用 psycopg2：
# pip install "psycopg2-binary>=2.9.9"
```

### 4.2 创建最小权限只读 PostgreSQL 角色

```sql
-- 专用只读监控角色（严禁授予 SUPERUSER 或 pg_read_server_files！）
CREATE ROLE dba_mcp_ro LOGIN PASSWORD '<STRONG_PASSWORD>';

-- 官方内置只读监控角色（覆盖 pg_stat_activity、pg_locks、pg_stat_statements、pg_stat_io、复制槽）
GRANT pg_monitor TO dba_mcp_ro;

-- 授予目标库连接权限
GRANT CONNECT ON DATABASE appdb TO dba_mcp_ro;

-- 可选：切入目标库后，按需授予业务 Schema 只读权限以支持 EXPLAIN
-- \c appdb
-- GRANT USAGE ON SCHEMA public TO dba_mcp_ro;
-- GRANT SELECT ON ALL TABLES IN SCHEMA public TO dba_mcp_ro;
```

> **提示**：使用 `pg_top_sql_statements` 前，请确保数据库已在 `shared_preload_libraries` 加载 `pg_stat_statements` 并执行 `CREATE EXTENSION IF NOT EXISTS pg_stat_statements;`。

### 4.3 在 `config/sources.local.yaml` 中配置 PostgreSQL

```yaml
sources:
  pg_prod_01:
    kind: postgres
    enabled: true
    env: prod
    restrict_level: strict
    description: "生产 PostgreSQL 16 集群"
    host: "203.0.113.30"
    port: 5432
    database: "appdb"
    user_env: "PG_RO_USER"
    password_env: "PG_RO_PASSWORD"
    timeout_sec: 20
    max_rows: 200
    tags: ["postgres", "prod", "16"]
```

---

## 5. 凭据安全存放方式（YAML 零明文密码）

切勿在 `config/sources.local.yaml` 中写入明文密码，二选一即可：

1. **环境变量 / `.env`（`chmod 600 .env`）** —— 推荐用于 Docker、systemd 与服务器部署：
   ```dotenv
   ORACLE_RO_USER=dba_mcp_ro
   ORACLE_RO_PASSWORD=<强密码>
   MYSQL_RO_USER=dba_mcp_ro
   MYSQL_RO_PASSWORD=<强密码>
   PG_RO_USER=dba_mcp_ro
   PG_RO_PASSWORD=<强密码>
   ```
2. **外部受限权限 JSON 凭据文件（`DB_CREDENTIALS_FILE`）** —— 适合本机同时管理几十上百套库时统一复用：
   ```json
   {
     "oracle":   { "user": "dba_mcp_ro", "password": "<强密码>" },
     "mysql":    { "user": "dba_mcp_ro", "password": "<强密码>" },
     "postgres": { "user": "dba_mcp_ro", "password": "<强密码>" }
   }
   ```
   在 `sources.local.yaml` 中通过 `credentials_file: "${DB_CREDENTIALS_FILE}"` 与 `credentials_key: "oracle"` 引用。

---

## 6. 端到端连通性自检

```bash
# 1. 校验 YAML 语法与合并后的数据源（不会打印密码）
PYTHONUTF8=1 python server.py --check-config

# 2. 本地回环启动，验证真实连库
PYTHONUTF8=1 python server.py --transport http --host 127.0.0.1 --port 8095
```

另开终端测试调用 `oracle_instance_overview` / `mysql_server_overview` / `pg_server_overview`：

```bash
curl -fsS -X POST http://127.0.0.1:8095/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"oracle_instance_overview","arguments":{"source_id":"oracle_prod_rac"}}}'
```
