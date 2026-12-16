# Database Drivers, Read-Only Accounts & Onboarding Guide

[English](./DATABASE_SETUP_GUIDE.md) | [简体中文](../zh-CN/DATABASE_SETUP_GUIDE.md)

This guide walks you step by step through installing Python and database drivers, configuring Oracle Instant Client (for 11g / Thick mode), provisioning least-privilege read-only database accounts, and verifying live connectivity for **Oracle**, **MySQL**, and **PostgreSQL**.

---

## 1. Python Environment & Driver Installation

`db-mcp-server` requires **Python 3.10+** (tested on 3.10, 3.11, 3.12, and 3.13).

### Step 1: Create an Isolated Virtual Environment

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

### Step 2: Install Core + Engine-Specific Python Drivers

Choose only the drivers you need (or install all engines at once):

```bash
# Core only (SQLite demo & unit tests)
pip install -e .

# Oracle only (python-oracledb)
pip install -e ".[oracle]"

# MySQL only (PyMySQL + cryptography for MySQL 8.0+ caching_sha256_password)
pip install -e ".[mysql]"

# PostgreSQL only (psycopg3 binary wheel)
pip install -e ".[postgres]"

# All engines (Oracle + MySQL + PostgreSQL)
pip install -e ".[all]"
```

Equivalent `pip install` commands without editable install:

```bash
# Core
pip install "PyYAML>=6.0" "sqlparse>=0.4.4"
# Oracle
pip install "oracledb>=2.0.0"
# MySQL (cryptography is REQUIRED for MySQL 8.0/8.4 caching_sha256_password!)
pip install "PyMySQL>=1.1.0" "cryptography>=41.0.0"
# PostgreSQL (either psycopg3 or psycopg2-binary is supported automatically)
pip install "psycopg[binary]>=3.1.0"
```

### Offline / Air-Gapped Installation

On an internet-connected build host with the same OS/Python version:

```bash
mkdir -p wheelhouse
pip download -d wheelhouse PyYAML sqlparse oracledb PyMySQL cryptography "psycopg[binary]"
```

Transfer `wheelhouse/` to the offline server and run:

```bash
pip install --no-index --find-links wheelhouse PyYAML sqlparse oracledb PyMySQL cryptography "psycopg[binary]"
```

---

## 2. Oracle Onboarding (11.2.0.4 / 12c / 19c RAC)

### 2.1 Thin Mode vs. Thick Mode

| Mode | Supported Oracle Versions | Instant Client Needed? | TNS Alias (`tnsnames.ora`) |
| :--- | :--- | :---: | :---: |
| **Thin** (`oracle_thick_mode: false`) | **12.1+** (12c / 19c / 21c / 23ai) | No (pure Python) | Direct `host:port/service_name` recommended |
| **Thick** (`oracle_thick_mode: true`, default) | **11.2.0.4** + 12c / 19c RAC | **Yes** (Instant Client 19c/21c) | Full `tnsnames.ora` / SCAN / TAF support |

> **Important:** `python-oracledb` Thin mode does **not** support Oracle 11.2.0.4 (`DPY-3010`). Set `oracle_thick_mode: true` and provide Oracle Instant Client if you manage any 11g databases or use `tnsnames.ora` aliases.

### 2.2 Installing Oracle Instant Client (Thick Mode)

- **Linux (Ubuntu / Debian / RHEL / Rocky)**:
  ```bash
  # 1. Install OS shared libraries required by OCI
  # Debian/Ubuntu:
  sudo apt-get update && sudo apt-get install -y libaio1 libnsl2 unzip
  # RHEL / Rocky / AlmaLinux 8/9:
  # sudo dnf install -y libaio libnsl unzip

  # 2. Unzip Oracle Instant Client Basic (19c or 21c, x86_64/arm64)
  sudo mkdir -p /opt/oracle
  sudo unzip instantclient-basic-linux.x64-19.25.0.0.0dbru.zip -d /opt/oracle

  # 3. Register library path (optional if ORACLE_CLIENT_LIB_DIR is set)
  echo "/opt/oracle/instantclient_19_25" | sudo tee /etc/ld.so.conf.d/oracle-instantclient.conf
  sudo ldconfig
  ```
  Set in `.env`:
  ```dotenv
  ORACLE_CLIENT_LIB_DIR=/opt/oracle/instantclient_19_25
  TNS_ADMIN=/opt/oracle/network/admin
  ```

- **Windows**:
  1. Download and unzip **Oracle Instant Client Basic (Windows x64)** to e.g. `C:\oracle\instantclient_19_25` (or reuse an existing Oracle Client `BIN` folder).
  2. Ensure Microsoft Visual C++ Redistributable (2015–2022 x64) is installed.
  3. Set in `.env`:
     ```dotenv
     ORACLE_CLIENT_LIB_DIR=C:\oracle\instantclient_19_25
     TNS_ADMIN=C:\oracle\network\admin
     ```

- **Docker**: Uncomment the Instant Client and `TNS_ADMIN` volume mounts in `docker-compose.yml` (`Dockerfile` already includes `libaio1` and `libnsl2`).

### 2.3 Creating a Least-Privilege Read-Only Oracle Account

Run as `SYS` or a privileged DBA account (replace `<STRONG_PASSWORD>`):

```sql
-- Dedicated read-only diagnostic user (NEVER use SYS/SYSTEM/DBA!)
CREATE USER dba_mcp_ro IDENTIFIED BY "<STRONG_PASSWORD>"
  DEFAULT TABLESPACE USERS
  TEMPORARY TABLESPACE TEMP
  QUOTA 0 ON USERS;

-- Basic login + read-only data dictionary & performance views (V$/GV$/DBA_HIST_*)
GRANT CREATE SESSION TO dba_mcp_ro;
GRANT SELECT_CATALOG_ROLE TO dba_mcp_ro;

-- Optional: required ONLY if you want `explain_query` to run EXPLAIN PLAN on application tables
-- (grant SELECT on specific non-sensitive schemas/tables as needed, never SELECT ANY TABLE blindly)
-- GRANT SELECT ON app_schema.orders TO dba_mcp_ro;
```

> **Note:** On Oracle 11g/19c with Diagnostics Pack licensed, `SELECT_CATALOG_ROLE` grants read access to `GV$SESSION`, `GV$SQL`, `GV$SYSSTAT`, `GV$SYSTEM_EVENT`, `GV$ACTIVE_SESSION_HISTORY`, `DBA_HIST_*`, `DBA_DATA_FILES`, `DBA_FREE_SPACE`, `DBA_SEGMENTS`, `DBA_INDEXES`, and `V$ASM_DISKGROUP`. It does **not** grant `SELECT` on user application tables or write privileges.

### 2.4 Configuring Oracle in `config/sources.local.yaml`

```yaml
sources:
  # Method A: Using tnsnames.ora alias (RAC / 11g / 19c)
  oracle_prod_rac:
    kind: oracle
    enabled: true
    env: prod
    restrict_level: strict
    description: "Production Oracle 19c RAC"
    dsn: "ORCL_PROD_TNS"
    oracle_thick_mode: true
    oracle_lib_dir: "${ORACLE_CLIENT_LIB_DIR:-}"
    user_env: "ORACLE_RO_USER"
    password_env: "ORACLE_RO_PASSWORD"
    timeout_sec: 30
    max_rows: 200
    tags: ["oracle", "prod", "19c", "rac"]

  # Method B: Direct host/port/service_name (no tnsnames.ora needed)
  oracle_staging:
    kind: oracle
    enabled: true
    env: staging
    restrict_level: readonly_sql
    description: "Staging Oracle 19c (Thin mode)"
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

### 2.5 Common Oracle Troubleshooting

| Error | Root Cause | Fix |
| :--- | :--- | :--- |
| `DPY-3010: connections to this database server version are not supported by python-oracledb in thin mode` | Target is Oracle 11.2.0.4 while Thin mode is active | Set `oracle_thick_mode: true` and configure `ORACLE_CLIENT_LIB_DIR` |
| `DPI-1047: Cannot locate a 64-bit Oracle Client library` | Missing Instant Client, wrong bitness, or missing `libaio1` / VC++ Runtime | Verify `ORACLE_CLIENT_LIB_DIR` points to the directory containing `libclntsh.so` / `oci.dll` |
| `ORA-12154: TNS:could not resolve the connect identifier` | `TNS_ADMIN` not set or alias missing in `tnsnames.ora` | Set `TNS_ADMIN` in `.env` or switch to direct `host` + `port` + `service_name` |
| `ORA-00942` on `DBA_HIST_*` / `GV$*` | Read-only user lacks `SELECT_CATALOG_ROLE` | Grant `SELECT_CATALOG_ROLE` (or targeted `SELECT` on required `GV_$` / `DBA_HIST_*` views) |

---

## 3. MySQL Onboarding (5.7 / 8.0 / 8.4 LTS)

### 3.1 Python Driver Requirement

```bash
pip install "PyMySQL>=1.1.0" "cryptography>=41.0.0"
```

> **Why `cryptography`?** MySQL 8.0+ defaults to `caching_sha256_password`. Without `cryptography`, PyMySQL fails with `RuntimeError: 'cryptography' package is required for sha256_password or caching_sha256_password auth methods`.

### 3.2 Creating a Least-Privilege Read-Only MySQL Account

Run on MySQL 5.7, 8.0, or 8.4 (restrict host `'192.0.2.%'` to your MCP server subnet):

```sql
-- Dedicated read-only DBA monitoring account (NEVER grant SUPER or SELECT on mysql.user!)
CREATE USER 'dba_mcp_ro'@'192.0.2.%' IDENTIFIED BY '<STRONG_PASSWORD>';

-- View active threads, InnoDB locks, and replication status
GRANT PROCESS, REPLICATION CLIENT ON *.* TO 'dba_mcp_ro'@'192.0.2.%';

-- Read performance_schema (top digests, InnoDB locks in 8.0+, metadata locks)
GRANT SELECT ON performance_schema.* TO 'dba_mcp_ro'@'192.0.2.%';

-- Optional: grant SELECT / SHOW VIEW on specific app schemas ONLY if EXPLAIN on app queries is needed
-- GRANT SELECT, SHOW VIEW ON app_db.* TO 'dba_mcp_ro'@'192.0.2.%';

FLUSH PRIVILEGES;
```

> **Automatic Version Routing:** `db-mcp-server` detects the server version automatically:
> - **MySQL 5.7**: `mysql_innodb_lock_waits` queries `information_schema.innodb_lock_waits`.
> - **MySQL 8.0**: `mysql_innodb_lock_waits` queries `performance_schema.data_lock_waits`.
> - **MySQL 8.4 LTS**: `mysql_replication_status` automatically switches from `SHOW SLAVE STATUS` to `SHOW REPLICA STATUS`.

### 3.3 Configuring MySQL in `config/sources.local.yaml`

```yaml
sources:
  mysql_prod_01:
    kind: mysql
    enabled: true
    env: prod
    restrict_level: strict
    description: "MySQL 8.0 production primary"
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

## 4. PostgreSQL Onboarding (14–17)

### 4.1 Python Driver Requirement

`db-mcp-server` supports **psycopg3** (preferred) and **psycopg2** automatically:

```bash
pip install "psycopg[binary]>=3.1.0"
# Or alternatively:
# pip install "psycopg2-binary>=2.9.9"
```

### 4.2 Creating a Least-Privilege Read-Only PostgreSQL Role

```sql
-- Dedicated read-only monitoring role (NEVER grant SUPERUSER or pg_read_server_files!)
CREATE ROLE dba_mcp_ro LOGIN PASSWORD '<STRONG_PASSWORD>';

-- Standard built-in monitoring role (covers pg_stat_activity, pg_locks, pg_stat_statements, pg_stat_io, replication slots)
GRANT pg_monitor TO dba_mcp_ro;

-- Allow connecting to target database
GRANT CONNECT ON DATABASE appdb TO dba_mcp_ro;

-- Optional: inside target database, grant read-only metadata/EXPLAIN access on specific schemas
-- \c appdb
-- GRANT USAGE ON SCHEMA public TO dba_mcp_ro;
-- GRANT SELECT ON ALL TABLES IN SCHEMA public TO dba_mcp_ro;
```

> **Tip:** To use `pg_top_sql_statements`, ensure `pg_stat_statements` is loaded in `shared_preload_libraries` and enabled via `CREATE EXTENSION IF NOT EXISTS pg_stat_statements;`.

### 4.3 Configuring PostgreSQL in `config/sources.local.yaml`

```yaml
sources:
  pg_prod_01:
    kind: postgres
    enabled: true
    env: prod
    restrict_level: strict
    description: "PostgreSQL 16 production cluster"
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

## 5. Credential Storage Options (Zero Plaintext Passwords in YAML)

Never put raw passwords inside `config/sources.local.yaml`. Choose either:

1. **Environment Variables / `.env` (`chmod 600 .env`)** — recommended for Docker, systemd, and CI:
   ```dotenv
   ORACLE_RO_USER=dba_mcp_ro
   ORACLE_RO_PASSWORD=<strong-oracle-password>
   MYSQL_RO_USER=dba_mcp_ro
   MYSQL_RO_PASSWORD=<strong-mysql-password>
   PG_RO_USER=dba_mcp_ro
   PG_RO_PASSWORD=<strong-pg-password>
   ```
2. **External Restricted-ACL JSON File (`DB_CREDENTIALS_FILE`)** — convenient when sharing one read-only credential vault across many sources:
   ```json
   {
     "oracle": { "user": "dba_mcp_ro", "password": "<strong-oracle-password>" },
     "mysql":  { "user": "dba_mcp_ro", "password": "<strong-mysql-password>" },
     "postgres": { "user": "dba_mcp_ro", "password": "<strong-pg-password>" }
   }
   ```
   Reference it in `sources.local.yaml` via `credentials_file: "${DB_CREDENTIALS_FILE}"` and `credentials_key: "oracle"`.

---

## 6. End-to-End Connectivity Verification

```bash
# 1. Confirm YAML parsing & merged sources (no passwords printed)
PYTHONUTF8=1 python server.py --check-config

# 2. Start locally on loopback and test a curated read-only tool
PYTHONUTF8=1 python server.py --transport http --host 127.0.0.1 --port 8095
```

In another terminal, call `oracle_instance_overview`, `mysql_server_overview`, or `pg_server_overview`:

```bash
curl -fsS -X POST http://127.0.0.1:8095/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"oracle_instance_overview","arguments":{"source_id":"oracle_prod_rac"}}}'
```
