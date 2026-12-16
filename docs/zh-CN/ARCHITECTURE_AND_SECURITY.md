# 系统架构与 6 层只读安全白皮书

[English](../en/ARCHITECTURE_AND_SECURITY.md) | [简体中文](./ARCHITECTURE_AND_SECURITY.md)

## 1. 请求全生命周期

```mermaid
sequenceDiagram
    autonumber
    participant Agent as AI Agent / MCP 客户端
    participant HTTP as 传输层 (HTTP/SSE/Stdio)
    participant Auth as AuthPolicy (L1)
    participant Proto as MCPProtocolHandler
    participant Engine as DBAMcpEngine (L2)
    participant Guard as SqlGuard (L3)
    participant Adapter as 数据库适配器 (L4)
    participant Audit as AuditLogger (L6)

    Agent->>HTTP: JSON-RPC 2.0 tools/call
    HTTP->>Auth: 校验 Origin、trusted_proxies、CIDR、Bearer/X-MCP-Token
    Auth-->>HTTP: 认证通过 (client_id, client_ip)
    HTTP->>Proto: 分发工具调用
    Proto->>Engine: 解析 source_id 与 restrict_level
    alt restrict_level == strict 且调用 ad-hoc SQL
        Engine-->>Agent: 拦截拒绝（仅允许预审 YAML 工具）
    end
    Engine->>Guard: 词法混淆 + AST + 敏感账密表防火墙检查
    Guard-->>Engine: 放行
    Engine->>Adapter: SET TRANSACTION READ ONLY + 超时 + 绑定变量
    Adapter-->>Engine: 有界拉取 fetchmany(max_rows+1) + 自动脱敏
    Engine->>Audit: 写入滚动 JSONL（sql_hash、脱敏参数、耗时）
    Engine-->>Proto: 紧凑多行 JSON 响应
    Proto-->>Agent: 返回 MCP 工具结果
```

## 2. 六层纵深只读安全防线

| 防线层级 | 核心机制 | 拦截的风险 |
| :--- | :--- | :--- |
| **L1：网络与接入鉴权** | MCP `2025-06-18` `Origin` 白名单、显式 `trusted_proxies`、CIDR `ip_allowlist`、常量时间 Bearer / `X-MCP-Token` 校验 | DNS Rebinding、伪造 `X-Forwarded-For` 绕过白名单、未授权内网调用 |
| **L2：分级门禁与参数治理** | 生产默认 `strict`（仅放行预审 YAML 工具）vs `readonly_sql`；强类型绑定参数校验（范围/正则/枚举）；硬顶限流（`max_rows <= 1000`、`timeout_sec <= 120s`） | 生产库任意跑自定义 SQL、全表拖库 OOM、Prompt 注入额外参数 |
| **L3：`SqlGuard` SQL 防火墙** | 单语句强校验；词法混淆扫描（`/*!...*/`、嵌套 `/* /*`、PG `$$`、Oracle `q'[...]'`）；严格首动词白名单；57+ 禁止关键字；锁读与高危系统包黑名单；双引号标识符与 Oracle `$` 碎片重组 | 堆叠查询注入、条件注释绕过、`FOR UPDATE` 锁表、`UTL_HTTP`/`PG_TERMINATE_BACKEND`/`LOAD_FILE`、查询 `mysql.user`/`sys.user$`/`pg_authid` |
| **L4：数据库引擎层只读与熔断** | Oracle `SET TRANSACTION READ ONLY` + `call_timeout` + `rollback()`；MySQL `SET SESSION TRANSACTION READ ONLY` + `MAX_EXECUTION_TIME`；PG `default_transaction_read_only=on` + `statement_timeout`；SQLite `?mode=ro` + `PRAGMA query_only=ON` | 隐式写副作用函数、长慢查询拖垮实例、意外 DML |
| **L5：结果脱敏与输出保护** | `fetchmany(max_rows + 1)`、Oracle LOB 有界读取、`max_cell_chars` 截断、列级/值级 `<REDACTED>` 自动掩码、按行换行的紧凑多行 JSON | 内存打爆、密码哈希/Token 随查询结果回传 LLM、单行超长触发客户端 600 字符截断 |
| **L6：服务端 + 数据库双侧审计** | 线程安全滚动 `logs/audit.jsonl`（50 MB × 10 份）+ 数据库侧会话打标（`DBMS_APPLICATION_INFO`、SQL 注释、PG `application_name`） | 安全审计无法溯源具体调用方与执行过的 SQL 哈希 |

## 3. 跨版本自动路由与 RAC 排查规范

- **Oracle RAC 全局视图纪律**：所有内置 Oracle 诊断工具均使用集群视图 `gv$*`（`gv$instance`、`gv$session`、`gv$sql`、`gv$sysstat`、`gv$system_event`、`gv$active_session_history`）。同时在 MCP `initialize.instructions` 与 `execute_readonly_sql` 描述中明确约束模型：排查 RAC 库一律使用 `gv$*`，并提醒 `v$diag_alert_ext` 仅覆盖单节点。
- **Oracle 11g vs 12c/19c**：使用 `FETCH FIRST :limit ROWS ONLY` 的工具在连到 `< 12.1` 实例时自动切换为 `statement_11g`（`ROWNUM <= :limit`）。
- **MySQL 5.7 vs 8.0 vs 8.4 LTS**：`mysql_innodb_lock_waits` 在 5.7 与 8.0+ 锁视图间自动切换；`mysql_replication_status` 在 8.4+ 自动切换为 `SHOW REPLICA STATUS`。
- **历史死锁与锁等待双视角**：`oracle_deadlock_history` 合并 AWR `dba_hist_sysstat` 与实时 `gv$sysstat`（`enqueue deadlocks`）增量；`oracle_lock_wait_history` 合并 `dba_hist_system_event` 与实时 `gv$system_event`，补齐 1 秒粒度的 ASH 采样漏掉毫秒级短暂锁等待的盲区。

## 4. 最小权限只读数据库账号建议

- **Oracle**：仅授予 `CREATE SESSION` 与最小必要只读目录视图权限（如 `SELECT_CATALOG_ROLE` 或定向授予 `GV_$*`、`DBA_HIST_*`、`DBA_TABLESPACES`、`DBA_DATA_FILES`、`DBA_FREE_SPACE`、`DBA_SEGMENTS`、`DBA_LOBS`、`DBA_INDEXES`、`DBA_OBJECTS`、`DBA_USERS`、`V_$ASM_DISKGROUP`），严禁授予 `DBA` 或 `SYSDBA`。
- **MySQL**：仅授予 `USAGE`、`PROCESS`、`REPLICATION CLIENT`、`SELECT ON performance_schema.*`、`SELECT ON information_schema.*`（如需 `EXPLAIN` 业务视图再按需补 `SHOW VIEW`），严禁授予 `SELECT ON mysql.user` 或 `SUPER`。
- **PostgreSQL**：加入 `pg_monitor`（或 `pg_read_all_stats`），按需授予目标 schema 的只读 `USAGE` 权限以支持 `EXPLAIN`，严禁授予 `SUPERUSER` 或 `pg_read_server_files`。
