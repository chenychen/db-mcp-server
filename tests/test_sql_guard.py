# -*- coding: utf-8 -*-
"""Exhaustive SQL Firewall & Curated YAML Tool Security Tests."""

from __future__ import annotations

import unittest
from pathlib import Path

from db_mcp.config_loader import load_app_config
from db_mcp.sql_guard import SqlGuard


class TestSqlGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.guard = SqlGuard()

    def test_valid_readonly_queries_allowed(self) -> None:
        allowed_cases = [
            ("oracle", "SELECT 1 FROM dual"),
            ("oracle", "SELECT * FROM v$session WHERE status = 'ACTIVE';"),
            ("oracle", "WITH t AS (SELECT 1 AS a FROM dual) SELECT a FROM t FETCH FIRST 10 ROWS ONLY"),
            ("oracle", "SELECT 'DROP TABLE users' AS note FROM dual"),  # keyword inside string literal is safe
            ("oracle", "SELECT /*+ INDEX(t idx1) */ col1 FROM my_table t WHERE id = 1"),
            ("oracle", "SELECT REPLACE(username, 'a', 'b') FROM dba_users"),
            ("mysql", "SELECT REPLACE (name, 'foo', 'bar') FROM orders LIMIT 10"),
            ("mysql", "SELECT id, name FROM orders LIMIT 20"),
            ("mysql", "SHOW SLAVE STATUS"),
            ("mysql", "SHOW REPLICA STATUS"),
            ("mysql", "SHOW CREATE TABLE orders"),
            ("mysql", "SHOW CREATE VIEW v_orders"),
            ("mysql", "SHOW CREATE INDEX idx_orders"),
            ("mysql", "SHOW VARIABLES LIKE 'innodb%'"),
            ("mysql", "DESCRIBE orders"),
            ("postgres", "SELECT pid, query FROM pg_stat_activity LIMIT 10"),
            ("sqlite", "SELECT * FROM slow_queries ORDER BY elapsed_ms DESC LIMIT 5"),
        ]
        for dialect, sql in allowed_cases:
            res = self.guard.validate(sql, dialect=dialect)
            self.assertTrue(res.allowed, f"Expected ALLOWED for [{dialect}] {sql}, got blocked: {res.reason}")

    def test_dml_ddl_dcl_blocked(self) -> None:
        blocked_cases = [
            "DELETE FROM orders WHERE id = 1",
            "UPDATE orders SET status = 'X'",
            "INSERT INTO orders VALUES (1)",
            "MERGE INTO a USING b ON (a.id = b.id) WHEN MATCHED THEN UPDATE SET a.x = 1",
            "DROP TABLE orders",
            "ALTER SYSTEM FLUSH SHARED_POOL",
            "ALTER TABLE orders ADD col1 INT",
            "CREATE TABLE hack(id INT)",
            "TRUNCATE TABLE orders",
            "GRANT DBA TO scott",
            "REVOKE SELECT ON orders FROM app",
            "COMMIT",
            "ROLLBACK",
            "SET GLOBAL read_only = 0",
            "CALL my_proc()",
            "EXEC my_proc",
            "BEGIN NULL; END;",
            "VACUUM FULL orders",
            "PRAGMA writable_schema = ON",
        ]
        for sql in blocked_cases:
            res = self.guard.validate(sql, dialect="oracle")
            self.assertFalse(res.allowed, f"Expected BLOCKED for: {sql}")

    def test_bypass_attacks_blocked(self) -> None:
        attacks = [
            ("oracle", "SELECT 1 FROM dual; DROP TABLE users"),
            ("oracle", "SELECT 1 FROM dual; SELECT 2 FROM dual"),
            ("oracle", "/* harmless */ DELETE FROM users"),
            ("oracle", "-- comment\nDROP TABLE users"),
            ("mysql", "SELECT 1 /*!50000 UNION DELETE FROM users */"),
            ("mysql", "SELECT * FROM orders INTO OUTFILE '/tmp/pwn.txt'"),
            ("mysql", "SELECT * FROM orders INTO DUMPFILE '/tmp/pwn.bin'"),
            ("mysql", "SELECT SLEEP(30)"),
            ("mysql", "SELECT BENCHMARK(10000000, MD5('a'))"),
            ("mysql", "SHOW GRANTS FOR 'root'@'localhost'"),
            ("mysql", "SHOW CREATE USER 'root'@'localhost'"),
            ("mysql", "SHOW CREATE PROCEDURE my_proc"),
            ("mysql", "SHOW CREATE TABLE mysql.user"),
            ("mysql", "REPLACE INTO orders VALUES (1, 'x')"),
            ("mysql", "SELECT MASTER_POS_WAIT('bin.000001', 100)"),
            ("mysql", "SELECT SOURCE_POS_WAIT('bin.000001', 100)"),
            ("oracle", "SELECT * FROM orders FOR UPDATE"),
            ("oracle", "SELECT * FROM orders FOR UPDATE NOWAIT"),
            ("mysql", "SELECT * FROM orders LOCK IN SHARE MODE"),
            ("oracle", "SELECT DBMS_LOCK.SLEEP(10) FROM dual"),
            ("oracle", "SELECT DBMS_XMLGEN.GETXML('SELECT 1 FROM dual') FROM dual"),
            ("oracle", "SELECT UTL_URL.ESCAPE('http://example.com') FROM dual"),
            ("oracle", "SELECT UTL_HTTP.REQUEST('http://169.254.169.254/') FROM dual"),
            ("oracle", "SELECT q'[DROP TABLE users]' FROM dual"),
            ("oracle", "SELECT NQ'{hello}' FROM dual"),
            ("postgres", "SELECT pg_terminate_backend(12345)"),
            ("postgres", "SELECT pg_read_file('/etc/passwd')"),
            ("postgres", "SELECT pg_sleep(10)"),
            ("postgres", "SELECT * FROM dblink('dbname=mydb', 'SELECT 1') AS t(a int)"),
            ("postgres", "SELECT lo_create(0)"),
            ("postgres", "SELECT pg_advisory_lock(42)"),
            ("postgres", "SELECT nextval('orders_id_seq')"),
            ("postgres", "SELECT setval('orders_id_seq', 999)"),
            ("postgres", "SELECT /* outer /* nested */ comment */ 1"),
            ("postgres", "SELECT $$DROP TABLE users$$"),
            ("postgres", "SELECT $tag$DELETE FROM orders$tag$"),
            ("postgres", "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d"),
            ("oracle", "SELECT * INTO new_table FROM orders"),
            ("oracle", ""),
            ("oracle", "   ;  "),
        ]
        for dialect, sql in attacks:
            res = self.guard.validate(sql, dialect=dialect)
            self.assertFalse(res.allowed, f"Attack MUST be blocked [{dialect}]: {sql}")

    def test_sensitive_tables_blocked(self) -> None:
        custom_guard = SqlGuard(
            extra_denied_tables=["secret_db_credentials", "cmdb_db_account"],
            extra_denied_prefixes=["secret_db_", "vault_pwd_"],
        )
        sensitive_queries = [
            ("mysql", "SELECT * FROM secret_db_credentials"),
            ("mysql", "SELECT * FROM cmdb.secret_db_credentials"),
            ("mysql", "SELECT * FROM `cmdb`.`cmdb_db_account`"),
            ("mysql", "SELECT * FROM vault_pwd_history"),
            ("mysql", "SELECT user, authentication_string FROM mysql.user"),
            ("mysql", "SELECT * FROM mysql.global_priv"),
            ("oracle", "SELECT name, spare4 FROM sys.user$"),
            ("oracle", "SELECT * FROM user$"),
            ("oracle", "SELECT * FROM sys.link$"),
            ("oracle", "SELECT * FROM dba_users_with_defpwd"),
            ("postgres", "SELECT * FROM pg_authid"),
            ("postgres", "SELECT * FROM pg_catalog.pg_shadow"),
            ("sqlite", 'SELECT * FROM "secret_db_credentials"'),
        ]
        for dialect, sql in sensitive_queries:
            res = custom_guard.validate(sql, dialect=dialect)
            self.assertFalse(res.allowed, f"Sensitive table MUST be blocked [{dialect}]: {sql}")

    def test_all_curated_yaml_tools_pass_sql_guard(self) -> None:
        base_dir = Path(__file__).resolve().parent.parent
        cfg = load_app_config(base_dir)
        self.assertEqual(len(cfg.tools), 28, f"Expected 28 curated YAML tools, found {len(cfg.tools)}")
        for required_new in (
            "oracle_xplan_cursor",
            "oracle_asm_diskgroups",
            "oracle_deadlock_history",
            "oracle_lock_wait_history",
            "oracle_ash_lock_waits",
            "mysql_long_running_transactions",
            "pg_replication_slots",
        ):
            self.assertIn(required_new, cfg.tools)
        self.assertEqual(cfg.tools["mysql_replication_status"].statement_84, "SHOW REPLICA STATUS")
        for name, tool in cfg.tools.items():
            res = self.guard.validate(tool.statement, dialect=tool.kind)
            self.assertTrue(res.allowed, f"Curated tool '{name}' failed SqlGuard: {res.reason}")
            if tool.statement_11g:
                res11 = self.guard.validate(tool.statement_11g, dialect=tool.kind)
                self.assertTrue(res11.allowed, f"Curated tool '{name}' (11g) failed SqlGuard: {res11.reason}")
            if tool.statement_57:
                res57 = self.guard.validate(tool.statement_57, dialect=tool.kind)
                self.assertTrue(res57.allowed, f"Curated tool '{name}' (5.7) failed SqlGuard: {res57.reason}")
            if tool.statement_84:
                res84 = self.guard.validate(tool.statement_84, dialect=tool.kind)
                self.assertTrue(res84.allowed, f"Curated tool '{name}' (8.4) failed SqlGuard: {res84.reason}")


if __name__ == "__main__":
    unittest.main()
