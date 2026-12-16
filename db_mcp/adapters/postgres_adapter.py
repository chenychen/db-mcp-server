# -*- coding: utf-8 -*-
"""PostgreSQL read-only adapter (PG 14–17) supporting psycopg3 or psycopg2.

Enforces:
- default_transaction_read_only = on
- statement_timeout = <ms>ms
- application_name = db_mcp_ro:<tool> (shows in pg_stat_activity & PG logs)
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Tuple

from .base import BaseAdapter, QueryResult, rows_from_cursor


def _load_pg_driver() -> Tuple[str, Any]:
    try:
        import psycopg  # type: ignore
        return "psycopg3", psycopg
    except ImportError:
        pass
    try:
        import psycopg2  # type: ignore
        return "psycopg2", psycopg2
    except ImportError:
        raise RuntimeError(
            "PostgreSQL driver not installed. Install 'psycopg[binary]' or 'psycopg2-binary'."
        )


def _parse_version_tuple(ver_str: str) -> Tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", ver_str or "")]
    return tuple(nums[:3]) if nums else ()


class PostgresAdapter(BaseAdapter):
    """Read-only PostgreSQL adapter."""

    def _connect(self, timeout_sec: int, tool_name: str, client_id: str) -> Tuple[str, Any]:
        drv_name, drv = _load_pg_driver()
        user, password = self.source.resolve_credentials(self.base_dir)
        if not user or not password:
            raise RuntimeError(
                f"Credentials missing for PostgreSQL source '{self.source.source_id}'. "
                "Configure password_env or credentials_file/credentials_key."
            )
        if not self.source.host:
            raise RuntimeError(f"PostgreSQL source '{self.source.source_id}' requires 'host'")

        safe_app = re.sub(r"[^A-Za-z0-9_.:-]", "_", f"db_mcp_ro:{tool_name}:{client_id}")[:60]
        timeout_ms = max(1, int(timeout_sec)) * 1000
        options = f"-c default_transaction_read_only=on -c statement_timeout={timeout_ms}"

        conn = drv.connect(
            host=self.source.host,
            port=self.source.port or 5432,
            dbname=self.source.database or "postgres",
            user=user,
            password=password,
            connect_timeout=min(10, max(3, int(timeout_sec))),
            application_name=safe_app,
            options=options,
        )
        try:
            conn.set_session(readonly=True, autocommit=True)
        except Exception:
            try:
                conn.autocommit = True
            except Exception:
                pass
        return drv_name, conn

    def execute_query(
        self,
        sql: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        max_rows: int = 200,
        timeout_sec: int = 30,
        max_cell_chars: int = 2000,
        tool_name: str = "query",
        client_id: str = "local",
    ) -> QueryResult:
        t0 = time.perf_counter()
        _, conn = self._connect(timeout_sec, tool_name, client_id)
        try:
            with conn.cursor() as cur:
                if not self._version_str:
                    cur.execute("SHOW server_version")
                    row = cur.fetchone()
                    if row:
                        self._version_str = str(row[0])
                        self._version_tuple = _parse_version_tuple(self._version_str)
                if params:
                    cur.execute(sql, params)
                else:
                    cur.execute(sql)
                columns, rows, truncated = rows_from_cursor(cur, max_rows=max_rows, max_cell_chars=max_cell_chars)
            dur_ms = (time.perf_counter() - t0) * 1000.0
            return QueryResult(
                columns=columns,
                rows=rows,
                row_count=len(rows),
                truncated=truncated,
                duration_ms=dur_ms,
                server_version=self._version_str,
            )
        finally:
            conn.close()

    def explain_query(
        self,
        sql: str,
        *,
        timeout_sec: int = 30,
        tool_name: str = "explain_query",
        client_id: str = "local",
    ) -> QueryResult:
        # Strictly EXPLAIN (COSTS, VERBOSE) without ANALYZE!
        return self.execute_query(
            f"EXPLAIN (COSTS, VERBOSE, FORMAT TEXT) {sql}",
            max_rows=500,
            timeout_sec=timeout_sec,
            tool_name=tool_name,
            client_id=client_id,
        )

    def describe_object(
        self,
        object_name: str,
        owner: str = "",
        *,
        timeout_sec: int = 30,
        client_id: str = "local",
    ) -> Dict[str, Any]:
        schema = owner.strip() or "public"
        params = {"tbl": object_name.strip(), "schema": schema}

        tab_sql = """
            SELECT n.nspname AS schema_name, c.relname AS table_name,
                   pg_size_pretty(pg_total_relation_size(c.oid)) AS total_size,
                   pg_size_pretty(pg_relation_size(c.oid)) AS table_size,
                   pg_size_pretty(pg_indexes_size(c.oid)) AS indexes_size,
                   s.n_live_tup, s.n_dead_tup, s.last_vacuum, s.last_autovacuum, s.last_analyze
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid
            WHERE c.relname = %(tbl)s AND n.nspname = %(schema)s
            """
        cols_sql = """
            SELECT ordinal_position, column_name, data_type, is_nullable, column_default
            FROM information_schema.columns
            WHERE table_schema = %(schema)s AND table_name = %(tbl)s
            ORDER BY ordinal_position
            """
        idx_sql = """
            SELECT indexname, indexdef
            FROM pg_indexes
            WHERE schemaname = %(schema)s AND tablename = %(tbl)s
            ORDER BY indexname
            """

        _, conn = self._connect(timeout_sec, "describe_object", client_id)
        try:
            with conn.cursor() as cur:
                if not self._version_str:
                    cur.execute("SHOW server_version")
                    row = cur.fetchone()
                    if row:
                        self._version_str = str(row[0])
                        self._version_tuple = _parse_version_tuple(self._version_str)

                cur.execute(tab_sql, params)
                _, tab_rows, _ = rows_from_cursor(cur, max_rows=10)

                cur.execute(cols_sql, params)
                _, col_rows, _ = rows_from_cursor(cur, max_rows=300)

                cur.execute(idx_sql, params)
                _, idx_rows, _ = rows_from_cursor(cur, max_rows=200)
        finally:
            conn.close()

        return {
            "object_name": object_name.strip(),
            "owner": schema,
            "server_version": self._version_str,
            "table_summary": tab_rows,
            "columns": col_rows,
            "indexes": idx_rows,
        }
