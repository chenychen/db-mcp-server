# -*- coding: utf-8 -*-
"""MySQL read-only adapter (5.7 / 8.0) using pymysql.

Enforces:
- SET SESSION TRANSACTION READ ONLY
- SET SESSION MAX_EXECUTION_TIME = <ms> (MySQL 5.7.8+ / 8.0)
- Audit comment prefix /* db_mcp_ro tool=... client=... */
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Tuple

from .base import BaseAdapter, QueryResult, rows_from_cursor


def _parse_version_tuple(ver_str: str) -> Tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", ver_str or "")]
    return tuple(nums[:3]) if nums else ()


class MySQLAdapter(BaseAdapter):
    """Read-only MySQL adapter (5.7 / 8.0)."""

    def _connect(self, timeout_sec: int) -> Any:
        import pymysql

        user, password = self.source.resolve_credentials(self.base_dir)
        if not user or not password:
            raise RuntimeError(
                f"Credentials missing for MySQL source '{self.source.source_id}'. "
                "Configure password_env or credentials_file/credentials_key."
            )
        if not self.source.host:
            raise RuntimeError(f"MySQL source '{self.source.source_id}' requires 'host'")

        conn = pymysql.connect(
            host=self.source.host,
            port=self.source.port or 3306,
            user=user,
            password=password,
            database=self.source.database or None,
            charset="utf8mb4",
            connect_timeout=min(10, max(3, int(timeout_sec))),
            read_timeout=max(5, int(timeout_sec)),
            write_timeout=max(5, int(timeout_sec)),
            autocommit=True,
        )
        if not self._version_str:
            try:
                self._version_str = str(conn.get_server_info() or "")
                self._version_tuple = _parse_version_tuple(self._version_str)
            except Exception:
                pass
        return conn

    def detect_version(self, timeout_sec: int = 10) -> Tuple[int, ...]:
        if self._version_tuple:
            return self._version_tuple
        conn = self._connect(timeout_sec)
        try:
            return self._version_tuple
        finally:
            conn.close()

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
        conn = self._connect(timeout_sec)
        warnings: List[str] = []
        try:
            cur = conn.cursor()
            try:
                cur.execute("SET SESSION TRANSACTION READ ONLY")
            except Exception:
                warnings.append("SET SESSION TRANSACTION READ ONLY unsupported on server")
            try:
                cur.execute(f"SET SESSION MAX_EXECUTION_TIME = {max(1, int(timeout_sec)) * 1000}")
            except Exception:
                pass

            safe_tool = re.sub(r"[^A-Za-z0-9_.-]", "_", tool_name or "query")[:40]
            safe_client = re.sub(r"[^A-Za-z0-9_.-]", "_", client_id or "local")[:40]
            tagged_sql = f"/* db_mcp_ro tool={safe_tool} client={safe_client} */ {sql}"

            if params:
                cur.execute(tagged_sql, params)
            else:
                cur.execute(tagged_sql)

            columns, rows, truncated = rows_from_cursor(cur, max_rows=max_rows, max_cell_chars=max_cell_chars)
            cur.close()
            dur_ms = (time.perf_counter() - t0) * 1000.0
            return QueryResult(
                columns=columns,
                rows=rows,
                row_count=len(rows),
                truncated=truncated,
                duration_ms=dur_ms,
                server_version=self._version_str,
                warnings=warnings,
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
        # Prefer EXPLAIN FORMAT=TREE on MySQL 8.0+, fallback to standard EXPLAIN on 5.7
        ver = self.detect_version(timeout_sec=min(10, timeout_sec))
        if ver and ver >= (8, 0, 16):
            try:
                return self.execute_query(
                    f"EXPLAIN FORMAT=TREE {sql}",
                    max_rows=200,
                    timeout_sec=timeout_sec,
                    tool_name=tool_name,
                    client_id=client_id,
                )
            except Exception:
                pass
        return self.execute_query(
            f"EXPLAIN {sql}",
            max_rows=200,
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
        schema = owner.strip() or self.source.database
        params: Dict[str, Any] = {"tbl": object_name.strip()}
        if schema:
            schema_clause = "AND table_schema = %(schema)s"
            params["schema"] = schema
        else:
            schema_clause = "AND table_schema NOT IN ('mysql','information_schema','performance_schema','sys')"

        safe_client = re.sub(r"[^A-Za-z0-9_.-]", "_", client_id or "local")[:40]
        tag = f"/* db_mcp_ro tool=describe_object client={safe_client} */ "

        tab_sql = tag + f"""
            SELECT table_schema, table_name, engine, table_rows,
                   ROUND(data_length / 1024 / 1024, 2) AS data_mb,
                   ROUND(index_length / 1024 / 1024, 2) AS index_mb,
                   ROUND(data_free / 1024 / 1024, 2) AS free_mb,
                   table_collation, create_time, update_time
            FROM information_schema.tables
            WHERE table_name = %(tbl)s {schema_clause}
            ORDER BY table_schema
            """
        cols_sql = tag + f"""
            SELECT table_schema, ordinal_position, column_name, column_type,
                   is_nullable, column_key, column_default, extra, column_comment
            FROM information_schema.columns
            WHERE table_name = %(tbl)s {schema_clause}
            ORDER BY table_schema, ordinal_position
            """
        idx_sql = tag + f"""
            SELECT table_schema, index_name, non_unique, index_type,
                   GROUP_CONCAT(column_name ORDER BY seq_in_index SEPARATOR ', ') AS columns,
                   MAX(cardinality) AS max_cardinality
            FROM information_schema.statistics
            WHERE table_name = %(tbl)s {schema_clause}
            GROUP BY table_schema, index_name, non_unique, index_type
            ORDER BY table_schema, index_name
            """

        conn = self._connect(timeout_sec)
        try:
            cur = conn.cursor()
            try:
                cur.execute("SET SESSION TRANSACTION READ ONLY")
            except Exception:
                pass
            try:
                cur.execute(f"SET SESSION MAX_EXECUTION_TIME = {max(1, int(timeout_sec)) * 1000}")
            except Exception:
                pass

            cur.execute(tab_sql, params)
            _, tab_rows, _ = rows_from_cursor(cur, max_rows=20)

            cur.execute(cols_sql, params)
            _, col_rows, _ = rows_from_cursor(cur, max_rows=300)

            cur.execute(idx_sql, params)
            _, idx_rows, _ = rows_from_cursor(cur, max_rows=200)
            cur.close()
        finally:
            conn.close()

        return {
            "object_name": object_name.strip(),
            "owner": schema or "(auto)",
            "server_version": self._version_str,
            "table_summary": tab_rows,
            "columns": col_rows,
            "indexes": idx_rows,
        }
