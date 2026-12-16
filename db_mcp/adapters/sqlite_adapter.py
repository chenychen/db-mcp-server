# -*- coding: utf-8 -*-
"""SQLite read-only adapter (URI mode=ro + PRAGMA query_only=ON) for zero-dependency demo & CI testing."""

from __future__ import annotations

import os
import sqlite3
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, Optional

from .base import BaseAdapter, QueryResult, rows_from_cursor


class SQLiteAdapter(BaseAdapter):
    """Read-only SQLite adapter (enforces URI mode=ro + PRAGMA query_only=ON)."""

    def _resolve_db_path(self) -> Path:
        raw = self.source.sqlite_path or self.source.database
        if not raw:
            raise RuntimeError(f"SQLite source '{self.source.source_id}' requires 'sqlite_path'")
        p = Path(raw)
        if not p.is_absolute():
            # Use os.path.abspath instead of Path.resolve() so Windows mapped drives (e.g. E:\...)
            # are not forced into UNC paths (\\host\share\...) unless base_dir itself is UNC.
            p = Path(os.path.abspath(str(self.base_dir / p)))
        if not p.exists():
            raise FileNotFoundError(f"SQLite database file not found: {p}")
        return p

    @staticmethod
    def _build_readonly_uri(db_path: Path) -> str:
        posix_path = db_path.as_posix()
        # Percent-encode spaces, Unicode, '?', '#', '%' while preserving '/' and Windows drive ':'
        quoted = urllib.parse.quote(posix_path, safe="/:")
        if quoted.startswith("//") and not quoted.startswith("///"):
            # Windows UNC path (//host/share/...) requires 4 slashes (empty authority) in SQLite URI
            return f"file://{quoted}?mode=ro"
        return f"file:{quoted}?mode=ro"

    def _connect(self, timeout_sec: int) -> sqlite3.Connection:
        db_path = self._resolve_db_path()
        uri = self._build_readonly_uri(db_path)
        conn = sqlite3.connect(uri, uri=True, timeout=max(1, int(timeout_sec)))
        conn.execute("PRAGMA query_only = ON")
        if not self._version_str:
            self._version_str = f"SQLite {sqlite3.sqlite_version}"
            self._version_tuple = tuple(int(x) for x in sqlite3.sqlite_version.split(".")[:3])
        return conn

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
        deadline = time.monotonic() + max(1, int(timeout_sec))

        def _progress_abort() -> int:
            return 1 if time.monotonic() > deadline else 0

        conn.set_progress_handler(_progress_abort, 10000)
        try:
            cur = conn.cursor()
            if params:
                cur.execute(sql, params)
            else:
                cur.execute(sql)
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
        return self.execute_query(
            f"EXPLAIN QUERY PLAN {sql}",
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
        safe_name = object_name.strip().replace('"', '""')
        conn = self._connect(timeout_sec)
        try:
            cur = conn.cursor()
            cur.execute("SELECT type, name, sql FROM sqlite_master WHERE lower(name) = lower(?)", (object_name.strip(),))
            _, tab_rows, _ = rows_from_cursor(cur, max_rows=10)
            cur.execute(f'PRAGMA table_info("{safe_name}")')
            _, col_rows, _ = rows_from_cursor(cur, max_rows=200)
            cur.execute(f'PRAGMA index_list("{safe_name}")')
            _, idx_rows, _ = rows_from_cursor(cur, max_rows=100)
            return {
                "object_name": object_name.strip(),
                "owner": "main",
                "server_version": self._version_str,
                "table_summary": tab_rows,
                "columns": col_rows,
                "indexes": idx_rows,
            }
        finally:
            conn.close()
