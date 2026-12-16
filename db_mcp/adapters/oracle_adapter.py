# -*- coding: utf-8 -*-
"""Oracle read-only adapter (11.2.0.4 / 12c / 19c) using python-oracledb thick mode.

Features:
- Automatic Oracle Instant Client thick-mode probing (Windows + Linux) so 11g & SHA-256 verifiers work seamlessly.
- Supports both tnsnames.ora aliases and host:port/service_name DSNs.
- Tags every session via DBMS_APPLICATION_INFO (MODULE='DB_MCP_RO', ACTION=<tool>) & client_identifier for Unified Audit.
- Enforces conn.call_timeout and read-only session behavior.
- Detects server version tuple (e.g., (11, 2, 0, 4)) for automatic 11g SQL variant routing.
"""

from __future__ import annotations

import glob
import logging
import os
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .base import BaseAdapter, QueryResult, rows_from_cursor

_THICK_LOCK = threading.Lock()
_THICK_STATE: Optional[str] = None  # None=uninit, ""=PATH, "<dir>"=dir, "thin"=fallback


def _dir_has_oci(path: str) -> bool:
    if not path or not os.path.isdir(path):
        return False
    if os.name == "nt":
        return os.path.exists(os.path.join(path, "oci.dll"))
    return any(
        os.path.exists(os.path.join(path, lib))
        for lib in ("libclntsh.so", "libclntsh.so.19.1", "libclntsh.so.21.1", "libclntsh.dylib")
    )


def _probe_oracle_client_dirs(explicit_dir: str = "") -> List[str]:
    cands: List[str] = []
    if explicit_dir:
        cands.append(explicit_dir)
    for ev in ("ORACLE_CLIENT_LIB_DIR", "OCI_LIB_DIR", "ORACLE_CLIENT_DIR"):
        v = os.environ.get(ev, "").strip().strip('"')
        if v:
            cands.append(v)
    oh = os.environ.get("ORACLE_HOME", "").strip().strip('"')
    if oh:
        cands.extend([oh, os.path.join(oh, "bin"), os.path.join(oh, "lib")])

    patterns = [
        r"C:\app\*\product\*\client_*\BIN",
        r"C:\app\*\product\*\client_*\bin",
        r"C:\app\*\product\*\instantclient*",
        r"C:\oracle\instantclient*",
        r"D:\oracle\instantclient*",
        "/usr/lib/oracle/*/client64/lib",
        "/opt/oracle/instantclient*",
    ]
    for pat in patterns:
        try:
            cands.extend(glob.glob(pat))
        except Exception:
            pass

    for entry in os.environ.get("PATH", "").split(os.pathsep):
        entry = entry.strip().strip('"')
        if _dir_has_oci(entry):
            cands.append(entry)

    seen = set()
    uniq: List[str] = []
    for c in cands:
        key = c.lower().rstrip("\\/")
        if c and key not in seen:
            seen.add(key)
            uniq.append(c)
    return uniq


def _ensure_oracle_client(explicit_dir: str = "", want_thick: bool = True) -> Any:
    import oracledb

    global _THICK_STATE
    if not want_thick:
        return oracledb
    with _THICK_LOCK:
        if _THICK_STATE is not None:
            return oracledb
        for cand in _probe_oracle_client_dirs(explicit_dir):
            if not _dir_has_oci(cand):
                continue
            try:
                oracledb.init_oracle_client(lib_dir=cand)
                _THICK_STATE = cand
                logging.info("Oracle thick mode enabled via %s", cand)
                return oracledb
            except Exception as exc:
                logging.warning("oracledb.init_oracle_client(%s) failed: %s", cand, exc)
        try:
            oracledb.init_oracle_client()
            _THICK_STATE = ""
            logging.info("Oracle thick mode enabled via system library path")
        except Exception as exc:
            _THICK_STATE = "thin"
            logging.warning("Oracle thick mode unavailable (%s); falling back to thin mode", exc)
    return oracledb


def _parse_version_tuple(ver_str: str) -> Tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", ver_str or "")]
    return tuple(nums[:4]) if nums else ()


class OracleAdapter(BaseAdapter):
    """Read-only Oracle adapter supporting 11g / 12c / 19c."""

    def _connect(self, timeout_sec: int, tool_name: str, client_id: str) -> Any:
        oracledb = _ensure_oracle_client(
            explicit_dir=self.source.oracle_lib_dir,
            want_thick=self.source.oracle_thick_mode,
        )
        user, password = self.source.resolve_credentials(self.base_dir)
        if not user or not password:
            raise RuntimeError(
                f"Credentials missing for Oracle source '{self.source.source_id}'. "
                "Configure password_env or credentials_file/credentials_key."
            )

        dsn = self.source.dsn
        if not dsn:
            if not (self.source.host and self.source.service_name):
                raise RuntimeError(f"Oracle source '{self.source.source_id}' requires 'dsn' or 'host'+'service_name'")
            port = self.source.port or 1521
            dsn = f"{self.source.host}:{port}/{self.source.service_name}"

        conn = oracledb.connect(user=user, password=password, dsn=dsn)
        try:
            conn.call_timeout = max(1, int(timeout_sec)) * 1000
        except Exception:
            pass

        # Tag Oracle session for Unified Audit / v$session traceability (Oracle SQLcl MCP pattern)
        try:
            conn.module = "DB_MCP_RO"
            conn.action = (tool_name or "query")[:32]
            conn.client_identifier = (client_id or "local")[:64]
        except Exception:
            pass

        if not self._version_str:
            try:
                self._version_str = str(getattr(conn, "version", "") or "")
                self._version_tuple = _parse_version_tuple(self._version_str)
            except Exception:
                pass

        return conn

    def detect_version(self, timeout_sec: int = 10) -> Tuple[int, ...]:
        if self._version_tuple:
            return self._version_tuple
        conn = self._connect(timeout_sec, "version_probe", "system")
        try:
            return self._version_tuple
        finally:
            conn.close()

    @staticmethod
    def _tag_sql(sql: str, tool_name: str, client_id: str) -> str:
        safe_tool = re.sub(r"[^A-Za-z0-9_.-]", "_", tool_name or "query")[:40]
        safe_client = re.sub(r"[^A-Za-z0-9_.-]", "_", client_id or "local")[:40]
        return f"/* db_mcp_ro tool={safe_tool} client={safe_client} */ {sql}"

    @staticmethod
    def _filter_bind_params(sql: str, bind_params: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        if not bind_params:
            return {}
        used_names = set(re.findall(r":([A-Za-z_][A-Za-z0-9_]*)", sql))
        used_lower = {u.lower(): u for u in used_names}
        return {
            used_lower[k.lower()]: v
            for k, v in bind_params.items()
            if k.lower() in used_lower
        }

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
        conn = self._connect(timeout_sec, tool_name, client_id)
        warnings: List[str] = []
        try:
            cur = conn.cursor()
            cur.arraysize = min(max(10, max_rows), 200)
            # Enforce transaction-level read-only where supported
            try:
                cur.execute("SET TRANSACTION READ ONLY")
            except Exception:
                warnings.append("SET TRANSACTION READ ONLY skipped by database state")

            tagged_sql = self._tag_sql(sql, tool_name, client_id)
            filtered = self._filter_bind_params(sql, params)
            if filtered:
                cur.execute(tagged_sql, filtered)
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
            try:
                conn.rollback()
            except Exception:
                pass
            conn.close()

    def explain_query(
        self,
        sql: str,
        *,
        timeout_sec: int = 30,
        tool_name: str = "explain_query",
        client_id: str = "local",
    ) -> QueryResult:
        t0 = time.perf_counter()
        stmt_id = "MCP_" + uuid.uuid4().hex[:16].upper()
        conn = self._connect(timeout_sec, tool_name, client_id)
        try:
            cur = conn.cursor()
            cur.execute(f"EXPLAIN PLAN SET STATEMENT_ID = '{stmt_id}' FOR {sql}")
            cur.execute(
                "SELECT PLAN_TABLE_OUTPUT FROM TABLE(DBMS_XPLAN.DISPLAY(NULL, :sid, 'TYPICAL'))",
                {"sid": stmt_id},
            )
            columns, rows, truncated = rows_from_cursor(cur, max_rows=500, max_cell_chars=2000)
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
            try:
                conn.rollback()
            except Exception:
                pass
            conn.close()

    def describe_object(
        self,
        object_name: str,
        owner: str = "",
        *,
        timeout_sec: int = 30,
        client_id: str = "local",
    ) -> Dict[str, Any]:
        obj_upper = object_name.strip().upper()
        own_upper = owner.strip().upper()

        where_owner = "AND owner = :owner" if own_upper else "AND owner NOT IN ('SYS','SYSTEM','OUTLN','DBSNMP','XDB','WMSYS','CTXSYS','MDSYS')"
        params: Dict[str, Any] = {"obj": obj_upper}
        if own_upper:
            params["owner"] = own_upper

        cols_sql = f"""
            SELECT owner, table_name, column_id, column_name, data_type, data_length,
                   data_precision, data_scale, nullable, num_distinct, num_nulls
            FROM dba_tab_columns
            WHERE table_name = :obj {where_owner}
            ORDER BY owner, column_id
            """
        idx_sql = f"""
            SELECT i.owner, i.index_name, i.index_type, i.uniqueness, i.status,
                   i.partitioned, i.blevel, i.leaf_blocks, i.clustering_factor, i.last_analyzed,
                   LISTAGG(ic.column_name, ', ') WITHIN GROUP (ORDER BY ic.column_position) AS columns
            FROM dba_indexes i
            JOIN dba_ind_columns ic
              ON i.owner = ic.index_owner AND i.index_name = ic.index_name
            WHERE i.table_name = :obj {"AND i.table_owner = :owner" if own_upper else ""}
            GROUP BY i.owner, i.index_name, i.index_type, i.uniqueness, i.status,
                     i.partitioned, i.blevel, i.leaf_blocks, i.clustering_factor, i.last_analyzed
            ORDER BY i.owner, i.index_name
            """
        tab_sql = f"""
            SELECT owner, table_name, tablespace_name, partitioned, num_rows, blocks,
                   avg_row_len, last_analyzed, compression
            FROM dba_tables
            WHERE table_name = :obj {where_owner}
            ORDER BY owner
            """

        conn = self._connect(timeout_sec, "describe_object", client_id)
        try:
            cur = conn.cursor()
            cur.arraysize = 200
            try:
                cur.execute("SET TRANSACTION READ ONLY")
            except Exception:
                pass

            cur.execute(self._tag_sql(cols_sql, "describe_object", client_id), self._filter_bind_params(cols_sql, params))
            _, col_rows, _ = rows_from_cursor(cur, max_rows=300)

            cur.execute(self._tag_sql(idx_sql, "describe_object", client_id), self._filter_bind_params(idx_sql, params))
            _, idx_rows, _ = rows_from_cursor(cur, max_rows=200)

            cur.execute(self._tag_sql(tab_sql, "describe_object", client_id), self._filter_bind_params(tab_sql, params))
            _, tab_rows, _ = rows_from_cursor(cur, max_rows=20)
            cur.close()
        finally:
            try:
                conn.rollback()
            except Exception:
                pass
            conn.close()

        return {
            "object_name": obj_upper,
            "owner": own_upper or "(auto)",
            "server_version": self._version_str,
            "table_summary": tab_rows,
            "columns": col_rows,
            "indexes": idx_rows,
        }
