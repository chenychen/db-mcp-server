# -*- coding: utf-8 -*-
"""Base read-only database adapter interface and safe result serialization."""

from __future__ import annotations

import datetime
import decimal
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..config_loader import SourceConfig
from ..security import redact_value


@dataclass
class QueryResult:
    columns: List[str]
    rows: List[Dict[str, Any]]
    row_count: int
    truncated: bool = False
    duration_ms: float = 0.0
    server_version: str = ""
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "columns": self.columns,
            "row_count": self.row_count,
            "truncated": self.truncated,
            "duration_ms": round(self.duration_ms, 2),
            "server_version": self.server_version,
            "warnings": self.warnings,
            "rows": self.rows,
        }


def serialize_cell(val: Any, col_name: str = "", max_chars: int = 2000) -> Any:
    """Safely convert database driver types (LOB/Decimal/datetime/bytes) to JSON-safe values + redact secrets."""
    if val is None:
        return None
    # Oracle LOB objects expose .read()
    if hasattr(val, "read") and callable(val.read):
        try:
            # Read bounded slice to avoid OOM on huge CLOB/BLOB
            raw = val.read(1, max_chars + 64) if hasattr(val, "size") else val.read(max_chars + 64)
            if isinstance(raw, bytes):
                val = f"<BLOB len~{len(raw)} bytes>"
            else:
                val = str(raw)
        except Exception:
            val = "<LOB unreadable>"
    elif isinstance(val, (bytes, bytearray, memoryview)):
        b = bytes(val)
        try:
            val = b.decode("utf-8")
        except UnicodeDecodeError:
            val = f"<BYTES hex={b[:32].hex()} len={len(b)}>"
    elif isinstance(val, decimal.Decimal):
        val = int(val) if val == val.to_integral_value() else float(val)
    elif isinstance(val, (datetime.datetime, datetime.date, datetime.time)):
        val = val.isoformat()
    return redact_value(val, col_name=col_name, max_chars=max_chars)


def rows_from_cursor(
    cursor: Any,
    max_rows: int,
    max_cell_chars: int = 2000,
) -> Tuple[List[str], List[Dict[str, Any]], bool]:
    """Fetch at most max_rows (+1 probe for truncation) and return (columns, dict_rows, truncated)."""
    desc = cursor.description or []
    columns = [str(d[0]) for d in desc]
    if not columns:
        return [], [], False

    fetched = cursor.fetchmany(max_rows + 1)
    truncated = len(fetched) > max_rows
    if truncated:
        fetched = fetched[:max_rows]

    out_rows: List[Dict[str, Any]] = []
    for raw_row in fetched:
        row_dict: Dict[str, Any] = {}
        for col, val in zip(columns, raw_row):
            row_dict[col] = serialize_cell(val, col_name=col, max_chars=max_cell_chars)
        out_rows.append(row_dict)
    return columns, out_rows, truncated


class BaseAdapter(ABC):
    """Abstract base class for read-only database adapters."""

    def __init__(self, source: SourceConfig, base_dir: Path) -> None:
        self.source = source
        self.base_dir = base_dir
        self._version_str: str = ""
        self._version_tuple: Tuple[int, ...] = ()

    @abstractmethod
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
        """Execute a strictly read-only query and return QueryResult."""

    @abstractmethod
    def explain_query(
        self,
        sql: str,
        *,
        timeout_sec: int = 30,
        tool_name: str = "explain_query",
        client_id: str = "local",
    ) -> QueryResult:
        """Return read-only execution plan without executing DML/ANALYZE."""

    @abstractmethod
    def describe_object(
        self,
        object_name: str,
        owner: str = "",
        *,
        timeout_sec: int = 30,
        client_id: str = "local",
    ) -> Dict[str, Any]:
        """Return columns, indexes, and storage summary for a table/view."""

    def get_version_tuple(self) -> Tuple[int, ...]:
        return self._version_tuple

    def get_version_str(self) -> str:
        return self._version_str
