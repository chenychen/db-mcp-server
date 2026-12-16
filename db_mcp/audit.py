# -*- coding: utf-8 -*-
"""Structured JSONL Audit Logger and lightweight runtime metrics."""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

from .security import redact_params


DEFAULT_AUDIT_MAX_BYTES = 50 * 1024 * 1024  # 50 MB
DEFAULT_AUDIT_BACKUP_COUNT = 10


class AuditLogger:
    """Thread-safe JSONL audit trail with size-based rotation + in-memory summary metrics."""

    def __init__(
        self,
        log_path: Path,
        max_recent: int = 200,
        max_bytes: int = DEFAULT_AUDIT_MAX_BYTES,
        backup_count: int = DEFAULT_AUDIT_BACKUP_COUNT,
    ) -> None:
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max(0, int(max_bytes))
        self.backup_count = max(0, int(backup_count))
        self._lock = threading.Lock()
        self._recent: Deque[Dict[str, Any]] = deque(maxlen=max_recent)
        self._counters: Dict[str, int] = {
            "total_calls": 0,
            "ok_calls": 0,
            "error_calls": 0,
            "blocked_calls": 0,
        }
        self._by_tool: Dict[str, int] = {}
        self._by_source: Dict[str, int] = {}
        self._started_at = time.time()

    def _rotate_if_needed_locked(self, incoming_bytes: int) -> None:
        """Rotate audit.jsonl -> .1 .. .backup_count when size exceeds max_bytes (caller holds self._lock)."""
        if self.max_bytes <= 0 or self.backup_count <= 0:
            return
        try:
            if not self.log_path.exists():
                return
            current_size = self.log_path.stat().st_size
            if current_size <= 0 or (current_size + incoming_bytes) <= self.max_bytes:
                return
            oldest = Path(f"{self.log_path}.{self.backup_count}")
            if oldest.exists():
                oldest.unlink()
            for idx in range(self.backup_count - 1, 0, -1):
                src = Path(f"{self.log_path}.{idx}")
                dst = Path(f"{self.log_path}.{idx + 1}")
                if src.exists():
                    src.replace(dst)
            self.log_path.replace(Path(f"{self.log_path}.1"))
        except OSError as exc:
            logging.error("Failed rotating audit log %s: %s", self.log_path, exc)

    @staticmethod
    def sql_hash(sql: str) -> str:
        if not sql:
            return ""
        return hashlib.sha256(sql.encode("utf-8", errors="replace")).hexdigest()[:16]

    def record(
        self,
        *,
        client_id: str,
        client_ip: str = "",
        tool_name: str,
        source_id: str = "",
        params: Optional[Dict[str, Any]] = None,
        sql: str = "",
        row_count: int = 0,
        duration_ms: float = 0.0,
        status: str = "ok",
        error: str = "",
    ) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "ts": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
            "client_id": client_id or "local",
            "client_ip": client_ip or "",
            "tool": tool_name,
            "source_id": source_id or "",
            "params": redact_params(params),
            "sql_hash": self.sql_hash(sql),
            "row_count": int(row_count),
            "duration_ms": round(float(duration_ms), 2),
            "status": status,
        }
        if error:
            entry["error"] = str(error)[:500]

        line = json.dumps(entry, ensure_ascii=False)
        line_bytes = len((line + "\n").encode("utf-8"))
        with self._lock:
            self._counters["total_calls"] += 1
            if status == "ok":
                self._counters["ok_calls"] += 1
            elif status == "blocked":
                self._counters["blocked_calls"] += 1
            else:
                self._counters["error_calls"] += 1
            self._by_tool[tool_name] = self._by_tool.get(tool_name, 0) + 1
            if source_id:
                self._by_source[source_id] = self._by_source.get(source_id, 0) + 1
            self._recent.append(entry)
            try:
                self._rotate_if_needed_locked(line_bytes)
                with self.log_path.open("a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except OSError as exc:
                logging.error("Failed writing audit log %s: %s", self.log_path, exc)
        return entry

    def get_metrics(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "uptime_sec": round(time.time() - self._started_at, 1),
                "counters": dict(self._counters),
                "by_tool": dict(self._by_tool),
                "by_source": dict(self._by_source),
                "audit_log_path": str(self.log_path),
            }

    def get_recent(self, limit: int = 20) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        with self._lock:
            items = list(self._recent)
        return items[-limit:]
