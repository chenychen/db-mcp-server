# -*- coding: utf-8 -*-
"""Core Read-Only DBA MCP Engine.

Coordinates:
- Configured database sources & lazy adapters
- Curated YAML diagnostic tools with typed parameter validation & DB version routing (Oracle 11g / MySQL 5.7)
- Gated ad-hoc read-only SQL (strictly forbidden when source.restrict_level == 'strict')
- Cross-engine EXPLAIN & object description
- Safe asset catalog lookup (optional local assets JSON, stripped of any sensitive fields)
- Dual audit logging (server JSONL + DB-side session tagging)
"""

from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .adapters import (
    BaseAdapter,
    MySQLAdapter,
    OracleAdapter,
    PostgresAdapter,
    SQLiteAdapter,
)
from .audit import AuditLogger
from .config_loader import AppConfig, CuratedToolConfig, SourceConfig, ToolParamSpec
from .security import is_sensitive_column
from .sql_guard import SqlGuard

HARD_MAX_ROWS_CEILING = 1000
HARD_MAX_TIMEOUT_CEILING = 120


class EngineError(Exception):
    """Structured error carrying blocked/error status for audit & MCP."""

    def __init__(self, message: str, status: str = "error") -> None:
        super().__init__(message)
        self.status = status


class DBAMcpEngine:
    """Thread-safe execution engine for read-only DBA operations."""

    def __init__(self, app_cfg: AppConfig, audit: AuditLogger) -> None:
        self.cfg = app_cfg
        self.audit = audit

        sec_cfg = app_cfg.server.get("security") or {}
        extra_denied = sec_cfg.get("denied_tables") or []
        extra_prefixes = sec_cfg.get("denied_table_prefixes") or []
        max_sql_len = int(sec_cfg.get("max_sql_length", 20000))
        self.max_cell_chars = int(sec_cfg.get("max_cell_chars", 2000))
        self.sql_guard = SqlGuard(
            extra_denied_tables=extra_denied,
            extra_denied_prefixes=extra_prefixes,
            max_sql_length=max_sql_len,
        )

        self._adapters: Dict[str, BaseAdapter] = {}
        for sid, scfg in app_cfg.sources.items():
            self._adapters[sid] = self._build_adapter(scfg)

    def _build_adapter(self, scfg: SourceConfig) -> BaseAdapter:
        if scfg.kind == "oracle":
            return OracleAdapter(scfg, self.cfg.base_dir)
        if scfg.kind == "mysql":
            return MySQLAdapter(scfg, self.cfg.base_dir)
        if scfg.kind == "postgres":
            return PostgresAdapter(scfg, self.cfg.base_dir)
        if scfg.kind == "sqlite":
            return SQLiteAdapter(scfg, self.cfg.base_dir)
        raise ValueError(f"Unsupported database kind: {scfg.kind}")

    def _get_source_and_adapter(self, source_id: str) -> Tuple[SourceConfig, BaseAdapter]:
        sid = str(source_id or "").strip()
        if sid in self.cfg.sources:
            return self.cfg.sources[sid], self._adapters[sid]
        # Case-insensitive fallback (DBAs frequently type ORACLE_PROD vs oracle_prod)
        low = sid.lower()
        for key, scfg in self.cfg.sources.items():
            if key.lower() == low:
                return scfg, self._adapters[key]
        # Suggest up to 15 matching aliases instead of dumping hundreds of names
        matches = [k for k in sorted(self.cfg.sources.keys()) if low and low in k.lower()][:15]
        sample = matches or sorted(self.cfg.sources.keys())[:15]
        hint = f"Closest matches: {sample}" if matches else f"Sample sources ({len(self.cfg.sources)} total): {sample}. Use list_sources(keyword=...) to search."
        raise EngineError(f"Unknown source_id '{sid}'. {hint}", status="blocked")

    def _clamp_limits(
        self,
        scfg: SourceConfig,
        req_max_rows: Optional[int] = None,
        req_timeout: Optional[int] = None,
        tool_max_rows: Optional[int] = None,
        tool_timeout: Optional[int] = None,
    ) -> Tuple[int, int]:
        base_rows = tool_max_rows if tool_max_rows is not None else scfg.max_rows
        if req_max_rows is not None:
            base_rows = min(int(req_max_rows), base_rows)
        max_rows = max(1, min(int(base_rows), HARD_MAX_ROWS_CEILING))

        base_timeout = tool_timeout if tool_timeout is not None else scfg.timeout_sec
        if req_timeout is not None:
            base_timeout = min(int(req_timeout), base_timeout)
        timeout_sec = max(1, min(int(base_timeout), HARD_MAX_TIMEOUT_CEILING))
        return max_rows, timeout_sec

    @staticmethod
    def _validate_and_coerce_params(
        specs: List[ToolParamSpec],
        raw_params: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        supplied = raw_params or {}
        if not isinstance(supplied, dict):
            raise EngineError("Tool parameters must be a JSON object", status="blocked")

        known_names = {s.name for s in specs}
        unknown = [k for k in supplied.keys() if k not in known_names]
        if unknown:
            raise EngineError(f"Unknown parameter(s): {unknown}. Allowed: {sorted(known_names)}", status="blocked")

        coerced: Dict[str, Any] = {}
        for spec in specs:
            if spec.name in supplied and supplied[spec.name] is not None:
                val = supplied[spec.name]
            elif spec.default is not None:
                val = spec.default
            elif spec.required:
                raise EngineError(f"Missing required parameter '{spec.name}'", status="blocked")
            else:
                continue

            if spec.type == "integer":
                try:
                    val = int(val)
                except (TypeError, ValueError):
                    raise EngineError(f"Parameter '{spec.name}' must be an integer", status="blocked")
                if spec.minimum is not None and val < spec.minimum:
                    raise EngineError(f"Parameter '{spec.name}' must be >= {spec.minimum}", status="blocked")
                if spec.maximum is not None and val > spec.maximum:
                    raise EngineError(f"Parameter '{spec.name}' must be <= {spec.maximum}", status="blocked")
            elif spec.type == "number":
                try:
                    val = float(val)
                except (TypeError, ValueError):
                    raise EngineError(f"Parameter '{spec.name}' must be a number", status="blocked")
                if spec.minimum is not None and val < spec.minimum:
                    raise EngineError(f"Parameter '{spec.name}' must be >= {spec.minimum}", status="blocked")
                if spec.maximum is not None and val > spec.maximum:
                    raise EngineError(f"Parameter '{spec.name}' must be <= {spec.maximum}", status="blocked")
            elif spec.type == "boolean":
                if isinstance(val, str):
                    val = val.strip().lower() in ("true", "1", "yes")
                else:
                    val = bool(val)
            else:
                val = str(val)
                if spec.pattern and not re.fullmatch(spec.pattern, val):
                    raise EngineError(
                        f"Parameter '{spec.name}' value does not match allowed pattern {spec.pattern}",
                        status="blocked",
                    )

            if spec.enum is not None and val not in spec.enum:
                raise EngineError(f"Parameter '{spec.name}' must be one of {spec.enum}", status="blocked")

            coerced[spec.name] = val

        return coerced

    # ------------------------------------------------------------------
    # Public Tool Operations
    # ------------------------------------------------------------------

    def list_sources(
        self,
        kind: str = "",
        env: str = "",
        keyword: str = "",
        limit: int = 50,
        *,
        client_id: str = "local",
        client_ip: str = "",
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        k_filter = (kind or "").strip().lower()
        e_filter = (env or "").strip().lower()
        kw_filter = (keyword or "").strip().lower()
        lim = int(limit) if limit is not None else 50
        if lim < 0:
            lim = 50
        if lim > 500:
            lim = 500

        matched: List[Dict[str, Any]] = []
        by_kind: Dict[str, int] = {}
        for scfg in self.cfg.sources.values():
            if k_filter and scfg.kind != k_filter:
                continue
            if e_filter and scfg.env.lower() != e_filter:
                continue
            if kw_filter:
                blob = f"{scfg.source_id} {scfg.description} {' '.join(scfg.tags)}".lower()
                if kw_filter not in blob:
                    continue
            by_kind[scfg.kind] = by_kind.get(scfg.kind, 0) + 1
            matched.append(scfg.public_summary())

        total = len(matched)
        returned_items = matched if (lim == 0 or total <= lim) else matched[:lim]
        truncated = len(returned_items) < total

        dur = (time.perf_counter() - t0) * 1000.0
        self.audit.record(
            client_id=client_id,
            client_ip=client_ip,
            tool_name="list_sources",
            params={"kind": k_filter, "env": e_filter, "keyword": kw_filter, "limit": lim},
            row_count=len(returned_items),
            duration_ms=dur,
            status="ok",
        )
        return {
            "count": total,
            "returned": len(returned_items),
            "truncated": truncated,
            "by_kind": by_kind,
            "sources": returned_items,
        }

    def list_diagnostic_tools(
        self,
        kind: str = "",
        tag: str = "",
        *,
        client_id: str = "local",
        client_ip: str = "",
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        k_filter = (kind or "").strip().lower()
        t_filter = (tag or "").strip().lower()
        items = []
        for tcfg in self.cfg.tools.values():
            if k_filter and tcfg.kind != k_filter:
                continue
            if t_filter and not any(t_filter in t.lower() for t in tcfg.tags):
                continue
            items.append({
                "tool_name": tcfg.name,
                "kind": tcfg.kind,
                "description": tcfg.description,
                "tags": tcfg.tags,
                "has_11g_variant": bool(tcfg.statement_11g),
                "has_mysql57_variant": bool(tcfg.statement_57),
                "has_mysql84_variant": bool(tcfg.statement_84),
                "parameters": [
                    {
                        "name": p.name,
                        "type": p.type,
                        "required": p.required,
                        "default": p.default,
                        "description": p.description,
                    }
                    for p in tcfg.parameters
                ],
            })
        dur = (time.perf_counter() - t0) * 1000.0
        self.audit.record(
            client_id=client_id,
            client_ip=client_ip,
            tool_name="list_diagnostic_tools",
            params={"kind": k_filter, "tag": t_filter},
            row_count=len(items),
            duration_ms=dur,
            status="ok",
        )
        return {"count": len(items), "tools": items}

    def _select_statement_for_version(
        self,
        tcfg: CuratedToolConfig,
        adapter: BaseAdapter,
        timeout_sec: int,
    ) -> Tuple[str, str]:
        """Choose version-compatible SQL variant (Oracle 11g / MySQL 5.7) automatically."""
        if tcfg.kind == "oracle" and tcfg.statement_11g:
            ver = adapter.get_version_tuple()
            if not ver and isinstance(adapter, OracleAdapter):
                try:
                    ver = adapter.detect_version(timeout_sec=min(10, timeout_sec))
                except Exception:
                    ver = ()
            if ver and ver < (12, 1):
                return tcfg.statement_11g, "oracle_11g"

        if tcfg.kind == "mysql" and (tcfg.statement_57 or tcfg.statement_84):
            ver = adapter.get_version_tuple()
            if not ver and isinstance(adapter, MySQLAdapter):
                try:
                    ver = adapter.detect_version(timeout_sec=min(10, timeout_sec))
                except Exception:
                    ver = ()
            if ver and ver < (8, 0) and tcfg.statement_57:
                return tcfg.statement_57, "mysql_57"
            if ver and ver >= (8, 4) and tcfg.statement_84:
                return tcfg.statement_84, "mysql_84"

        return tcfg.statement, "default"

    def run_diagnostic_tool(
        self,
        source_id: str,
        tool_name: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        max_rows: Optional[int] = None,
        client_id: str = "local",
        client_ip: str = "",
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        tname = str(tool_name or "").strip()
        sql_used = ""
        try:
            scfg, adapter = self._get_source_and_adapter(source_id)
            if tname not in self.cfg.tools:
                avail = sorted(t.name for t in self.cfg.tools.values() if t.kind == scfg.kind)
                raise EngineError(
                    f"Unknown diagnostic tool '{tname}'. Available {scfg.kind} tools: {avail}",
                    status="blocked",
                )
            tcfg = self.cfg.tools[tname]
            if tcfg.kind != scfg.kind:
                raise EngineError(
                    f"Tool '{tname}' is for '{tcfg.kind}', but source '{scfg.source_id}' is '{scfg.kind}'",
                    status="blocked",
                )

            coerced = self._validate_and_coerce_params(tcfg.parameters, params)
            eff_rows, eff_timeout = self._clamp_limits(
                scfg,
                req_max_rows=max_rows,
                tool_max_rows=tcfg.max_rows,
                tool_timeout=tcfg.timeout_sec,
            )

            sql_used, variant = self._select_statement_for_version(tcfg, adapter, eff_timeout)
            # Even curated YAML SQL must pass SqlGuard (defense in depth!)
            guard = self.sql_guard.validate(sql_used, dialect=scfg.kind)
            if not guard.allowed:
                raise EngineError(f"Curated tool SQL blocked by SqlGuard: {guard.reason}", status="blocked")

            res = adapter.execute_query(
                guard.normalized_sql,
                coerced,
                max_rows=eff_rows,
                timeout_sec=eff_timeout,
                max_cell_chars=self.max_cell_chars,
                tool_name=tname,
                client_id=client_id,
            )
            self.audit.record(
                client_id=client_id,
                client_ip=client_ip,
                tool_name=tname,
                source_id=scfg.source_id,
                params=coerced,
                sql=guard.normalized_sql,
                row_count=res.row_count,
                duration_ms=res.duration_ms,
                status="ok",
            )
            payload = res.to_dict()
            payload["source_id"] = scfg.source_id
            payload["tool_name"] = tname
            payload["sql_variant"] = variant
            return payload
        except EngineError as exc:
            self.audit.record(
                client_id=client_id,
                client_ip=client_ip,
                tool_name=tname or "run_diagnostic_tool",
                source_id=str(source_id or ""),
                params=params,
                sql=sql_used,
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                status=exc.status,
                error=str(exc),
            )
            raise
        except Exception as exc:
            self.audit.record(
                client_id=client_id,
                client_ip=client_ip,
                tool_name=tname or "run_diagnostic_tool",
                source_id=str(source_id or ""),
                params=params,
                sql=sql_used,
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                status="error",
                error=str(exc),
            )
            raise EngineError(f"Database execution error on '{source_id}' ({tname}): {exc}", status="error") from exc

    def execute_readonly_sql(
        self,
        source_id: str,
        sql: str,
        *,
        max_rows: Optional[int] = None,
        timeout_sec: Optional[int] = None,
        client_id: str = "local",
        client_ip: str = "",
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            scfg, adapter = self._get_source_and_adapter(source_id)
            if scfg.restrict_level != "readonly_sql":
                raise EngineError(
                    f"Ad-hoc SQL is disabled on source '{scfg.source_id}' (restrict_level='{scfg.restrict_level}'). "
                    "Use list_diagnostic_tools + run_diagnostic_tool, or explicitly enable restrict_level: readonly_sql in sources.yaml.",
                    status="blocked",
                )

            guard = self.sql_guard.validate(sql, dialect=scfg.kind, allow_explain=False)
            if not guard.allowed:
                raise EngineError(f"SQL blocked by read-only firewall: {guard.reason}", status="blocked")

            eff_rows, eff_timeout = self._clamp_limits(
                scfg,
                req_max_rows=max_rows,
                req_timeout=timeout_sec,
            )
            res = adapter.execute_query(
                guard.normalized_sql,
                None,
                max_rows=eff_rows,
                timeout_sec=eff_timeout,
                max_cell_chars=self.max_cell_chars,
                tool_name="execute_readonly_sql",
                client_id=client_id,
            )
            self.audit.record(
                client_id=client_id,
                client_ip=client_ip,
                tool_name="execute_readonly_sql",
                source_id=scfg.source_id,
                params={"max_rows": eff_rows, "timeout_sec": eff_timeout},
                sql=guard.normalized_sql,
                row_count=res.row_count,
                duration_ms=res.duration_ms,
                status="ok",
            )
            payload = res.to_dict()
            payload["source_id"] = scfg.source_id
            payload["restrict_level"] = scfg.restrict_level
            return payload
        except EngineError as exc:
            self.audit.record(
                client_id=client_id,
                client_ip=client_ip,
                tool_name="execute_readonly_sql",
                source_id=str(source_id or ""),
                sql=str(sql or ""),
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                status=exc.status,
                error=str(exc),
            )
            raise
        except Exception as exc:
            self.audit.record(
                client_id=client_id,
                client_ip=client_ip,
                tool_name="execute_readonly_sql",
                source_id=str(source_id or ""),
                sql=str(sql or ""),
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                status="error",
                error=str(exc),
            )
            raise EngineError(f"Database query error on '{source_id}': {exc}", status="error") from exc

    def explain_query(
        self,
        source_id: str,
        sql: str,
        *,
        timeout_sec: Optional[int] = None,
        client_id: str = "local",
        client_ip: str = "",
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            scfg, adapter = self._get_source_and_adapter(source_id)
            guard = self.sql_guard.validate(sql, dialect=scfg.kind, allow_explain=False)
            if not guard.allowed:
                raise EngineError(f"EXPLAIN target SQL blocked by read-only firewall: {guard.reason}", status="blocked")
            if guard.first_verb not in ("SELECT", "WITH"):
                raise EngineError("explain_query only accepts SELECT or WITH ... SELECT statements", status="blocked")

            _, eff_timeout = self._clamp_limits(scfg, req_timeout=timeout_sec)
            res = adapter.explain_query(
                guard.normalized_sql,
                timeout_sec=eff_timeout,
                tool_name="explain_query",
                client_id=client_id,
            )
            self.audit.record(
                client_id=client_id,
                client_ip=client_ip,
                tool_name="explain_query",
                source_id=scfg.source_id,
                sql=guard.normalized_sql,
                row_count=res.row_count,
                duration_ms=res.duration_ms,
                status="ok",
            )
            payload = res.to_dict()
            payload["source_id"] = scfg.source_id
            payload["mode"] = "non_executing_explain"
            return payload
        except EngineError as exc:
            self.audit.record(
                client_id=client_id,
                client_ip=client_ip,
                tool_name="explain_query",
                source_id=str(source_id or ""),
                sql=str(sql or ""),
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                status=exc.status,
                error=str(exc),
            )
            raise
        except Exception as exc:
            self.audit.record(
                client_id=client_id,
                client_ip=client_ip,
                tool_name="explain_query",
                source_id=str(source_id or ""),
                sql=str(sql or ""),
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                status="error",
                error=str(exc),
            )
            raise EngineError(f"EXPLAIN failed on '{source_id}': {exc}", status="error") from exc

    def describe_object(
        self,
        source_id: str,
        object_name: str,
        owner: str = "",
        *,
        client_id: str = "local",
        client_ip: str = "",
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        obj = str(object_name or "").strip()
        own = str(owner or "").strip()
        try:
            scfg, adapter = self._get_source_and_adapter(source_id)
            if not obj or not re.fullmatch(r"[A-Za-z0-9_$#]+", obj):
                raise EngineError("object_name must be a valid single identifier (letters/digits/_/$)", status="blocked")
            if own and not re.fullmatch(r"[A-Za-z0-9_$#]+", own):
                raise EngineError("owner must be a valid single identifier", status="blocked")
            # Block describing denied sensitive tables too (using the source's actual dialect)
            probe_sql = f"SELECT 1 FROM {own + '.' if own else ''}{obj}"
            guard = self.sql_guard.validate(probe_sql, dialect=scfg.kind)
            if not guard.allowed:
                raise EngineError(guard.reason, status="blocked")

            _, eff_timeout = self._clamp_limits(scfg)
            info = adapter.describe_object(obj, own, timeout_sec=eff_timeout, client_id=client_id)
            dur = (time.perf_counter() - t0) * 1000.0
            self.audit.record(
                client_id=client_id,
                client_ip=client_ip,
                tool_name="describe_object",
                source_id=scfg.source_id,
                params={"object_name": obj, "owner": own},
                row_count=len(info.get("columns") or []),
                duration_ms=dur,
                status="ok",
            )
            info["source_id"] = scfg.source_id
            return info
        except EngineError as exc:
            self.audit.record(
                client_id=client_id,
                client_ip=client_ip,
                tool_name="describe_object",
                source_id=str(source_id or ""),
                params={"object_name": obj, "owner": own},
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                status=exc.status,
                error=str(exc),
            )
            raise
        except Exception as exc:
            self.audit.record(
                client_id=client_id,
                client_ip=client_ip,
                tool_name="describe_object",
                source_id=str(source_id or ""),
                params={"object_name": obj, "owner": own},
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                status="error",
                error=str(exc),
            )
            raise EngineError(f"describe_object failed on '{source_id}': {exc}", status="error") from exc

    def search_assets(
        self,
        keyword: str,
        db_type: str = "",
        limit: int = 30,
        *,
        client_id: str = "local",
        client_ip: str = "",
    ) -> Dict[str, Any]:
        """Search local asset metadata JSON (configured via assets.inventory_json) safely (strips sensitive fields)."""
        t0 = time.perf_counter()
        kw = str(keyword or "").strip().lower()
        dt = str(db_type or "").strip().lower()
        lim = max(1, min(int(limit or 30), 100))

        assets_cfg = self.cfg.server.get("assets") or {}
        asset_file = str(assets_cfg.get("inventory_json") or "").strip()
        if not asset_file:
            return {"count": 0, "message": "assets.inventory_json is not configured in config/server.yaml", "items": []}

        path = Path(asset_file)
        if not path.is_absolute():
            path = (self.cfg.base_dir / path).resolve()
        if not path.exists():
            return {"count": 0, "message": f"Asset inventory file not found: {path}", "items": []}

        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            records = raw if isinstance(raw, list) else (raw.get("data") or raw.get("items") or [])
        except Exception as exc:
            raise EngineError(f"Failed loading asset inventory file: {exc}", status="error") from exc

        safe_fields = (
            "db_name", "name", "db_type", "env_type", "version", "ha_type",
            "vip", "scan_ip", "port", "description", "failure_impact", "cluster_name", "site",
        )
        matched: List[Dict[str, Any]] = []
        for rec in records:
            if not isinstance(rec, dict):
                continue
            if dt and dt not in str(rec.get("db_type") or "").lower():
                continue
            blob = " ".join(
                str(rec.get(f) or "") for f in safe_fields
            ).lower()
            if kw and kw not in blob:
                continue
            clean = {
                k: v for k, v in rec.items()
                if k in safe_fields and not is_sensitive_column(k)
            }
            matched.append(clean)
            if len(matched) >= lim:
                break

        dur = (time.perf_counter() - t0) * 1000.0
        self.audit.record(
            client_id=client_id,
            client_ip=client_ip,
            tool_name="search_assets",
            params={"keyword": kw, "db_type": dt, "limit": lim},
            row_count=len(matched),
            duration_ms=dur,
            status="ok",
        )
        return {"count": len(matched), "items": matched}

    def server_status(self, *, client_id: str = "local", client_ip: str = "") -> Dict[str, Any]:
        metrics = self.audit.get_metrics()
        self.audit.record(
            client_id=client_id,
            client_ip=client_ip,
            tool_name="server_status",
            row_count=1,
            status="ok",
        )
        by_kind: Dict[str, int] = {}
        all_summaries: List[Dict[str, Any]] = []
        for s in self.cfg.sources.values():
            by_kind[s.kind] = by_kind.get(s.kind, 0) + 1
            if len(all_summaries) < 20:
                all_summaries.append(s.public_summary())
        return {
            "status": "ok",
            "sources_count": len(self.cfg.sources),
            "sources_by_kind": by_kind,
            "sources_truncated": len(self.cfg.sources) > len(all_summaries),
            "curated_tools_count": len(self.cfg.tools),
            "sources": all_summaries,
            "metrics": metrics,
        }
