# -*- coding: utf-8 -*-
"""Declarative YAML configuration loader (Google genai-toolbox + Oracle SQLcl MCP style).

Supports:
- ${ENV_VAR} and ${ENV_VAR:-default} substitution
- External credentials JSON lookup (via DB_CREDENTIALS_FILE) without storing plaintext passwords in YAML
- Source definitions (Oracle / MySQL / PostgreSQL / SQLite)
- Curated diagnostic tool definitions with typed parameters & Oracle 11g version variants
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-(.*?))?\}")


def expand_env_vars(obj: Any) -> Any:
    """Recursively expand ${VAR} and ${VAR:-default} in strings."""
    if isinstance(obj, str):
        def _repl(match: re.Match) -> str:
            var_name = match.group(1)
            default_val = match.group(2)
            val = os.environ.get(var_name)
            if val is not None and val != "":
                return val
            return default_val if default_val is not None else ""
        return ENV_VAR_RE.sub(_repl, obj)
    if isinstance(obj, list):
        return [expand_env_vars(x) for x in obj]
    if isinstance(obj, dict):
        return {k: expand_env_vars(v) for k, v in obj.items()}
    return obj


@dataclass
class SourceConfig:
    source_id: str
    kind: str                          # oracle | mysql | postgres | sqlite
    description: str = ""
    env: str = "prod"                  # prod | staging | dev | demo
    restrict_level: str = "strict"     # strict | readonly_sql
    enabled: bool = True
    # Connection parameters (never exposed back to LLM!)
    dsn: str = ""                      # Oracle TNS alias or host:port/service_name
    host: str = ""
    port: int = 0
    database: str = ""
    service_name: str = ""
    user: str = ""
    password: str = ""
    user_env: str = ""
    password_env: str = ""
    credentials_file: str = ""
    credentials_key: str = ""
    oracle_lib_dir: str = ""
    oracle_thick_mode: bool = True
    sqlite_path: str = ""
    timeout_sec: int = 30
    max_rows: int = 200
    tags: List[str] = field(default_factory=list)

    def resolve_credentials(self, base_dir: Path) -> tuple[str, str]:
        """Resolve (user, password) from env vars, external credentials JSON, or inline fields."""
        user = self.user
        password = self.password

        if self.user_env:
            v = os.environ.get(self.user_env, "").strip()
            if v:
                user = v
        if self.password_env:
            v = os.environ.get(self.password_env, "").strip()
            if v:
                password = v

        if self.credentials_file and self.credentials_key and (not user or not password):
            cred_path = Path(self.credentials_file)
            if not cred_path.is_absolute():
                cred_path = (base_dir / cred_path).resolve()
            if cred_path.exists():
                try:
                    data = json.loads(cred_path.read_text(encoding="utf-8"))
                    node = data.get(self.credentials_key) or {}
                    if not user:
                        user = str(node.get("user") or node.get("username") or "")
                    if not password:
                        password = str(node.get("password") or "")
                except Exception as exc:
                    logging.warning(
                        "Failed reading credentials_file=%s key=%s for source=%s: %s",
                        cred_path, self.credentials_key, self.source_id, exc,
                    )
            else:
                logging.warning("credentials_file not found for source=%s: %s", self.source_id, cred_path)

        return user, password

    def public_summary(self) -> Dict[str, Any]:
        """Safe metadata safe to show to LLM/clients (zero credentials, zero raw internal IPs)."""
        return {
            "source_id": self.source_id,
            "kind": self.kind,
            "env": self.env,
            "restrict_level": self.restrict_level,
            "description": self.description,
            "max_rows": self.max_rows,
            "timeout_sec": self.timeout_sec,
            "tags": self.tags,
        }


@dataclass
class ToolParamSpec:
    name: str
    type: str = "string"               # string | integer | number | boolean
    description: str = ""
    required: bool = False
    default: Any = None
    minimum: Optional[float] = None
    maximum: Optional[float] = None
    pattern: Optional[str] = None
    enum: Optional[List[Any]] = None


@dataclass
class CuratedToolConfig:
    name: str
    kind: str                          # oracle | mysql | postgres | sqlite
    description: str
    statement: str
    statement_11g: str = ""            # Oracle 11.2.0.4 compatible SQL variant
    statement_57: str = ""             # MySQL 5.7 compatible SQL variant
    statement_84: str = ""             # MySQL 8.4+ compatible SQL variant
    parameters: List[ToolParamSpec] = field(default_factory=list)
    max_rows: Optional[int] = None
    timeout_sec: Optional[int] = None
    tags: List[str] = field(default_factory=list)

    def input_json_schema(self, include_source_id: bool = True) -> Dict[str, Any]:
        props: Dict[str, Any] = {}
        required: List[str] = []
        if include_source_id:
            props["source_id"] = {
                "type": "string",
                "description": f"Configured {self.kind} database alias from list_sources",
            }
            required.append("source_id")
        for p in self.parameters:
            schema: Dict[str, Any] = {
                "type": p.type,
                "description": p.description,
            }
            if p.default is not None:
                schema["default"] = p.default
            if p.minimum is not None:
                schema["minimum"] = p.minimum
            if p.maximum is not None:
                schema["maximum"] = p.maximum
            if p.pattern is not None:
                schema["pattern"] = p.pattern
            if p.enum is not None:
                schema["enum"] = p.enum
            props[p.name] = schema
            if p.required:
                required.append(p.name)
        return {
            "type": "object",
            "properties": props,
            "required": required,
            "additionalProperties": False,
        }


@dataclass
class AppConfig:
    base_dir: Path
    config_dir: Path
    server: Dict[str, Any]
    sources: Dict[str, SourceConfig]
    tools: Dict[str, CuratedToolConfig]


def _load_yaml(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"YAML root must be a mapping: {path}")
    return expand_env_vars(raw)


def load_app_config(base_dir: Path, config_dir: Optional[Path] = None) -> AppConfig:
    cfg_dir = (config_dir or (base_dir / "config")).resolve()
    server_cfg = _load_yaml(cfg_dir / "server.yaml")
    # Support optional local override file (config/sources.local.yaml, gitignored) or DB_MCP_SOURCES_FILE
    sources_raw = _load_yaml(cfg_dir / "sources.yaml")
    merged_sources: Dict[str, Any] = dict(sources_raw.get("sources") or {})
    local_override = cfg_dir / "sources.local.yaml"
    if local_override.exists():
        merged_sources.update((_load_yaml(local_override).get("sources") or {}))
    env_sources_file = os.environ.get("DB_MCP_SOURCES_FILE", "").strip()
    if env_sources_file:
        p = Path(env_sources_file)
        if not p.is_absolute():
            p = (base_dir / p).resolve()
        if p.exists():
            merged_sources.update((_load_yaml(p).get("sources") or {}))
    sources_raw = {"sources": merged_sources}
    tools_raw = _load_yaml(cfg_dir / "tools.yaml")

    defaults = server_cfg.get("defaults") or {}
    default_timeout = int(defaults.get("timeout_sec", 30))
    default_max_rows = int(defaults.get("max_rows", 200))
    default_restrict = str(defaults.get("restrict_level", "strict")).lower()

    sources: Dict[str, SourceConfig] = {}
    for sid, sdata in (sources_raw.get("sources") or {}).items():
        if not isinstance(sdata, dict):
            continue
        if not sdata.get("enabled", True):
            continue
        kind = str(sdata.get("kind") or "").strip().lower()
        if kind not in ("oracle", "mysql", "postgres", "sqlite"):
            logging.warning("Skipping source '%s' with unsupported kind '%s'", sid, kind)
            continue
        restrict = str(sdata.get("restrict_level") or default_restrict).strip().lower()
        if restrict not in ("strict", "readonly_sql"):
            restrict = "strict"
        sources[sid] = SourceConfig(
            source_id=str(sid),
            kind=kind,
            description=str(sdata.get("description") or ""),
            env=str(sdata.get("env") or "prod"),
            restrict_level=restrict,
            enabled=True,
            dsn=str(sdata.get("dsn") or ""),
            host=str(sdata.get("host") or ""),
            port=int(sdata.get("port") or 0),
            database=str(sdata.get("database") or ""),
            service_name=str(sdata.get("service_name") or ""),
            user=str(sdata.get("user") or ""),
            password=str(sdata.get("password") or ""),
            user_env=str(sdata.get("user_env") or ""),
            password_env=str(sdata.get("password_env") or ""),
            credentials_file=str(sdata.get("credentials_file") or ""),
            credentials_key=str(sdata.get("credentials_key") or ""),
            oracle_lib_dir=str(sdata.get("oracle_lib_dir") or ""),
            oracle_thick_mode=bool(sdata.get("oracle_thick_mode", True)),
            sqlite_path=str(sdata.get("sqlite_path") or ""),
            timeout_sec=int(sdata.get("timeout_sec") or default_timeout),
            max_rows=int(sdata.get("max_rows") or default_max_rows),
            tags=list(sdata.get("tags") or []),
        )

    tools: Dict[str, CuratedToolConfig] = {}
    for tname, tdata in (tools_raw.get("tools") or {}).items():
        if not isinstance(tdata, dict):
            continue
        if not tdata.get("enabled", True):
            continue
        kind = str(tdata.get("kind") or "").strip().lower()
        stmt = str(tdata.get("statement") or "").strip()
        if kind not in ("oracle", "mysql", "postgres", "sqlite") or not stmt:
            logging.warning("Skipping invalid tool '%s'", tname)
            continue
        params: List[ToolParamSpec] = []
        for pdata in (tdata.get("parameters") or []):
            if not isinstance(pdata, dict) or not pdata.get("name"):
                continue
            params.append(
                ToolParamSpec(
                    name=str(pdata["name"]),
                    type=str(pdata.get("type") or "string"),
                    description=str(pdata.get("description") or ""),
                    required=bool(pdata.get("required", False)),
                    default=pdata.get("default"),
                    minimum=pdata.get("minimum"),
                    maximum=pdata.get("maximum"),
                    pattern=pdata.get("pattern"),
                    enum=pdata.get("enum"),
                )
            )
        tools[str(tname)] = CuratedToolConfig(
            name=str(tname),
            kind=kind,
            description=str(tdata.get("description") or ""),
            statement=stmt,
            statement_11g=str(tdata.get("statement_11g") or "").strip(),
            statement_57=str(tdata.get("statement_57") or "").strip(),
            statement_84=str(tdata.get("statement_84") or "").strip(),
            parameters=params,
            max_rows=int(tdata["max_rows"]) if tdata.get("max_rows") is not None else None,
            timeout_sec=int(tdata["timeout_sec"]) if tdata.get("timeout_sec") is not None else None,
            tags=list(tdata.get("tags") or []),
        )

    return AppConfig(
        base_dir=base_dir,
        config_dir=cfg_dir,
        server=server_cfg,
        sources=sources,
        tools=tools,
    )
