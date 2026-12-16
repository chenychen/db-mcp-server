#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate a gitignored `config/sources.local.yaml` from Oracle `tnsnames.ora`
and/or a generic CMDB inventory JSON with ZERO plaintext passwords.

Examples:
  # Import Oracle aliases from tnsnames.ora into config/sources.local.yaml
  python scripts/sync_sources.py --tnsnames /opt/oracle/network/admin/tnsnames.ora

  # Import both tnsnames.ora and a CMDB JSON export (strict mode on prod)
  python scripts/sync_sources.py \
    --tnsnames /opt/oracle/network/admin/tnsnames.ora \
    --inventory-json /path/to/db_inventory.json \
    --prod-strict
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

import yaml

DEFAULT_OUT = Path(__file__).resolve().parent.parent / "config" / "sources.local.yaml"
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _slug(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9_]+", "_", (name or "").strip()).strip("_").lower()
    if not s:
        return "db"
    if s[0].isdigit():
        s = "db_" + s
    return s


def _valid_ip(val: Any) -> str:
    s = str(val or "").strip()
    if not s or s == "-" or s.lower() == "none":
        return ""
    m = IP_RE.search(s)
    return m.group(0) if m else ""


def _infer_env(name: str, inv_env: str = "") -> str:
    if inv_env:
        e = inv_env.strip().lower()
        if e in ("prod", "dev", "test", "staging"):
            return e
    u = (name or "").strip().upper()
    if any(tok in u for tok in ("DEV", "_D_", "D_")):
        return "dev"
    if any(tok in u for tok in ("TEST", "UAT", "QA")):
        return "test"
    if "STAG" in u or "STG" in u:
        return "staging"
    return "prod"


def parse_tnsnames(tns_path: Path) -> List[Dict[str, str]]:
    """Extract top-level Oracle TNS aliases and their host/port/service metadata."""
    if not tns_path or not tns_path.exists():
        return []
    text = tns_path.read_text(encoding="utf-8", errors="replace")
    entries: List[Tuple[str, List[str]]] = []
    cur_alias = ""
    cur_buf: List[str] = []

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not line[0].isspace() and "=" in line:
            left = line.split("=", 1)[0].strip()
            if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]*", left):
                if cur_alias:
                    entries.append((cur_alias, cur_buf))
                cur_alias = left
                cur_buf = [line]
                continue
        if cur_alias:
            cur_buf.append(line)
    if cur_alias:
        entries.append((cur_alias, cur_buf))

    out: List[Dict[str, str]] = []
    seen_lower = set()
    for alias, buf in entries:
        key = alias.lower()
        if key in seen_lower:
            continue
        seen_lower.add(key)
        block = " ".join(buf)
        hosts = re.findall(r"(?i)HOST\s*=\s*([^\s\)]+)", block)
        ports = re.findall(r"(?i)PORT\s*=\s*(\d+)", block)
        svc_m = re.search(r"(?i)(?:SERVICE_NAME|SID)\s*=\s*([^\s\)]+)", block)
        out.append({
            "alias": alias,
            "hosts": ",".join(dict.fromkeys(hosts[:2])),
            "port": ports[0] if ports else "1521",
            "service": svc_m.group(1) if svc_m else "",
        })
    return out


def build_sources(
    *,
    tns_path: Path | None,
    inv_path: Path | None,
    prod_strict: bool = True,
    oracle_lib_expr: str = "${ORACLE_CLIENT_LIB_DIR:-}",
    credentials_file_expr: str = "${DB_CREDENTIALS_FILE:-}",
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, int]]:
    sources: Dict[str, Dict[str, Any]] = {}
    counts = {"oracle": 0, "mysql": 0, "postgres": 0}

    inv_records: List[Dict[str, Any]] = []
    if inv_path and inv_path.exists():
        raw = json.loads(inv_path.read_text(encoding="utf-8"))
        inv_records = raw if isinstance(raw, list) else (raw.get("data") or raw.get("items") or [])

    inv_by_name: Dict[str, Dict[str, Any]] = {}
    for rec in inv_records:
        if not isinstance(rec, dict):
            continue
        for k in ("db_name", "instance_name", "name"):
            v = str(rec.get(k) or "").strip().lower()
            if v and v != "-":
                inv_by_name.setdefault(v, rec)

    # 1. Oracle from tnsnames.ora
    for item in parse_tnsnames(tns_path) if tns_path else []:
        alias = item["alias"]
        sid = _slug(alias)
        meta = inv_by_name.get(alias.lower()) or inv_by_name.get(item["service"].lower()) or {}
        env = _infer_env(alias, str(meta.get("env_type") or ""))
        ver = str(meta.get("db_version") or meta.get("version") or "").strip()
        ha = str(meta.get("ha_type") or "").strip().lower()
        tags = ["oracle", "tns", env]
        if ver.startswith("11."):
            tags.append("11g")
        elif ver.startswith("19."):
            tags.append("19c")
        if ha == "rac" or "," in item["hosts"]:
            tags.append("rac")
        desc_parts = [f"Oracle TNS '{alias}'"]
        if ver:
            desc_parts.append(ver)
        if ha:
            desc_parts.append(ha)
        if item["service"]:
            desc_parts.append(f"svc={item['service']}")
        if item["hosts"]:
            desc_parts.append(f"host={item['hosts']}:{item['port']}")
        entry: Dict[str, Any] = {
            "kind": "oracle",
            "enabled": True,
            "env": env,
            "restrict_level": "strict" if (prod_strict and env == "prod") else "readonly_sql",
            "description": " | ".join(desc_parts),
            "dsn": alias,
            "oracle_thick_mode": True,
            "oracle_lib_dir": oracle_lib_expr,
            "user_env": "ORACLE_RO_USER",
            "password_env": "ORACLE_RO_PASSWORD",
            "timeout_sec": 30,
            "max_rows": 200,
            "tags": sorted(set(tags)),
        }
        if credentials_file_expr:
            entry["credentials_file"] = credentials_file_expr
            entry["credentials_key"] = "oracle"
        sources[sid] = entry
        counts["oracle"] += 1

    # 2. MySQL & PostgreSQL from generic inventory JSON
    seen_endpoints = set()
    for rec in inv_records:
        if not isinstance(rec, dict):
            continue
        if rec.get("enable") in (0, False, "0"):
            continue
        dtype = str(rec.get("db_type") or "").strip().lower()
        if dtype not in ("mysql", "postgresql", "postgres"):
            continue
        kind = "mysql" if dtype == "mysql" else "postgres"
        host = _valid_ip(rec.get("vip")) or _valid_ip(rec.get("scan_ip")) or _valid_ip(rec.get("host"))
        if not host:
            continue
        default_port = 3306 if kind == "mysql" else 5432
        port = int(rec.get("port") or default_port)
        if (kind, host, port) in seen_endpoints:
            continue
        seen_endpoints.add((kind, host, port))
        raw_name = str(rec.get("instance_name") or rec.get("db_name") or host)
        sid = _slug(f"{kind}_{raw_name}")
        while sid in sources:
            sid = f"{sid}_{port}"
        env = _infer_env(raw_name, str(rec.get("env_type") or ""))
        ver = str(rec.get("db_version") or rec.get("version") or "").strip()
        entry = {
            "kind": kind,
            "enabled": True,
            "env": env,
            "restrict_level": "strict" if (prod_strict and env == "prod") else "readonly_sql",
            "description": f"{kind.upper()} '{raw_name}' | {ver or 'unknown'} | {host}:{port}",
            "host": host,
            "port": port,
            "database": "information_schema" if kind == "mysql" else str(rec.get("db_name") or "postgres"),
            "user_env": "MYSQL_RO_USER" if kind == "mysql" else "PG_RO_USER",
            "password_env": "MYSQL_RO_PASSWORD" if kind == "mysql" else "PG_RO_PASSWORD",
            "timeout_sec": 20,
            "max_rows": 200,
            "tags": [kind, env],
        }
        if credentials_file_expr:
            entry["credentials_file"] = credentials_file_expr
            entry["credentials_key"] = kind
        sources[sid] = entry
        counts[kind] += 1

    return sources, counts


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate gitignored config/sources.local.yaml from tnsnames.ora / inventory JSON (zero plaintext passwords)."
    )
    parser.add_argument("--tnsnames", type=Path, default=None, help="Path to Oracle tnsnames.ora")
    parser.add_argument("--inventory-json", type=Path, default=None, help="Optional CMDB inventory JSON path")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="Output YAML path (default: config/sources.local.yaml)")
    parser.add_argument(
        "--prod-readonly-sql",
        action="store_true",
        help="Allow firewall-gated ad-hoc SELECT on prod sources (default: strict curated-tools-only on prod)",
    )
    args = parser.parse_args()

    if not args.tnsnames and not args.inventory_json:
        parser.error("Provide at least one of --tnsnames or --inventory-json.")

    sources, counts = build_sources(
        tns_path=args.tnsnames,
        inv_path=args.inventory_json,
        prod_strict=not args.prod_readonly_sql,
    )
    header = (
        "# Auto-generated by scripts/sync_sources.py (ZERO plaintext passwords)\n"
        "# Keep this file gitignored (config/sources.local.yaml) and never commit internal inventories.\n\n"
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        header + yaml.safe_dump({"sources": sources}, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    print(f"Wrote {len(sources)} sources to {args.out} ({counts})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
