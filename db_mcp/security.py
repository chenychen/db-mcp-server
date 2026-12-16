# -*- coding: utf-8 -*-
"""Security policy, Bearer/Header token authentication, IP allowlist, and output redaction."""

from __future__ import annotations

import hmac
import ipaddress
import logging
import os
import re
import secrets
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

AUTH_HEADER = "X-MCP-Token"
AUTH_ENV_MODE = "DB_MCP_AUTH"       # auto (default) | on | off
AUTH_ENV_TOKEN = "DB_MCP_TOKEN"
TOKEN_FILE_NAME = "mcp_token.txt"

# Column names that must always be redacted if returned by any query
DEFAULT_SENSITIVE_COL_PATTERNS = (
    re.compile(r"(passw|passwd|pwd|secret|token|api_?key|private_?key|credential|auth_?string|spare4)", re.I),
)

# Value-level patterns for accidental secret/credential strings in cell text
VALUE_SECRET_PATTERNS = (
    re.compile(r"(?i)(identified\s+by\s+)([^\s;,'\"]+)"),
    re.compile(r"(?i)(password\s*[:=]\s*)([^\s;,&'\"]+)"),
    re.compile(r"(?i)(bearer\s+)([a-z0-9._\-]{16,})"),
)


def is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower()
    if h in ("", "localhost", "::1", "localhost."):
        return True
    if h.startswith("127.") or h.startswith("[::1]"):
        return True
    return False


def _read_token_file(path: Path) -> str:
    try:
        tok = path.read_text(encoding="utf-8").strip()
        return tok if len(tok) >= 16 else ""
    except OSError:
        return ""


def _write_token_file(path: Path, token: str) -> bool:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(token + "\n", encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return True
    except OSError as exc:
        logging.warning("Unable to persist token file %s: %s", path, exc)
        return False


def load_or_create_token(base_dir: Path) -> Tuple[str, str]:
    data_token_path = base_dir / "data" / TOKEN_FILE_NAME
    legacy_token_path = base_dir / TOKEN_FILE_NAME

    # Prefer data/mcp_token.txt (writable under systemd ProtectSystem=strict & Docker read_only)
    existing = _read_token_file(data_token_path)
    if existing:
        return existing, f"file:{data_token_path}"

    # Backward compatibility: read existing root mcp_token.txt if present
    legacy_existing = _read_token_file(legacy_token_path)
    if legacy_existing:
        return legacy_existing, f"file:{legacy_token_path}"

    new_tok = secrets.token_urlsafe(32)
    if _write_token_file(data_token_path, new_tok):
        return new_tok, f"generated_file:{data_token_path}"
    if _write_token_file(legacy_token_path, new_tok):
        return new_tok, f"generated_file:{legacy_token_path}"

    logging.warning(
        "Failed to persist auto-generated MCP token to %s or %s (read-only filesystem?). "
        "Using an ephemeral in-memory token; please set DB_MCP_TOKEN explicitly in your environment/.env!",
        data_token_path,
        legacy_token_path,
    )
    return new_tok, "generated_ephemeral"


class AuthPolicy:
    """Authentication & IP allowlist policy for HTTP MCP transport."""

    def __init__(
        self,
        enabled: bool,
        tokens: List[str],
        token_source: str,
        reason: str,
        ip_allowlist: Optional[List[str]] = None,
        trusted_proxies: Optional[List[str]] = None,
    ) -> None:
        self.enabled = enabled
        self.tokens = [t for t in tokens if t]
        self.token_source = token_source
        self.reason = reason
        self.networks: List[ipaddress._BaseNetwork] = []
        for entry in (ip_allowlist or []):
            entry = str(entry).strip()
            if not entry:
                continue
            try:
                self.networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                logging.warning("Ignoring invalid IP allowlist entry: %r", entry)
        self.trusted_proxy_networks: List[ipaddress._BaseNetwork] = []
        for entry in (trusted_proxies or []):
            entry = str(entry).strip()
            if not entry:
                continue
            try:
                self.trusted_proxy_networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                logging.warning("Ignoring invalid trusted_proxies entry: %r", entry)

    @staticmethod
    def _parse_ip(ip_str: str) -> Optional[ipaddress._BaseAddress]:
        s = (ip_str or "").strip()
        if not s:
            return None
        if s.startswith("::ffff:"):
            s = s[7:]
        try:
            return ipaddress.ip_address(s)
        except ValueError:
            return None

    def is_trusted_proxy(self, ip_str: str) -> bool:
        if not self.trusted_proxy_networks:
            return False
        addr = self._parse_ip(ip_str)
        if addr is None:
            return False
        return any(addr in net for net in self.trusted_proxy_networks)

    def resolve_client_ip(self, peer_ip: str, headers: Optional[Dict[str, str]] = None) -> str:
        """Resolve real client IP from X-Forwarded-For / X-Real-IP ONLY when peer_ip is in trusted_proxies."""
        peer = (peer_ip or "").strip()
        if peer.startswith("::ffff:"):
            peer = peer[7:]
        if not headers or not self.is_trusted_proxy(peer):
            return peer

        lower_map = {k.lower(): v for k, v in headers.items()}
        xff = (lower_map.get("x-forwarded-for") or "").strip()
        if xff:
            for part in xff.split(","):
                cand = part.strip()
                if cand.startswith("::ffff:"):
                    cand = cand[7:]
                addr = self._parse_ip(cand)
                if addr is None:
                    continue
                if not any(addr in net for net in self.trusted_proxy_networks):
                    return str(addr)

        x_real = (lower_map.get("x-real-ip") or "").strip()
        if x_real:
            addr = self._parse_ip(x_real)
            if addr is not None:
                return str(addr)
        return peer

    def check_ip(self, client_ip: str) -> bool:
        if not self.networks:
            return True
        addr = self._parse_ip(client_ip)
        if addr is None:
            return False
        return any(addr in net for net in self.networks)

    def extract_token(self, headers: Dict[str, str]) -> str:
        # Case-insensitive lookup
        lower_map = {k.lower(): v for k, v in headers.items()}
        tok = (lower_map.get(AUTH_HEADER.lower()) or "").strip()
        if tok:
            return tok
        authz = (lower_map.get("authorization") or "").strip()
        if authz.lower().startswith("bearer "):
            return authz[7:].strip()
        return ""

    def verify_headers(self, headers: Dict[str, str]) -> Tuple[bool, str]:
        if not self.enabled:
            return True, "anonymous"
        candidate = self.extract_token(headers)
        if not candidate:
            return False, ""
        for idx, expected in enumerate(self.tokens):
            if hmac.compare_digest(candidate, expected):
                return True, f"token#{idx + 1}"
        return False, ""


def resolve_auth_policy(
    host: str,
    base_dir: Path,
    server_cfg: Optional[Dict[str, Any]] = None,
) -> AuthPolicy:
    """Resolve HTTP auth policy.

    - DB_MCP_AUTH=off (or server.yaml auth.mode: off): disable token check
    - DB_MCP_AUTH=on  (or auth.mode: on): require token (env DB_MCP_TOKEN, yaml tokens, or auto mcp_token.txt)
    - auto (default): disabled on loopback (127.0.0.1/localhost), AUTO-ENABLED on non-loopback (0.0.0.0 / LAN IP)!
    """
    auth_cfg = (server_cfg or {}).get("auth") or {}
    mode = (os.environ.get(AUTH_ENV_MODE) or str(auth_cfg.get("mode") or "auto")).strip().lower()
    ip_allowlist = list(auth_cfg.get("ip_allowlist") or [])
    trusted_proxies = list(auth_cfg.get("trusted_proxies") or [])

    env_tok = (os.environ.get(AUTH_ENV_TOKEN) or "").strip()
    yaml_tokens: List[str] = []
    for t in (auth_cfg.get("tokens") or []):
        ts = str(t).strip()
        if ts:
            yaml_tokens.append(ts)
    all_tokens = ([env_tok] if env_tok else []) + yaml_tokens

    if mode in ("off", "0", "false", "none"):
        return AuthPolicy(
            enabled=False,
            tokens=[],
            token_source="none",
            reason="Auth explicitly disabled (mode=off)",
            ip_allowlist=ip_allowlist,
            trusted_proxies=trusted_proxies,
        )

    if mode in ("on", "1", "true"):
        if all_tokens:
            return AuthPolicy(
                enabled=True,
                tokens=all_tokens,
                token_source="env/config",
                reason="Auth enabled (mode=on) using configured token(s)",
                ip_allowlist=ip_allowlist,
                trusted_proxies=trusted_proxies,
            )
        tok, src = load_or_create_token(base_dir)
        return AuthPolicy(
            enabled=True,
            tokens=[tok],
            token_source=src,
            reason=f"Auth enabled (mode=on), auto token loaded from {src}",
            ip_allowlist=ip_allowlist,
            trusted_proxies=trusted_proxies,
        )

    # auto mode
    if is_loopback_host(host):
        if all_tokens:
            return AuthPolicy(
                enabled=True,
                tokens=all_tokens,
                token_source="env/config",
                reason=f"Loopback host {host} with explicit token configured -> auth enabled",
                ip_allowlist=ip_allowlist,
                trusted_proxies=trusted_proxies,
            )
        return AuthPolicy(
            enabled=False,
            tokens=[],
            token_source="none",
            reason=f"Loopback host {host} (mode=auto) -> token not required",
            ip_allowlist=ip_allowlist,
            trusted_proxies=trusted_proxies,
        )

    # Non-loopback binding: enforce token automatically!
    if all_tokens:
        return AuthPolicy(
            enabled=True,
            tokens=all_tokens,
            token_source="env/config",
            reason=f"Non-loopback host {host} (mode=auto) -> auth enforced via configured token",
            ip_allowlist=ip_allowlist,
            trusted_proxies=trusted_proxies,
        )
    tok, src = load_or_create_token(base_dir)
    return AuthPolicy(
        enabled=True,
        tokens=[tok],
        token_source=src,
        reason=f"Non-loopback host {host} (mode=auto) -> auth auto-enforced ({src})",
        ip_allowlist=ip_allowlist,
        trusted_proxies=trusted_proxies,
    )


def is_sensitive_column(col_name: str, extra_patterns: Optional[Iterable[str]] = None) -> bool:
    name = str(col_name or "")
    for pat in DEFAULT_SENSITIVE_COL_PATTERNS:
        if pat.search(name):
            return True
    for raw in (extra_patterns or ()):
        if raw and re.search(raw, name, re.I):
            return True
    return False


def redact_value(val: Any, col_name: str = "", max_chars: int = 2000) -> Any:
    if is_sensitive_column(col_name):
        return "<REDACTED>"
    if val is None or isinstance(val, (int, float, bool)):
        return val
    text = str(val)
    for pat in VALUE_SECRET_PATTERNS:
        text = pat.sub(r"\1<REDACTED>", text)
    if max_chars > 0 and len(text) > max_chars:
        return text[:max_chars] + f"... [truncated {len(text) - max_chars} chars]"
    return text


def redact_params(params: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not params:
        return {}
    out: Dict[str, Any] = {}
    for k, v in params.items():
        if is_sensitive_column(str(k)):
            out[k] = "<REDACTED>"
        else:
            out[k] = redact_value(v, str(k), max_chars=256)
    return out
