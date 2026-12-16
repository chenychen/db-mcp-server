# -*- coding: utf-8 -*-
"""Multi-layer Read-Only SQL Firewall.

Enforces:
1. Single-statement check (blocks stacked queries separated by ';').
2. Comment sanitization (strips standard comments, blocks MySQL conditional /*! ... */ executable comments).
3. Strict leading-verb allowlist (SELECT / WITH, plus SHOW/DESCRIBE for MySQL).
4. Hard keyword & function denylist (all DML/DDL/DCL/TCL, locking reads, file/OS/admin functions).
5. Sensitive table/view denylist (built-in DB auth catalogs such as mysql.user, sys.user$, pg_authid, plus user-configured custom tables/prefixes).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Set, Tuple

import sqlparse
from sqlparse import tokens as T

# Always-blocked sensitive database credential catalogs (security floor that cannot be weakened)
HARD_DENIED_TABLES: Set[str] = {
    "user$",
    "link$",
    "dba_users_with_defpwd",
    "mysql.user",
    "mysql.global_priv",
    "pg_authid",
    "pg_shadow",
    "pg_auth_members",
    "pg_user_mappings",
}

# Built-in sensitive table prefixes (extend via config/server.yaml security.denied_table_prefixes)
HARD_DENIED_TABLE_PREFIXES: Tuple[str, ...] = ()

# Forbidden SQL keywords anywhere outside string literals
FORBIDDEN_KEYWORDS: Set[str] = {
    # DML
    "INSERT", "UPDATE", "DELETE", "MERGE", "UPSERT", "REPLACE",
    # DDL
    "CREATE", "ALTER", "DROP", "TRUNCATE", "RENAME", "COMMENT",
    # DCL / Security
    "GRANT", "REVOKE", "DENY",
    # Transaction / Session mutation
    "COMMIT", "ROLLBACK", "SAVEPOINT", "SET", "RESET", "LOCK", "UNLOCK",
    # Procedural / Execution
    "CALL", "EXEC", "EXECUTE", "BEGIN", "DECLARE", "DO", "PREPARE", "DEALLOCATE",
    # File / Bulk / Admin
    "INTO", "OUTFILE", "DUMPFILE", "LOAD", "COPY", "IMPORT", "EXPORT",
    "KILL", "SHUTDOWN", "FLUSH", "PURGE", "FLASHBACK", "VACUUM", "REINDEX",
    "CLUSTER", "ANALYZE", "ATTACH", "DETACH", "PRAGMA", "CHECKPOINT", "DISCARD",
    "LISTEN", "NOTIFY", "UNLISTEN", "MOVE", "FETCH", "REASSIGN",
}

# Special case: Oracle 12c+ "FETCH FIRST N ROWS ONLY" and "FETCH NEXT N ROWS ONLY" are safe read-only clauses!
# We handle FETCH carefully: allowed ONLY when immediately followed by FIRST or NEXT.

# Dangerous built-in packages / functions / locking clauses
FORBIDDEN_REGEX_PATTERNS: Tuple[Tuple[re.Pattern, str], ...] = (
    (re.compile(r"/\*!", re.I), "MySQL executable conditional comment /*! ... */ is forbidden"),
    (re.compile(r"\bFOR\s+(?:UPDATE|SHARE|NO\s+KEY\s+UPDATE|KEY\s+SHARE)\b", re.I), "Locking read clause (FOR UPDATE/SHARE) is forbidden"),
    (re.compile(r"\bLOCK\s+IN\s+SHARE\s+MODE\b", re.I), "LOCK IN SHARE MODE is forbidden"),
    (re.compile(r"\b(?:DBMS_LOCK|DBMS_SCHEDULER|DBMS_SQL|DBMS_SYS_SQL|DBMS_SYSTEM|DBMS_PIPE|DBMS_FILE_TRANSFER|DBMS_XMLGEN|UTL_FILE|UTL_HTTP|UTL_TCP|UTL_SMTP|UTL_INADDR|UTL_URL|DBMS_LDAP)\b", re.I), "Privileged Oracle package is forbidden"),
    (re.compile(r"\b(?:PG_TERMINATE_BACKEND|PG_CANCEL_BACKEND|PG_RELOAD_CONF|PG_ROTATE_LOGFILE|PG_READ_FILE|PG_READ_BINARY_FILE|PG_LS_DIR|PG_STAT_FILE|LO_IMPORT|LO_EXPORT|LO_CREATE|LO_UNLINK|DBLINK|DBLINK_EXEC|DBLINK_CONNECT|PG_SLEEP|PG_ADVISORY_LOCK|PG_ADVISORY_XACT_LOCK|PG_TRY_ADVISORY_LOCK|NEXTVAL|SETVAL)\b", re.I), "Privileged or hazardous PostgreSQL function is forbidden"),
    (re.compile(r"\b(?:LOAD_FILE|SLEEP|BENCHMARK|GET_LOCK|RELEASE_LOCK|IS_FREE_LOCK|MASTER_POS_WAIT|SOURCE_POS_WAIT|SYS_EXEC|SYS_EVAL)\b", re.I), "Hazardous MySQL function is forbidden"),
    (re.compile(r"\bXP_CMDSHELL\b", re.I), "Privileged OS command procedure is forbidden"),
)

_DOLLAR_QUOTE_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")

# Leading verbs allowed per DB engine
ALLOWED_FIRST_VERBS = {
    "oracle": {"SELECT", "WITH"},
    "mysql": {"SELECT", "WITH", "SHOW", "DESCRIBE", "DESC"},
    "postgres": {"SELECT", "WITH"},
    "sqlite": {"SELECT", "WITH"},
}


@dataclass
class SqlGuardResult:
    allowed: bool
    reason: str
    normalized_sql: str = ""
    first_verb: str = ""


class SqlGuard:
    """Validates ad-hoc SQL queries against strict read-only policy."""

    def __init__(
        self,
        extra_denied_tables: Optional[Iterable[str]] = None,
        extra_denied_prefixes: Optional[Iterable[str]] = None,
        max_sql_length: int = 20000,
    ) -> None:
        self.max_sql_length = max(500, int(max_sql_length))
        self.denied_tables: Set[str] = set(HARD_DENIED_TABLES)
        for tbl in (extra_denied_tables or ()):
            cleaned = str(tbl or "").strip().lower().strip('"`[]')
            if cleaned:
                self.denied_tables.add(cleaned)
        prefixes: List[str] = list(HARD_DENIED_TABLE_PREFIXES)
        for pref in (extra_denied_prefixes or ()):
            cleaned_p = str(pref or "").strip().lower().strip('"`[]')
            if cleaned_p and cleaned_p not in prefixes:
                prefixes.append(cleaned_p)
        self.denied_table_prefixes: Tuple[str, ...] = tuple(prefixes)

    def _strip_comments_and_extract_non_literals(self, sql: str) -> Tuple[str, List[Tuple[Any, str]]]:
        """Use sqlparse to strip comments and collect tokens outside string literals."""
        parsed = sqlparse.parse(sql)
        if not parsed:
            return "", []
        if len(parsed) > 1:
            # Check whether subsequent statements are only whitespace/comments/empty
            non_empty = [
                stmt for stmt in parsed
                if any(
                    not tok.is_whitespace and tok.ttype not in T.Comment
                    for tok in stmt.flatten()
                )
            ]
            if len(non_empty) > 1:
                raise ValueError("Multiple SQL statements are forbidden")
            stmt = non_empty[0] if non_empty else parsed[0]
        else:
            stmt = parsed[0]

        clean_parts: List[str] = []
        non_literal_tokens: List[Tuple[Any, str]] = []
        semicolon_seen_after_content = False
        has_content = False

        for tok in stmt.flatten():
            if tok.ttype in T.Comment:
                clean_parts.append(" ")
                continue
            if tok.is_whitespace:
                clean_parts.append(" ")
                continue
            if tok.ttype in T.Punctuation and tok.value == ";":
                if not has_content:
                    raise ValueError("Leading or empty semicolon is forbidden")
                semicolon_seen_after_content = True
                continue
            if semicolon_seen_after_content:
                raise ValueError("Multiple SQL statements after semicolon are forbidden")

            has_content = True
            # Only single-quoted strings (T.String.Single) are string literals;
            # double-quoted T.String.Symbol are SQL identifiers (e.g. "pg_authid") and MUST be scanned!
            if tok.ttype in T.String.Single:
                clean_parts.append(" '__STR__' ")
                continue

            clean_parts.append(tok.value)
            non_literal_tokens.append((tok.ttype, tok.value))

        normalized = re.sub(r"\s+", " ", "".join(clean_parts)).strip()
        return normalized, non_literal_tokens

    def _check_denied_tables(
        self,
        non_literal_tokens: Sequence[Tuple[Any, str]],
        normalized_no_literals: str = "",
    ) -> Optional[str]:
        """Inspect single tokens, merged Oracle $/$-identifiers, schema.table chains, and normalized SQL."""
        # Merge Oracle-style identifier fragments split around '$' or '#' (e.g. sqlparse splits 'user$' -> 'user', '$')
        cleaned_vals: List[str] = []
        for _, raw in non_literal_tokens:
            v = raw.strip().strip('"`[]').lower()
            if not v:
                continue
            if v in ("$", "#") and cleaned_vals and cleaned_vals[-1] != ".":
                cleaned_vals[-1] = cleaned_vals[-1] + v
            elif cleaned_vals and cleaned_vals[-1].endswith(("$", "#")) and re.fullmatch(r"[a-z0-9_]+", v):
                cleaned_vals[-1] = cleaned_vals[-1] + v
            else:
                cleaned_vals.append(v)

        # Single identifier check & schema.table check
        n = len(cleaned_vals)
        for i, tok in enumerate(cleaned_vals):
            if tok in self.denied_tables:
                return f"Access to restricted table/view '{tok}' is forbidden"
            for pref in self.denied_table_prefixes:
                if tok.startswith(pref):
                    return f"Access to restricted table/view '{tok}' is forbidden"
            if i + 2 < n and cleaned_vals[i + 1] == ".":
                qualified = f"{tok}.{cleaned_vals[i + 2]}"
                if qualified in self.denied_tables:
                    return f"Access to restricted table/view '{qualified}' is forbidden"
                if cleaned_vals[i + 2] in self.denied_tables:
                    return f"Access to restricted table/view '{qualified}' is forbidden"

        # Defense-in-depth regex scan on normalized_no_literals (catches any tokenizer edge cases)
        if normalized_no_literals:
            low_sql = normalized_no_literals.lower()
            for tbl in self.denied_tables:
                pat = r"(?<![a-z0-9_$])" + re.escape(tbl) + r"(?![a-z0-9_$])"
                if re.search(pat, low_sql):
                    return f"Access to restricted table/view '{tbl}' is forbidden"
        return None

    @staticmethod
    def _check_lexical_obfuscation(sql: str) -> Optional[str]:
        """Detect quote/comment obfuscation before sqlparse runs:
        - MySQL executable comments /*! ... */
        - PostgreSQL nested block comments /* ... /*
        - PostgreSQL dollar-quoting $$ / $tag$
        - Oracle alternative quoting q'[...]' / nq'[...]'
        """
        i = 0
        n = len(sql)
        in_single = False
        in_line_comment = False
        block_depth = 0

        while i < n:
            ch = sql[i]
            if in_line_comment:
                if ch == "\n":
                    in_line_comment = False
                i += 1
                continue

            if in_single:
                if ch == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    in_single = False
                i += 1
                continue

            if block_depth > 0:
                if sql[i:i + 2] == "/*":
                    return "Nested block comments (/* ... /*) are forbidden"
                if sql[i:i + 2] == "*/":
                    block_depth -= 1
                    i += 2
                    continue
                i += 1
                continue

            # Outside strings and comments
            if sql[i:i + 2] == "--":
                in_line_comment = True
                i += 2
                continue
            if sql[i:i + 2] == "/*":
                if sql[i:i + 3] == "/*!":
                    return "MySQL executable conditional comment /*! ... */ is forbidden"
                block_depth = 1
                i += 2
                continue
            if ch == "'":
                # Check for Oracle alternative quoting: q'...' / Q'...' / nq'...' / NQ'...'
                if i >= 1 and sql[i - 1] in ("q", "Q"):
                    if i == 1 or not (sql[i - 2].isalnum() or sql[i - 2] == "_"):
                        return "Oracle alternative quoting syntax (q'...') is forbidden"
                    if i >= 2 and sql[i - 2] in ("n", "N") and (
                        i == 2 or not (sql[i - 3].isalnum() or sql[i - 3] == "_")
                    ):
                        return "Oracle alternative quoting syntax (q'...') is forbidden"
                in_single = True
                i += 1
                continue
            if ch == "$":
                prev_is_ident = i > 0 and (sql[i - 1].isalnum() or sql[i - 1] == "_")
                if not prev_is_ident and _DOLLAR_QUOTE_RE.match(sql, i):
                    return "PostgreSQL dollar-quoting ($$ / $tag$) is forbidden"
            i += 1

        if block_depth > 0:
            return "Unclosed block comment is forbidden"
        return None

    def validate(self, sql: str, dialect: str = "oracle", allow_explain: bool = False) -> SqlGuardResult:
        if not sql or not isinstance(sql, str) or not sql.strip():
            return SqlGuardResult(False, "Empty SQL statement")

        if len(sql) > self.max_sql_length:
            return SqlGuardResult(False, f"SQL exceeds maximum allowed length ({self.max_sql_length} chars)")

        # Pre-check raw SQL for comment/quoting obfuscation BEFORE comment stripping!
        if re.search(r"/\*!", sql):
            return SqlGuardResult(False, "MySQL executable conditional comment /*! ... */ is forbidden")
        lex_err = self._check_lexical_obfuscation(sql)
        if lex_err:
            return SqlGuardResult(False, lex_err)

        try:
            normalized_no_literals, tokens = self._strip_comments_and_extract_non_literals(sql)
        except ValueError as exc:
            return SqlGuardResult(False, str(exc))

        if not tokens:
            return SqlGuardResult(False, "SQL contains no executable tokens")

        # Determine first verb (skip leading parentheses only if wrapped SELECT)
        idx = 0
        while idx < len(tokens) and tokens[idx][1] == "(":
            idx += 1
        if idx >= len(tokens):
            return SqlGuardResult(False, "SQL contains no executable verb")

        first_verb = tokens[idx][1].upper()
        eng = (dialect or "oracle").lower()
        allowed_verbs = set(ALLOWED_FIRST_VERBS.get(eng, {"SELECT", "WITH"}))
        if allow_explain:
            allowed_verbs.add("EXPLAIN")

        if first_verb not in allowed_verbs:
            return SqlGuardResult(
                False,
                f"Leading statement '{first_verb}' is not allowed for dialect '{eng}'. Allowed: {sorted(allowed_verbs)}",
                first_verb=first_verb,
            )

        # Regex checks on comment-stripped, string-stripped SQL
        for pat, msg in FORBIDDEN_REGEX_PATTERNS:
            if pat.search(normalized_no_literals):
                return SqlGuardResult(False, msg, first_verb=first_verb)

        # Token-level keyword denylist (handles FETCH FIRST/NEXT safely)
        upper_tokens = [v.upper() for _, v in tokens]
        for i, word in enumerate(upper_tokens):
            # Ignore column/table aliases after AS? No, better safe than sorry for DML/DDL keywords,
            # EXCEPT allow "FETCH FIRST" / "FETCH NEXT" (Oracle 12c+ / PG standard SQL pagination)
            if word == "FETCH":
                nxt = upper_tokens[i + 1] if i + 1 < len(upper_tokens) else ""
                if nxt in ("FIRST", "NEXT"):
                    continue
                return SqlGuardResult(False, "Keyword 'FETCH' is only permitted in 'FETCH FIRST/NEXT' clauses", first_verb=first_verb)

            # Allow REPLACE(...) string function calls ONLY when immediately followed by '('
            if word == "REPLACE":
                nxt = upper_tokens[i + 1] if i + 1 < len(upper_tokens) else ""
                if nxt == "(":
                    continue
                return SqlGuardResult(False, "Forbidden SQL keyword detected: 'REPLACE'", first_verb=first_verb)

            # Allow SHOW ... in MySQL (already verified as first_verb), including SHOW CREATE TABLE/VIEW/INDEX,
            # while still strictly blocking SHOW GRANTS / SHOW CREATE USER
            if word == "SHOW" and eng == "mysql" and i == idx:
                tail = " ".join(upper_tokens[i + 1:i + 4])
                if "GRANTS" in tail or "CREATE USER" in tail:
                    return SqlGuardResult(False, "SHOW GRANTS / SHOW CREATE USER is forbidden", first_verb=first_verb)
                continue

            if (
                word == "CREATE"
                and eng == "mysql"
                and i == idx + 1
                and upper_tokens[idx] == "SHOW"
            ):
                nxt = upper_tokens[i + 1] if i + 1 < len(upper_tokens) else ""
                if nxt in ("TABLE", "VIEW", "INDEX"):
                    continue
                return SqlGuardResult(
                    False,
                    f"MySQL 'SHOW CREATE {nxt or '...'}' is forbidden (only TABLE/VIEW/INDEX allowed)",
                    first_verb=first_verb,
                )

            if word in FORBIDDEN_KEYWORDS:
                # Special allowance: Oracle "XMLTABLE" / "EXTRACT" don't use INTO;
                # "EXPLAIN PLAN SET STATEMENT_ID" is only constructed internally by adapter, never ad-hoc.
                # Allow PostgreSQL/SQLite/MySQL "IS NOT NULL" etc. (none are in FORBIDDEN_KEYWORDS)
                # Allow "UNION" / "INTERSECT" / "EXCEPT" (none are in FORBIDDEN_KEYWORDS)
                return SqlGuardResult(False, f"Forbidden SQL keyword detected: '{word}'", first_verb=first_verb)

        # Sensitive table / view denylist
        table_err = self._check_denied_tables(tokens, normalized_no_literals)
        if table_err:
            return SqlGuardResult(False, table_err, first_verb=first_verb)

        # Return original SQL stripped of trailing semicolon for safe driver execution
        cleaned_exec = sql.strip()
        if cleaned_exec.endswith(";"):
            cleaned_exec = cleaned_exec[:-1].rstrip()

        return SqlGuardResult(True, "ok", normalized_sql=cleaned_exec, first_verb=first_verb)
