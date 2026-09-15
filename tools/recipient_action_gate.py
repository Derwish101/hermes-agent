"""Fail-closed gate for recipient-visible and external write actions.

A risky action must be authorized as an exact, canonical tool/argument pair.
Authorizations are short-lived and one-shot. The registry, Google Workspace
wrappers, and cron script guard all consult this module, so model instructions
or plugin hooks cannot silently bypass it.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import secrets
import shlex
import sqlite3
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

_GATE_TOOL = "recipient_action_gate"
_LOCK = threading.RLock()
_DIRECT_SESSION_REF_RE = re.compile(
    r"^session:(?P<profile>[A-Za-z0-9_-]+)/"
    r"(?P<session>[A-Za-z0-9_.:-]+)#message=(?P<message>[0-9]+)$"
)
_TRUSTED_DIRECT_SOURCES = frozenset({"telegram", "whatsapp", "sms", "discord", "slack"})
_SYNTHETIC_USER_PREFIXES = (
    "[CONTEXT COMPACTION",
    "[ASYNC DELEGATION BATCH COMPLETE",
    "You've reached the maximum number of tool-calling iterations",
    "A subagent task has completed",
    "[Cron job",
)
_CANCEL_INSTRUCTION_RE = re.compile(
    r"(?:\b(?:do not|don't|niet|no longer)\b.{0,35}\b(?:send|verstuur|versturen)\b"
    r"|\b(?:send|verstuur|versturen)\b.{0,35}\b(?:niet|not)\b"
    r"|\b(?:cancel|annuleer)\b.{0,35}\b(?:mail|email|send|verstuur)\b"
    r"|\blaat maar\b)",
    re.IGNORECASE,
)
_WRITE_VERBS = {
    "add", "append", "archive", "cancel", "close", "create", "delete", "forward",
    "import", "insert", "invite", "move", "patch", "post", "publish",
    "quickadd", "remove", "reply", "send", "submit", "trash", "untrash",
    "update", "upload",
}
_READ_VERBS = {"check", "describe", "download", "extract", "get", "list", "read", "search", "status", "view"}
_EXPLICIT_RISKY_TOOLS = {
    "send_message",
    "mcp__agentmail__send_message",
    "mcp__agentmail__send_draft",
    "mcp__agentmail__reply_to_message",
    "mcp__agentmail__forward_message",
}
_INTERNAL_MARKERS = (
    re.compile(r"\[(?:internal|private|system|developer|tool)[^\]]*\]", re.I),
    re.compile(r"\b(?:internal[- ]only|private note|agent reasoning|tool output)\b", re.I),
    re.compile(r"(?:/Users/[^/]+/\.hermes|~?/\.hermes|state\.db|creds\.json)", re.I),
    re.compile(r"\b(?:prompt instructions?|chain of thought|provenance)\b", re.I),
)
_NO_AGENT_RISK_PATTERNS = (
    re.compile(r"sendUpdates", re.I),
    re.compile(r"calendar.{0,80}(?:events\W+(?:insert|update|patch|delete|move|import|quickadd)|attendees)", re.I | re.S),
    re.compile(r"gmail.{0,80}(?:messages\W+send|drafts\W+send)", re.I | re.S),
    re.compile(r"(?:send_message|reply_to_message|forward_message|whatsapp).{0,80}(?:send|reply|forward)", re.I | re.S),
    re.compile(r"\bgit\s+push\b", re.I),
    re.compile(r"\b(?:npx\s+)?vercel\b.{0,80}(?:\bdeploy\b|--prod\b)", re.I | re.S),
    # Common direct HTTP/mail write carriers used from arbitrary Python scripts.
    # This is defense-in-depth for terminal dispatch; provider wrappers remain
    # the authoritative process-boundary enforcement where available.
    re.compile(r"\b(?:requests|httpx)\s*\.\s*(?:post|put|patch|delete)\s*\(", re.I),
    re.compile(r"\b(?:session|client|client_session)\s*\.\s*(?:post|put|patch|delete)\s*\(", re.I),
    re.compile(r"\b(?:sendmail|send_message)\s*\(", re.I),
    re.compile(r"\burlopen\s*\(.{0,300}\bmethod\s*=\s*['\"](?:POST|PUT|PATCH|DELETE)['\"]", re.I | re.S),
    re.compile(r"\bcurl\b.{0,200}(?:--request|-X)\s*(?:POST|PUT|PATCH|DELETE)|\bcurl\b.{0,200}(?:--data|-d)\b", re.I | re.S),
)
_NO_AGENT_RUN_ENV = "HERMES_ACTION_GATE_NO_AGENT_RUN_ID"
_NO_AGENT_RUN_DEFAULT_TTL_SECONDS = 900


def _home() -> Path:
    override = os.getenv("HERMES_HOME", "").strip()
    return Path(override).expanduser() if override else Path.home() / ".hermes"


def _policy_path() -> Path:
    return Path(os.getenv("HERMES_ACTION_GATE_POLICY", "") or (_home() / "action-gate" / "policy.json"))


def _db_path() -> Path:
    return Path(os.getenv("HERMES_ACTION_GATE_DB", "") or (_home() / "action-gate" / "permits.sqlite3"))


def _audit_path() -> Path:
    return Path(os.getenv("HERMES_ACTION_GATE_AUDIT_LOG", "") or (_home() / "action-gate" / "audit.jsonl"))


def _load_policy() -> dict[str, Any]:
    policy: dict[str, Any] = {}
    path = _policy_path()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            policy.update(raw)
    except FileNotFoundError:
        pass
    except Exception:
        policy["policy_error"] = True
    mode_override = os.getenv("HERMES_ACTION_GATE_MODE", "").strip().lower()
    if mode_override:
        policy["mode"] = mode_override
    elif os.getenv("PYTEST_CURRENT_TEST") and "mode" not in policy:
        policy["mode"] = "off"
    policy.setdefault("mode", "enforce")
    policy.setdefault("permit_ttl_seconds", 300)
    policy.setdefault("max_permit_ttl_seconds", 900)
    policy.setdefault("require_user_task", True)
    policy.setdefault("no_agent_script_allowlist_sha256", [])
    return policy


def gate_mode() -> str:
    mode = str(_load_policy().get("mode", "enforce")).lower()
    return mode if mode in {"off", "observe", "enforce"} else "enforce"


def _canonical(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(k): _canonical(value[k]) for k in sorted(value, key=lambda item: str(item))}
    if isinstance(value, (list, tuple)):
        return [_canonical(item) for item in value]
    if isinstance(value, Path):
        return str(value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def action_hash(tool_name: str, args: Mapping[str, Any]) -> str:
    payload = {"tool": str(tool_name), "args": _canonical(dict(args))}
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _connect() -> sqlite3.Connection:
    path = _db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.parent.chmod(0o700)
    except OSError:
        pass
    con = sqlite3.connect(path, timeout=10)
    # The permit store is tiny; DELETE journaling avoids SQLite's WAL-reset
    # corruption class on vulnerable embedded runtimes without material cost.
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute(
        """CREATE TABLE IF NOT EXISTS permits (
        permit_id TEXT PRIMARY KEY,
        action_hash TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        session_id TEXT NOT NULL DEFAULT '',
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        consumed_at REAL,
        instruction_hash TEXT NOT NULL,
        audience_json TEXT NOT NULL,
        source_refs_json TEXT NOT NULL
        )"""
    )
    con.execute("CREATE INDEX IF NOT EXISTS idx_permits_action ON permits(action_hash, consumed_at, expires_at)")
    con.execute(
        """CREATE TABLE IF NOT EXISTS no_agent_run_capabilities (
        run_id TEXT PRIMARY KEY,
        script_sha256 TEXT NOT NULL,
        script_path TEXT NOT NULL,
        job_id TEXT NOT NULL DEFAULT '',
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        remaining_writes INTEGER NOT NULL,
        consumed_at REAL,
        allowlist_json TEXT NOT NULL
        )"""
    )
    con.execute(
        """CREATE TABLE IF NOT EXISTS no_agent_run_writes (
        write_id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id TEXT NOT NULL,
        wrapper_name TEXT NOT NULL,
        action_hash TEXT NOT NULL,
        argv_json TEXT NOT NULL,
        rule_json TEXT NOT NULL,
        created_at REAL NOT NULL
        )"""
    )
    con.execute(
        "CREATE INDEX IF NOT EXISTS idx_no_agent_run_capabilities_expiry "
        "ON no_agent_run_capabilities(expires_at, consumed_at)"
    )
    con.execute(
        "CREATE INDEX IF NOT EXISTS idx_no_agent_run_writes_run "
        "ON no_agent_run_writes(run_id, created_at)"
    )
    con.commit()
    return con


def _audit(event: str, **fields: Any) -> None:
    """Append one hash-chained audit record or raise.

    Audit persistence is part of the authorization boundary: callers must not
    continue when this function fails.
    """
    path = _audit_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.parent.chmod(0o700)
    except OSError:
        pass
    policy_raw = json.dumps(_canonical(_load_policy()), sort_keys=True, separators=(",", ":"))
    base = {
        "ts": time.time(),
        "event": event,
        "policy_hash": hashlib.sha256(policy_raw.encode("utf-8")).hexdigest(),
        **fields,
    }
    with _LOCK:
        with path.open("a+", encoding="utf-8") as handle:
            try:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            except (ImportError, OSError):
                pass
            handle.seek(0)
            previous = ""
            for line in handle:
                if line.strip():
                    parsed = json.loads(line)
                    previous = str(parsed.get("record_hash") or "")
            record = {"prev_hash": previous, **base}
            canonical = json.dumps(record, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":"))
            record["record_hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            handle.seek(0, os.SEEK_END)
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True, default=str) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        path.chmod(0o600)


def script_sha256(script_path: Path) -> str:
    return hashlib.sha256(script_path.read_bytes()).hexdigest()


def _normalize_no_agent_write_rule(rule: Any) -> dict[str, Any] | None:
    if not isinstance(rule, Mapping):
        return None
    wrapper_name = str(rule.get("wrapper_name") or "").strip()
    if not wrapper_name:
        return None
    argv_prefix = [str(item).strip() for item in (rule.get("argv_prefix") or []) if str(item).strip()]
    required_flags: dict[str, str] = {}
    raw_required = rule.get("required_flags") or {}
    if isinstance(raw_required, Mapping):
        for key, value in raw_required.items():
            required_flags[str(key)] = str(value)
    drive_parent_id = str(rule.get("drive_parent_id") or "").strip()
    drive_folder_name = str(rule.get("drive_folder_name") or "").strip()
    upload_root = str(rule.get("upload_root") or "").strip()
    mime_types = [str(item).strip() for item in (rule.get("mime_types") or []) if str(item).strip()]
    filename_regex = str(rule.get("filename_regex") or "").strip()
    allowed_flags = [str(item).strip() for item in (rule.get("allowed_flags") or []) if str(item).strip()]
    is_drive_files_create = argv_prefix == ["drive", "files", "create"]
    if drive_parent_id and not is_drive_files_create and "--parent" not in required_flags:
        required_flags["--parent"] = drive_parent_id
    if drive_folder_name and "--folder" not in required_flags:
        required_flags["--folder"] = drive_folder_name
    if upload_root and not is_drive_files_create and "--upload-root" not in required_flags:
        required_flags["--upload-root"] = upload_root
    if mime_types and not is_drive_files_create and "--mime-type" not in required_flags:
        required_flags["--mime-type"] = mime_types[0]
    if is_drive_files_create and not allowed_flags:
        allowed_flags = ["--json", "--upload", "--upload-content-type", "--format"]
    try:
        max_writes = int(rule.get("max_writes_per_run") or 1)
    except (TypeError, ValueError):
        max_writes = 1
    try:
        max_upload_bytes = int(rule.get("max_upload_bytes") or rule.get("max_bytes") or 0)
    except (TypeError, ValueError):
        max_upload_bytes = 0
    return {
        "wrapper_name": wrapper_name,
        "argv_prefix": argv_prefix,
        "required_flags": required_flags,
        "drive_parent_id": drive_parent_id,
        "drive_folder_name": drive_folder_name,
        "upload_root": upload_root,
        "mime_types": mime_types,
        "filename_regex": filename_regex,
        "allowed_flags": allowed_flags,
        "max_writes_per_run": max(1, max_writes),
        "max_upload_bytes": max_upload_bytes,
    }


def _normalize_no_agent_script_entry(raw_entry: Any, policy: Mapping[str, Any]) -> dict[str, Any] | None:
    if isinstance(raw_entry, str):
        sha256 = raw_entry.strip().lower()
        if not sha256:
            return None
        try:
            ttl = int(policy.get("permit_ttl_seconds") or _NO_AGENT_RUN_DEFAULT_TTL_SECONDS)
        except (TypeError, ValueError):
            ttl = _NO_AGENT_RUN_DEFAULT_TTL_SECONDS
        return {"sha256": sha256, "label": "", "run_capability_ttl_seconds": ttl, "gws_writes": [], "required_files_sha256": []}
    if not isinstance(raw_entry, Mapping):
        return None
    sha256 = str(raw_entry.get("sha256") or raw_entry.get("script_sha256") or "").strip().lower()
    if not sha256:
        return None
    try:
        ttl = int(
            raw_entry.get("run_capability_ttl_seconds")
            or raw_entry.get("ttl_seconds")
            or policy.get("permit_ttl_seconds")
            or _NO_AGENT_RUN_DEFAULT_TTL_SECONDS
        )
    except (TypeError, ValueError):
        ttl = _NO_AGENT_RUN_DEFAULT_TTL_SECONDS
    try:
        ttl = max(30, min(ttl, int(policy.get("max_permit_ttl_seconds") or _NO_AGENT_RUN_DEFAULT_TTL_SECONDS)))
    except (TypeError, ValueError):
        ttl = max(30, min(ttl, _NO_AGENT_RUN_DEFAULT_TTL_SECONDS))
    gws_writes = raw_entry.get("gws_writes") or raw_entry.get("writes") or []
    normalized_writes = []
    if isinstance(gws_writes, Sequence) and not isinstance(gws_writes, (str, bytes, bytearray)):
        for item in gws_writes:
            normalized = _normalize_no_agent_write_rule(item)
            if normalized:
                normalized_writes.append(normalized)
    required_files = raw_entry.get("required_files_sha256") or raw_entry.get("required_files") or []
    normalized_required_files = []
    if isinstance(required_files, Sequence) and not isinstance(required_files, (str, bytes, bytearray)):
        for item in required_files:
            if not isinstance(item, Mapping):
                continue
            dep_path = str(item.get("path") or item.get("file") or "").strip()
            dep_sha = str(item.get("sha256") or item.get("hash") or "").strip().lower()
            if dep_path and dep_sha:
                normalized_required_files.append({"path": dep_path, "sha256": dep_sha})
    try:
        max_writes = int(raw_entry.get("max_writes_per_run") or 0)
    except (TypeError, ValueError):
        max_writes = 0
    if max_writes <= 0:
        max_writes = sum(item["max_writes_per_run"] for item in normalized_writes) or 1
    return {
        "sha256": sha256,
        "label": str(raw_entry.get("label") or raw_entry.get("name") or "").strip(),
        "run_capability_ttl_seconds": ttl,
        "max_writes_per_run": max_writes,
        "gws_writes": normalized_writes,
        "required_files_sha256": normalized_required_files,
    }


def _no_agent_script_allowlist(policy: Mapping[str, Any]) -> list[dict[str, Any]]:
    entries = policy.get("no_agent_script_allowlist_sha256") or []
    if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes, bytearray)):
        return []
    normalized: list[dict[str, Any]] = []
    for raw_entry in entries:
        entry = _normalize_no_agent_script_entry(raw_entry, policy)
        if entry:
            normalized.append(entry)
    return normalized


def _find_no_agent_script_allowlist_entry(script_sha256_hex: str, policy: Mapping[str, Any] | None = None) -> dict[str, Any] | None:
    policy = policy or _load_policy()
    target = script_sha256_hex.strip().lower()
    for entry in _no_agent_script_allowlist(policy):
        if entry.get("sha256") == target:
            return entry
    return None


def _parse_argv(argv: Sequence[str]) -> tuple[dict[str, str], list[str]]:
    flags: dict[str, str] = {}
    positionals: list[str] = []
    index = 0
    while index < len(argv):
        token = str(argv[index])
        if token.startswith("--"):
            if "=" in token:
                key, value = token.split("=", 1)
                flags[key] = value
                index += 1
                continue
            next_value = argv[index + 1] if index + 1 < len(argv) else ""
            if next_value and not str(next_value).startswith("--"):
                flags[token] = str(next_value)
                index += 2
                continue
            flags[token] = "true"
            index += 1
            continue
        positionals.append(token)
        index += 1
    return flags, positionals


def _path_within_root(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except Exception:
        return False


def _match_no_agent_write_rule(argv: Sequence[str], rule: Mapping[str, Any]) -> str | None:
    argv_list = [str(item) for item in argv]
    prefix = [str(item) for item in (rule.get("argv_prefix") or []) if str(item)]
    if prefix and argv_list[: len(prefix)] != prefix:
        return "command shape does not match the reviewed argv prefix"
    suffix = argv_list[len(prefix) :]
    flags, positionals = _parse_argv(suffix)
    wrapper_flags = rule.get("required_flags") or {}
    if not isinstance(wrapper_flags, Mapping):
        return "command policy is malformed"
    for flag, expected in wrapper_flags.items():
        actual = flags.get(str(flag))
        if actual is None:
            return f"missing required flag {flag}"
        if str(actual) != str(expected):
            return f"flag {flag} does not match the reviewed value"

    allowed_flags = {str(item) for item in rule.get("allowed_flags") or [] if str(item)}
    seen_flags: list[str] = []
    for token in suffix:
        token = str(token)
        if token.startswith("--"):
            seen_flags.append(token.split("=", 1)[0])
    if len(seen_flags) != len(set(seen_flags)):
        return "duplicate command flags are not allowed"
    if allowed_flags:
        unexpected = set(seen_flags) - allowed_flags
        if unexpected:
            return f"unexpected command flag is not allowed: {sorted(unexpected)[0]}"

    mime_types = [str(item) for item in rule.get("mime_types") or [] if str(item)]
    upload_root = str(rule.get("upload_root") or "").strip()
    source: Path | None = None

    if prefix == ["drive", "files", "create"]:
        if positionals:
            return "unexpected positional arguments are not allowed"
        expected_flags = {"--json", "--upload", "--upload-content-type", "--format"}
        if set(flags) != expected_flags:
            return "Drive create command must contain exactly the reviewed flags"
        if flags.get("--format") != "json":
            return "Drive create output format must be json"
        try:
            metadata = json.loads(flags.get("--json", ""))
        except (TypeError, json.JSONDecodeError):
            return "Drive create metadata is not valid JSON"
        if not isinstance(metadata, Mapping):
            return "Drive create metadata must be an object"
        if set(metadata) != {"name", "parents", "mimeType"}:
            return "Drive create metadata contains unreviewed fields"
        parent_id = str(rule.get("drive_parent_id") or "").strip()
        if parent_id and metadata.get("parents") != [parent_id]:
            return "Drive parent does not match the reviewed destination"
        source = Path(flags.get("--upload", "")).expanduser()
        if metadata.get("name") != source.name:
            return "Drive file name must match the reviewed upload basename"
        filename_regex = str(rule.get("filename_regex") or "").strip()
        if filename_regex:
            try:
                if re.fullmatch(filename_regex, source.name) is None:
                    return "Drive file name does not match the reviewed pattern"
            except re.error:
                return "command policy filename pattern is malformed"
        metadata_mime = str(metadata.get("mimeType") or "")
        upload_mime = str(flags.get("--upload-content-type") or "")
        if mime_types and (metadata_mime not in mime_types or upload_mime not in mime_types):
            return "mime type is not allowed by policy"
    else:
        if mime_types:
            mime_value = flags.get("--mime-type")
            if mime_value not in mime_types:
                return "mime type is not allowed by policy"
        if upload_root:
            if not positionals:
                return "missing upload source path"
            source = Path(positionals[0]).expanduser()

    if upload_root:
        if source is None or not str(source):
            return "missing upload source path"
        if source.is_symlink():
            return "upload source path must be a regular file"
        if not source.is_file():
            return f"upload source path is not a regular file: {source}"
        if not _path_within_root(source, Path(upload_root)):
            return "upload source path is outside the reviewed upload root"
        max_upload_bytes = int(rule.get("max_upload_bytes") or 0)
        if max_upload_bytes > 0 and source.stat().st_size > max_upload_bytes:
            return "upload source file exceeds the reviewed byte limit"
    return None


def _validate_no_agent_required_files(
    entry: Mapping[str, Any],
) -> tuple[list[dict[str, str]], str | None]:
    required_files = entry.get("required_files_sha256") or []
    if not isinstance(required_files, Sequence) or isinstance(required_files, (str, bytes, bytearray)):
        return [], "required dependency file policy is malformed"
    normalized: list[dict[str, str]] = []
    for raw_required in required_files:
        if not isinstance(raw_required, Mapping):
            return [], "required dependency file policy is malformed"
        required_path = str(raw_required.get("path") or raw_required.get("file") or "").strip()
        required_sha = str(raw_required.get("sha256") or raw_required.get("hash") or "").strip().lower()
        if not required_path or not re.fullmatch(r"[0-9a-f]{64}", required_sha):
            return [], "required dependency file policy is malformed"
        dep_path = Path(required_path).expanduser()
        if not dep_path.is_absolute():
            return [], f"dependency path must be absolute ({required_path})"
        if dep_path.is_symlink():
            return [], f"dependency path is not a regular file ({required_path})"
        try:
            resolved = dep_path.resolve(strict=True)
        except OSError:
            return [], f"dependency path could not be inspected ({required_path})"
        if not resolved.is_file():
            return [], f"dependency path is not a regular file ({resolved})"
        if script_sha256(resolved) != required_sha:
            return [], f"dependency hash mismatch for {resolved.name}"
        normalized.append({"path": str(resolved), "sha256": required_sha})
    return normalized, None


def _mint_no_agent_run_capability(script_path: Path, *, job_id: str = "", policy: Mapping[str, Any] | None = None) -> tuple[dict[str, str], bool, str | None]:
    policy = policy or _load_policy()
    if script_path.is_symlink() or not script_path.is_file():
        return {}, False, "no_agent script blocked: script path is not a regular file"
    try:
        raw = script_path.read_bytes()
    except OSError as exc:
        return {}, False, f"no_agent script blocked: script could not be inspected ({type(exc).__name__})"
    digest = hashlib.sha256(raw).hexdigest()
    entry = _find_no_agent_script_allowlist_entry(digest, policy)
    if entry is None:
        return {}, False, None
    normalized_required_files, dependency_error = _validate_no_agent_required_files(entry)
    if dependency_error:
        return {}, True, f"no_agent script blocked: {dependency_error}"
    rules = entry.get("gws_writes") or []
    if not rules:
        if script_has_recipient_write_risk(script_path):
            return {}, True, (
                "no_agent script blocked: reviewed allowlist entry needs explicit write rules "
                "for a script that contains external-write code"
            )
        return {}, True, None
    if not isinstance(rules, Sequence):
        return {}, True, "no_agent script blocked: reviewed allowlist entry is malformed"
    normalized_rules: list[dict[str, Any]] = []
    for rule in rules:
        normalized = _normalize_no_agent_write_rule(rule)
        if not normalized:
            return {}, True, "no_agent script blocked: reviewed write policy is malformed"
        normalized_rules.append(normalized)
    write_budget = min(
        int(entry.get("max_writes_per_run") or 1),
        sum(rule["max_writes_per_run"] for rule in normalized_rules),
    )
    run_id = secrets.token_hex(32)
    ttl = int(entry.get("run_capability_ttl_seconds") or _NO_AGENT_RUN_DEFAULT_TTL_SECONDS)
    ttl = max(30, min(ttl, int(policy.get("max_permit_ttl_seconds") or _NO_AGENT_RUN_DEFAULT_TTL_SECONDS)))
    now = time.time()
    entry = dict(entry)
    entry["required_files_sha256"] = normalized_required_files
    allowlist_json = json.dumps(_canonical(entry), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    with _LOCK:
        con = _connect()
        try:
            con.execute(
                """INSERT INTO no_agent_run_capabilities
                (run_id, script_sha256, script_path, job_id, created_at, expires_at,
                 remaining_writes, consumed_at, allowlist_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)""",
                (
                    run_id,
                    digest,
                    str(script_path),
                    job_id,
                    now,
                    now + ttl,
                    write_budget,
                    allowlist_json,
                ),
            )
            con.commit()
        finally:
            con.close()
    _audit(
        "no_agent_run_minted",
        run_id_hash=hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:16],
        script_sha256=digest[:16],
        script_path=str(script_path),
        job_id=job_id,
        remaining_writes=write_budget,
        expires_at=now + ttl,
    )
    return {_NO_AGENT_RUN_ENV: run_id}, True, None


def prepare_no_agent_script_run(script_path: Path, *, job_id: str = "") -> tuple[dict[str, str], bool, str | None]:
    env_overlay, allowlisted, reason = _mint_no_agent_run_capability(script_path, job_id=job_id)
    if reason:
        return {}, False, reason
    return env_overlay, allowlisted, None


def _consume_no_agent_run_write(run_id: str, wrapper_name: str, argv: Sequence[str]) -> str | None:
    run_id = str(run_id or "").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", run_id):
        return "no_agent run capability is missing or malformed"
    now = time.time()
    action_digest = action_hash(wrapper_name, {"argv": list(argv), "run_id": run_id[:8]})
    with _LOCK:
        con = _connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(
                """SELECT script_sha256, script_path, job_id, created_at, expires_at,
                          remaining_writes, allowlist_json
                   FROM no_agent_run_capabilities WHERE run_id=?""",
                (run_id,),
            ).fetchone()
            if not row:
                con.rollback()
                return "no_agent run capability is missing or expired"
            script_sha256_hex, script_path, job_id, created_at, expires_at, remaining_writes, allowlist_json = row
            if float(expires_at) < now or int(remaining_writes) <= 0:
                con.rollback()
                return "no_agent run capability is missing or expired"
            try:
                allowlist_entry = json.loads(allowlist_json)
            except Exception:
                con.rollback()
                return "no_agent run capability policy is malformed"
            if not isinstance(allowlist_entry, Mapping):
                con.rollback()
                return "no_agent run capability policy is malformed"
            script_file = Path(str(script_path)).expanduser()
            if script_file.is_symlink() or not script_file.is_file():
                con.rollback()
                return "no_agent run capability script is no longer a regular file"
            if script_sha256(script_file) != str(script_sha256_hex):
                con.rollback()
                return "no_agent run capability script hash changed after minting"
            _, dependency_error = _validate_no_agent_required_files(allowlist_entry)
            if dependency_error:
                con.rollback()
                return f"no_agent run capability dependency validation failed: {dependency_error}"
            rules = allowlist_entry.get("gws_writes")
            if not isinstance(rules, Sequence):
                con.rollback()
                return "no_agent run capability policy is malformed"
            matched_rule = None
            reason = None
            for rule in rules:
                normalized = _normalize_no_agent_write_rule(rule)
                if not normalized:
                    continue
                if normalized["wrapper_name"] != wrapper_name:
                    continue
                reason = _match_no_agent_write_rule(argv, normalized)
                if reason is None:
                    matched_rule = normalized
                    break
            if matched_rule is None:
                con.rollback()
                return reason or "no_agent run capability does not allow this wrapper command"
            matched_rule_json = json.dumps(
                _canonical(matched_rule),
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            rule_writes = con.execute(
                "SELECT COUNT(*) FROM no_agent_run_writes WHERE run_id=? AND rule_json=?",
                (run_id, matched_rule_json),
            ).fetchone()[0]
            if int(rule_writes) >= int(matched_rule.get("max_writes_per_run") or 1):
                con.rollback()
                return "no_agent run capability write rule limit is exhausted"
            consumed = con.execute(
                "UPDATE no_agent_run_capabilities SET remaining_writes = remaining_writes - 1, "
                "consumed_at = CASE WHEN remaining_writes <= 1 THEN ? ELSE consumed_at END "
                "WHERE run_id=? AND remaining_writes > 0 AND expires_at >= ?",
                (now, run_id, now),
            ).rowcount
            if consumed != 1:
                con.rollback()
                return "no_agent run capability is missing or expired"
            con.execute(
                """INSERT INTO no_agent_run_writes
                (run_id, wrapper_name, action_hash, argv_json, rule_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    run_id,
                    wrapper_name,
                    action_digest,
                    json.dumps(list(argv), ensure_ascii=False),
                    matched_rule_json,
                    now,
                ),
            )
            con.commit()
        finally:
            con.close()
    _audit(
        "no_agent_run_write_consumed",
        run_id_hash=hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:16],
        wrapper=wrapper_name,
        script_sha256=script_sha256_hex[:16],
        script_path=script_path,
        job_id=job_id,
        remaining_writes=max(0, int(remaining_writes) - 1),
    )
    return None


def _flatten_strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _flatten_strings(item)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            yield from _flatten_strings(item)


def _direct_instruction_from_session_source(
    source_refs: Sequence[Any],
    instruction_quote: str,
    *,
    max_age_seconds: int,
) -> str | None:
    """Return a verified direct-platform user instruction, never a prompt copy."""
    quote_norm = _normal(instruction_quote)
    if not quote_norm:
        return None
    for raw_ref in source_refs:
        match = _DIRECT_SESSION_REF_RE.fullmatch(str(raw_ref).strip())
        if not match:
            continue
        profile = match.group("profile")
        session_id = match.group("session")
        message_id = int(match.group("message"))
        if profile == "default":
            db_path = _home() / "state.db"
        else:
            db_path = _home() / "profiles" / profile / "state.db"
        if not db_path.is_file():
            continue
        try:
            from hermes_state import SessionDB

            db = SessionDB(db_path=db_path, read_only=True)
            try:
                session = db.get_session(session_id) or {}
                if str(session.get("source") or "").casefold() not in _TRUSTED_DIRECT_SOURCES:
                    continue
                window = db.get_messages_around(session_id, message_id, window=1)
                messages = window.get("window") or []
                source_message = next(
                    (item for item in messages if int(item.get("id") or 0) == message_id),
                    None,
                )
                if not source_message or source_message.get("role") != "user":
                    continue
                content = str(source_message.get("content") or "")
                if content.startswith(_SYNTHETIC_USER_PREFIXES):
                    continue
                timestamp = float(source_message.get("timestamp") or 0.0)
                if timestamp <= 0 or time.time() - timestamp > max_age_seconds:
                    continue
                if quote_norm not in _normal(content):
                    continue
                # A later explicit reversal wins. Mere status reports such as
                # "not sent" do not match these imperative cancellation forms.
                later = db.get_messages(
                    session_id,
                    include_inactive=False,
                    after_id=message_id,
                    limit=1000,
                )
                if any(
                    item.get("role") == "user"
                    and not str(item.get("content") or "").startswith(_SYNTHETIC_USER_PREFIXES)
                    and _CANCEL_INSTRUCTION_RE.search(str(item.get("content") or ""))
                    for item in later
                ):
                    continue
                return content
            finally:
                db.close()
        except Exception:
            continue
    return None


def _internal_marker(text: str) -> str | None:
    for pattern in _INTERNAL_MARKERS:
        match = pattern.search(text)
        if match:
            return match.group(0)
    return None


def _normal(text: str) -> str:
    return " ".join(str(text).casefold().split())


def _command_tokens(command: str) -> list[str]:
    return re.findall(r"[A-Za-z0-9_.:/@+-]+", command.casefold())


def _looks_like_gws_wrapper(command: str) -> bool:
    return bool(re.search(r"(?:^|[\s\"'])(?:[^\s\"']*/)?gws-(?:upvance|private|work|info-upvance)(?:[\s\"']|$)", command))


_HTTP_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _ast_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _ast_call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        prefix = _ast_call_name(node.func)
        return f"{prefix}()" if prefix else ""
    return ""


def _ast_string(node: ast.AST | None) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _python_source_has_recipient_write_risk(text: str) -> bool:
    """Detect straightforward Python network/mail writes without matching comments or strings."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return any(pattern.search(text) for pattern in _NO_AGENT_RISK_PATTERNS)

    network_vars: set[str] = set()
    for candidate in ast.walk(tree):
        if isinstance(candidate, ast.Assign):
            if any(isinstance(target, ast.Name) and target.id.casefold() == "sendupdates" for target in candidate.targets):
                return True
        if isinstance(candidate, ast.Dict):
            keys = {_ast_string(key).casefold() for key in candidate.keys if key is not None}
            if "sendupdates" in keys or ("attendees" in keys and any(key in keys for key in {"calendar", "event"})):
                return True
        if not isinstance(candidate, (ast.Assign, ast.AnnAssign)):
            continue
        value = candidate.value
        if value is None:
            continue
        value_name = _ast_call_name(value.func) if isinstance(value, ast.Call) else _ast_call_name(value)
        if not any(marker in value_name.casefold() for marker in ("requests", "httpx", "session", "client")):
            continue
        targets = candidate.targets if isinstance(candidate, ast.Assign) else [candidate.target]
        network_vars.update(target.id for target in targets if isinstance(target, ast.Name))

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _ast_call_name(node.func)
        low_name = name.casefold()
        leaf = low_name.rsplit(".", 1)[-1]
        networkish = any(
            marker in low_name
            for marker in ("requests", "httpx", "session", "client", "urllib", "urlopen")
        ) or low_name.split(".", 1)[0] in network_vars
        if leaf in {"post", "put", "patch", "delete"} and networkish:
            return True
        if leaf in {"sendmail", "send_message"}:
            return True
        if leaf == "request" and networkish:
            method = _ast_string(node.args[0]) if node.args else ""
            for keyword in node.keywords:
                if keyword.arg == "method":
                    method = _ast_string(keyword.value) or method
            if method.upper() in _HTTP_WRITE_METHODS:
                return True
        if leaf == "request" and ("urllib" in low_name or low_name == "request"):
            method = ""
            has_data = len(node.args) > 1 and not (
                isinstance(node.args[1], ast.Constant) and node.args[1].value is None
            )
            for keyword in node.keywords:
                if keyword.arg == "method":
                    method = _ast_string(keyword.value) or method
                elif keyword.arg == "data" and not (
                    isinstance(keyword.value, ast.Constant) and keyword.value.value is None
                ):
                    has_data = True
            if method.upper() in _HTTP_WRITE_METHODS or has_data:
                return True
        if leaf == "urlopen":
            has_data = len(node.args) > 1 and not (
                isinstance(node.args[1], ast.Constant) and node.args[1].value is None
            )
            has_data = has_data or any(
                keyword.arg == "data"
                and not (isinstance(keyword.value, ast.Constant) and keyword.value.value is None)
                for keyword in node.keywords
            )
            if has_data:
                return True
        if leaf in {"run", "popen", "call", "check_call", "check_output", "system"}:
            literals = [
                child.value
                for child in ast.walk(node)
                if isinstance(child, ast.Constant) and isinstance(child.value, str)
            ]
            joined = " ".join(literals)
            if any(pattern.search(joined) for pattern in _NO_AGENT_RISK_PATTERNS):
                return True
    return False


def _inline_python_has_recipient_write_risk(command: str) -> bool:
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        return any(pattern.search(command) for pattern in _NO_AGENT_RISK_PATTERNS)
    for index, token in enumerate(tokens[:-1]):
        executable = Path(token).name.casefold()
        if re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", executable) and tokens[index + 1] == "-c":
            if index + 2 < len(tokens) and _python_source_has_recipient_write_risk(tokens[index + 2]):
                return True
    return False


def _script_text_has_recipient_write_risk(script_path: Path, text: str) -> bool:
    if script_path.suffix.casefold() == ".py":
        return _python_source_has_recipient_write_risk(text)
    return any(pattern.search(text) for pattern in _NO_AGENT_RISK_PATTERNS)


def _terminal_is_risky(args: Mapping[str, Any]) -> bool:
    command = str(args.get("command") or "")
    if not command:
        return False
    if _looks_like_gws_wrapper(command):
        return False  # The wrapper has a stronger process-boundary gate.
    low = command.casefold()
    # Publishing code or a deployment changes an externally visible artifact.
    # Treat the carrier itself as risky even when it is wrapped in ssh or cd.
    if re.search(r"\bgit\s+push\b", low):
        return True
    if re.search(r"\b(?:npx\s+)?vercel\b", low) and re.search(r"\bdeploy\b|--prod\b", low):
        return True
    if re.search(r"\bgws\b", low):
        tokens = set(_command_tokens(low))
        if tokens & _WRITE_VERBS:
            return True
    if re.search(r"\bcurl\b", low) and re.search(r"(?:--request|-x)\s*(?:post|put|patch|delete)|(?:--data|-d)\b", low):
        return True
    if _inline_python_has_recipient_write_risk(command):
        return True
    # Test/compile module launchers may receive .py paths as data. Do not scan
    # those argument files as though Python were executing each one directly.
    if not re.search(r"[;|&\n]", command) and re.search(
        r"\bpython(?:\d+(?:\.\d+)*)?\b[^;|&\n]*\s-m\s+(?:pytest|unittest|py_compile|compileall)\b",
        low,
    ):
        return False
    # Inspect local script carriers only when the command can actually execute
    # or open them. Merely naming source files in git/rsync/diff commands is an
    # internal filesystem operation, not an external write.
    tokens = _command_tokens(command)
    launchers = {"python", "python2", "python3", "bash", "sh", "zsh", "source", "open"}
    has_launcher = any(Path(token).name in launchers for token in tokens)
    direct_script = bool(
        tokens
        and Path(tokens[0]).suffix.casefold()
        in {".py", ".sh", ".bash", ".zsh", ".command"}
    )
    if (has_launcher or direct_script) and re.search(
        r"(?:\.py|\.sh|\.bash|\.zsh|\.command)\b", low
    ):
        for raw in re.findall(
            r"(?:^|\s)([^\s'\"]+\.(?:py|sh|bash|zsh|command))(?=$|[\s'\";|&])",
            command,
        ):
            path = Path(raw).expanduser()
            if not path.is_absolute():
                path = Path(str(args.get("workdir") or os.getcwd())) / path
            try:
                risky_script = script_has_recipient_write_risk(path)
            except OSError:
                return True
            if risky_script:
                return True
    return False


def classify_action(tool_name: str, args: Mapping[str, Any]) -> str | None:
    """Return a risk class when an exact permit is required."""
    name = str(tool_name)
    if name == _GATE_TOOL:
        return None
    if name in _EXPLICIT_RISKY_TOOLS:
        return "recipient_message"
    if name == "terminal" and _terminal_is_risky(args):
        return "opaque_external_write"
    if name in {"cronjob", "cronjob_manage"}:
        action = str(args.get("action") or "").casefold()
        deliver = str(args.get("deliver") or "origin").casefold()
        prompt = str(args.get("prompt") or "")
        if action in {"create", "update", "run"} and (
            deliver not in {"", "local", "origin"}
            or bool(re.search(r"\b(?:send|email|invite|publish|post|message|calendar)\b", prompt, re.I))
        ):
            return "scheduled_external_action"
        return None
    low = name.casefold()
    parts = [p for p in re.split(r"[_:.]+", low) if p]
    if low.startswith("connectors__"):
        from tools.connectors.gateway.names import parse_connector_name
        connector = parse_connector_name(name)
        action_parts = re.split(r"[_:.]+", connector.tool.casefold()) if connector else []
        # Unknown connector operations are not evidence of read-only behavior.
        if not action_parts or action_parts[0] not in _READ_VERBS or any(p in _WRITE_VERBS for p in action_parts):
            return "external_service_write"
        return None
    if low.startswith("mcp__") or low.startswith("google") or low.startswith("linear"):
        if any(part in _WRITE_VERBS for part in parts) and not any(part in _READ_VERBS for part in parts[-2:]):
            return "external_service_write"
    return None


def _permit_matches(action_digest: str, session_id: str = "") -> bool:
    now = time.time()
    with _LOCK:
        con = _connect()
        try:
            con.execute("DELETE FROM permits WHERE expires_at < ? OR consumed_at IS NOT NULL", (now - 86400,))
            row = con.execute(
                """SELECT permit_id, session_id FROM permits
                WHERE action_hash=? AND consumed_at IS NULL AND expires_at>=?
                ORDER BY created_at DESC LIMIT 1""",
                (action_digest, now),
            ).fetchone()
            if not row:
                con.commit()
                return False
            permit_id, issuer_session = row
            if session_id and issuer_session and session_id != issuer_session:
                con.commit()
                return False
            # Pre-action audit is durable before the permit is consumed. If
            # auditing fails, the exception propagates and the handler/provider
            # is never invoked.
            _audit(
                "permit_consuming", permit_id=permit_id,
                action_hash=action_digest[:16], session_id=session_id,
            )
            changed = con.execute(
                "UPDATE permits SET consumed_at=? WHERE permit_id=? AND consumed_at IS NULL",
                (now, permit_id),
            ).rowcount
            con.commit()
            return changed == 1
        finally:
            con.close()


def enforce_tool_dispatch(tool_name: str, args: Mapping[str, Any], *, session_id: str = "", user_task: str = "") -> str | None:
    """Return a blocking reason or None. Called inside ToolRegistry.dispatch."""
    risk = classify_action(tool_name, args)
    if not risk or gate_mode() == "off":
        return None
    digest = action_hash(tool_name, args)
    if _permit_matches(digest, session_id=session_id):
        return None
    _audit("blocked", tool=tool_name, risk=risk, action_hash=digest[:16], session_id=session_id)
    if gate_mode() == "observe":
        return None
    return (
        "Recipient-visible action blocked by the action gate. No external change was made. "
        f"Authorize this exact tool/argument pair first with `{_GATE_TOOL}`; "
        f"risk={risk}, action_hash={digest[:16]}."
    )


def authorize(
    *,
    target_tool: str,
    target_args: Mapping[str, Any],
    review: Mapping[str, Any],
    user_task: str,
    session_id: str = "",
) -> dict[str, Any]:
    """Validate a boundary review and create one short-lived exact permit."""
    policy = _load_policy()
    if gate_mode() == "off":
        return {"ok": False, "error": "action gate is disabled"}
    instruction_quote = str(review.get("user_instruction_quote") or "").strip()
    source_refs = review.get("source_refs")
    if not isinstance(source_refs, list) or not source_refs or not all(str(item).strip() for item in source_refs):
        return {"ok": False, "error": "source_refs must identify the live direct sources checked"}
    authoritative_user_task = user_task.strip()
    if policy.get("require_user_task", True):
        live_match = bool(
            authoritative_user_task
            and instruction_quote
            and _normal(instruction_quote) in _normal(authoritative_user_task)
        )
        if not live_match:
            authoritative_user_task = _direct_instruction_from_session_source(
                source_refs,
                instruction_quote,
                max_age_seconds=int(policy.get("max_direct_source_age_seconds") or 86400),
            ) or ""
        if not authoritative_user_task:
            return {
                "ok": False,
                "error": (
                    "authorization lacks a live instruction or a verified, "
                    "recent direct-platform session source; fails closed"
                ),
            }
    audience = review.get("audience")
    if not isinstance(audience, list) or not audience or not all(str(item).strip() for item in audience):
        return {"ok": False, "error": "audience must list every recipient or shared destination"}
    visible = review.get("recipient_visible_fields")
    if not isinstance(visible, Mapping):
        return {"ok": False, "error": "recipient_visible_fields must contain the final shared artifact"}
    required_checks = ("live_source_checked", "audience_confirmed", "internal_only_removed", "final_artifact_verified")
    checks = review.get("checks")
    if not isinstance(checks, Mapping) or any(checks.get(name) is not True for name in required_checks):
        return {"ok": False, "error": "all boundary checks must be explicitly true", "required_checks": list(required_checks)}
    transition = str(review.get("transition") or "")
    if transition not in {"new_external", "internal_to_external", "update_external", "scheduled_external"}:
        return {"ok": False, "error": "transition must describe the external visibility change"}
    for text in _flatten_strings(visible):
        marker = _internal_marker(text)
        if marker:
            return {"ok": False, "error": f"recipient-visible field contains an internal-only marker: {marker}"}
    risk = classify_action(target_tool, target_args)
    if not risk and not str(target_tool).startswith("gws-"):
        return {"ok": False, "error": "target action is not classified as recipient-visible or external"}
    ttl = int(review.get("ttl_seconds") or policy.get("permit_ttl_seconds") or 300)
    ttl = max(30, min(ttl, int(policy.get("max_permit_ttl_seconds") or 900)))
    digest = action_hash(target_tool, target_args)
    permit_id = uuid.uuid4().hex
    now = time.time()
    instruction_hash = hashlib.sha256(authoritative_user_task.encode("utf-8")).hexdigest()
    # Persist the pre-action authorization record before minting the permit.
    # If the audit cannot be written, authorization fails closed and no permit
    # exists to consume.
    _audit(
        "authorization_prepared", permit_id=permit_id, tool=target_tool,
        risk=risk or "gws_write", action_hash=digest[:16], session_id=session_id,
        audience_count=len(audience), source_ref_count=len(source_refs),
        transition=transition, expires_at=now + ttl,
    )
    with _LOCK:
        con = _connect()
        try:
            con.execute(
                """INSERT INTO permits
                (permit_id, action_hash, tool_name, session_id, created_at, expires_at,
                 consumed_at, instruction_hash, audience_json, source_refs_json)
                VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)""",
                (
                    permit_id, digest, target_tool, session_id or "", now, now + ttl,
                    instruction_hash, json.dumps(audience, ensure_ascii=False),
                    json.dumps(source_refs, ensure_ascii=False),
                ),
            )
            con.commit()
        finally:
            con.close()
    return {
        "ok": True,
        "permit_id": permit_id,
        "action_hash": digest[:16],
        "expires_in_seconds": ttl,
        "one_shot": True,
        "message": "Exact action authorized once. Execute it unchanged before the permit expires.",
    }


def gws_is_write(argv: Sequence[str]) -> bool:
    tokens = [str(item).casefold() for item in argv if not str(item).startswith("{")]
    if not tokens:
        return False
    joined = " ".join(tokens)
    patterns = (
        r"\bcalendar\s+events\s+(?:insert|update|patch|delete|move|import|quickadd)\b",
        r"\bgmail\s+users\s+(?:messages\s+send|drafts\s+send)\b",
        r"\bdrive\s+(?:upload|create-folder|files\s+(?:create|update|delete|copy)|permissions\s+(?:create|update|delete|copy))\b",
        r"\bpeople\s+people\s+(?:createcontact|updatecontact|deletecontact)\b",
        r"\b(?:docs|sheets)\b.*\b(?:create|update|batchupdate|append|clear|delete)\b",
    )
    return any(re.search(pattern, joined) for pattern in patterns)


def enforce_gws_wrapper(wrapper_name: str, argv: Sequence[str]) -> str | None:
    if not gws_is_write(argv) or gate_mode() == "off":
        return None
    run_id = os.getenv(_NO_AGENT_RUN_ENV, "").strip()
    if run_id:
        reason = _consume_no_agent_run_write(run_id, wrapper_name, argv)
        return reason
    target_args = {"argv": list(argv)}
    digest = action_hash(wrapper_name, target_args)
    if _permit_matches(digest):
        return None
    _audit("blocked", tool=wrapper_name, risk="gws_write", action_hash=digest[:16], session_id="")
    if gate_mode() == "observe":
        return None
    return (
        "Google Workspace write blocked by the action gate; no change was made. "
        f"Authorize target_tool={wrapper_name!r} with target_args={{'argv': [...]}} "
        f"using the exact argv and then retry. action_hash={digest[:16]}"
    )


def script_has_recipient_write_risk(script_path: Path) -> bool:
    text = script_path.read_text(encoding="utf-8", errors="replace")
    return _script_text_has_recipient_write_risk(script_path, text)


def guard_no_agent_script(script_path: Path) -> str | None:
    if gate_mode() in {"off", "observe"}:
        return None
    try:
        raw = script_path.read_bytes()
        text = raw.decode("utf-8", errors="replace")
    except OSError as exc:
        _audit("no_agent_script_blocked", script=str(script_path), reason="unreadable")
        return f"no_agent script blocked: script could not be inspected ({type(exc).__name__})"
    if not _script_text_has_recipient_write_risk(script_path, text):
        return None
    digest = hashlib.sha256(raw).hexdigest()
    _audit("no_agent_script_blocked", script=str(script_path), sha256=digest)
    return (
        "no_agent script blocked: recipient-visible/provider-write code cannot run "
        "outside the action gate. Convert this job to a gated agent/connector path. "
        "No script code was executed."
    )


def resolve_no_agent_script(script: str, workdir: str | None = None) -> Path:
    path = Path(script).expanduser()
    if path.is_absolute():
        return path
    if workdir:
        candidate = Path(workdir).expanduser() / path
        if candidate.exists():
            return candidate
    return _home() / "scripts" / path


def wrapper_cli(argv: Sequence[str]) -> int:
    if len(argv) < 2:
        print("usage: gws-action-gate <wrapper-name> [gws args...]", file=sys.stderr)
        return 2
    reason = enforce_gws_wrapper(argv[0], argv[1:])
    if reason:
        print(json.dumps({"error": reason}, ensure_ascii=False), file=sys.stderr)
        return 73
    return 0


if __name__ == "__main__":
    raise SystemExit(wrapper_cli(sys.argv[1:]))
