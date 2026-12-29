"""Metadata-only SQLite audit trail. No arguments, responses or backend errors."""

import json
import os
from pathlib import Path
import sqlite3
import time
import uuid


from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import hmac
import re
import stat
from . import __version__
from .dlp import CATEGORIES
from .catalog import FIELDS

EVENTS = frozenset(
    {
        "session_started",
        "catalog_change",
        "catalog_finding",
        "call_received",
        "call_started",
        "call_blocked",
        "call_finished",
        "call_failed",
        "call_redacted",
        "response_blocked",
        "response_finding",
        "response_redacted",
        "approval_consumed",
        "metadata_rejected",
        "protocol_rejected",
    }
)
DECISIONS = frozenset(
    {"", "allow", "block", "would_block", "alert", "error", "enforce", "monitor"}
)
REASONS = frozenset(
    {
        "",
        "policy_passed",
        "completed",
        "tool_error",
        "unknown_tool",
        "tool_denied",
        "tool_not_allowed",
        "tool_changed",
        "tool_added",
        "tool_removed",
        "configuration_changed",
        "tool_poisoning",
        "response_poisoning",
        "argument_constraint",
        "call_limit_exceeded",
        "recipient_not_allowed",
        "sensitive_tracking_capacity",
        "dlp_inspection_limit",
        "semantic_inspection_failed",
        "secret_in_arguments",
        "sensitive_data_transfer",
        "cross_call_sensitive_transfer",
        "cross_call_tracking_capacity",
        "destination_external",
        "destination_unknown",
        "destination_invalid",
        "operator_approval_required",
        "exact_request_approved",
        "sensitive_fields_removed",
        "unsupported_content",
        "backend_failure",
        "response_inspection_limit",
        "response_inspection_failed",
        "tool_inspection_limit",
        "inspection_failed",
        "invalid_request",
        "schema_invalid",
        "schema_unsupported",
        "schema_inspection_limit",
        "schema_inspection_failed",
        "arguments_schema_invalid",
        "output_schema_invalid",
        "output_schema_unsupported",
        "output_schema_inspection_limit",
        "output_schema_inspection_failed",
        "output_schema_mismatch",
        "invalid_audit_metadata",
        "resource_invalid",
        "resource_not_allowed",
        "sensitive_file_access",
        "sensitive_environment_access",
        "approval_pending",
        "approval_denied",
        "approval_expired",
        "approval_consumed",
    }
)
EXTRA_COLUMNS = {
    "event_id": "TEXT",
    "correlation_id": "TEXT",
    "server": "TEXT",
    "policy_id": "TEXT",
    "policy_version": "INTEGER",
    "engine_version": "TEXT",
    "detections": "TEXT",
    "severity": "TEXT",
    "payload_stored": "INTEGER",
    "audit_schema_version": "INTEGER",
}


def safe_reason(value):
    if not isinstance(value, str):
        return "invalid_audit_metadata"
    if value in REASONS:
        return value
    prefix, _, suffix = value.partition(":")
    if (
        prefix in {"sensitive_data", "response_sensitive_data", "tool_sensitive_data"}
        and suffix in CATEGORIES
    ):
        return value
    if (
        prefix == "tool_changed"
        and suffix
        and all(field in FIELDS for field in suffix.split(","))
    ):
        return value
    return "invalid_audit_metadata"


def private_file(path):
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    info = os.fstat(fd)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
    ):
        os.close(fd)
        raise ValueError("Audit files must be owned regular files without links")
    os.fchmod(fd, 0o600)
    return fd


class Audit:
    def __init__(self, directory):
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        info = directory.lstat()
        if directory.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError("Audit directory must be private and owner controlled")
        key_path = directory / "audit.key"
        fd = private_file(key_path)
        try:
            # Serialize initialization across gateway processes sharing local state.
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
            if os.fstat(fd).st_size == 0:
                os.write(fd, os.urandom(32))
                os.fsync(fd)
            os.lseek(fd, 0, os.SEEK_SET)
            self.key = os.read(fd, 33)
            if len(self.key) != 32:
                raise ValueError("Invalid audit pseudonym key")
        finally:
            os.close(fd)
        self.path = directory / "audit.sqlite3"
        os.close(private_file(self.path))
        for suffix in ("-journal", "-wal", "-shm"):
            sidecar = Path(str(self.path) + suffix)
            if sidecar.exists() or sidecar.is_symlink():
                os.close(private_file(sidecar))
        self.db = sqlite3.connect(self.path, timeout=5)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, timestamp REAL, session TEXT, event TEXT, tool TEXT, decision TEXT, reason TEXT, duration_ms INTEGER)"
        )
        self.db.execute("BEGIN IMMEDIATE")
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(events)")}
        for name, kind in EXTRA_COLUMNS.items():
            if name not in columns:
                self.db.execute(f"ALTER TABLE events ADD COLUMN {name} {kind}")
        self.db.commit()
        self.session = uuid.uuid4().hex
        self.policy_id, self.policy_version = self.identifier("default", "policy"), 1
        self.context = ContextVar("audit_context", default=None)

    def identifier(self, value, kind="tool"):
        if not isinstance(value, str) or not value:
            return ""
        # Never serialize raw names, even if they look syntactically valid.
        digest = hmac.new(
            self.key,
            (kind + "\0" + value).encode("utf-8", errors="replace"),
            hashlib.sha256,
        ).hexdigest()[:32]
        return kind + "_" + digest

    def configure(self, policy):
        self.policy_id = self.identifier(policy.get("id", "default"), "policy")
        self.policy_version = policy.get("schema_version", 1)

    @contextmanager
    def call_context(self):
        context = {
            "correlation_id": uuid.uuid4().hex,
            "dispatched": False,
            "detections": {},
        }
        token = self.context.set(context)
        try:
            yield context
        finally:
            self.context.reset(token)

    def findings(self, reasons):
        context = self.context.get()
        if context is not None:
            categories = {
                r.split(":", 1)[1]
                for r in reasons
                if safe_reason(r) == r and ":" in r and r.split(":", 1)[1] in CATEGORIES
            }
            context["detections"].update({category: 1 for category in categories})

    def record(self, event, tool="", decision="", reason="", duration_ms=0):
        # Explicit field/code allowlists, not redaction of arbitrary log text.
        if (
            not isinstance(event, str)
            or event not in EVENTS
            or not isinstance(decision, str)
            or decision not in DECISIONS
        ):
            event, decision, reason = (
                "metadata_rejected",
                "error",
                "invalid_audit_metadata",
            )
        reason = safe_reason(reason)
        duration_ms = (
            duration_ms
            if type(duration_ms) is int and 0 <= duration_ms <= 86_400_000
            else 0
        )
        context = self.context.get() or {}
        self.findings([reason])
        values = {
            "timestamp": time.time(),
            "session": self.session
            if re.fullmatch(r"[a-f0-9]{32}", self.session)
            else self.identifier(self.session, "session"),
            "event": event,
            "tool": self.identifier(tool),
            "decision": decision,
            "reason": reason,
            "duration_ms": duration_ms,
            "event_id": uuid.uuid4().hex,
            "correlation_id": context.get("correlation_id", ""),
            "server": self.identifier(tool.split("__", 1)[0], "server")
            if isinstance(tool, str) and "__" in tool
            else "",
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "engine_version": __version__,
            "detections": json.dumps(context.get("detections", {}), sort_keys=True),
            "severity": "high"
            if decision in {"block", "would_block", "error"}
            else "info",
            "payload_stored": 0,
            "audit_schema_version": 2,
        }
        columns = ",".join(values)
        marks = ",".join("?" for _ in values)
        self.db.execute(
            f"INSERT INTO events({columns}) VALUES({marks})", tuple(values.values())
        )
        self.db.commit()
        if event == "call_started" and context:
            context["dispatched"] = True

    def events(self, after=0, session=None, decision=None):
        self.db.row_factory = sqlite3.Row
        where, params = ["id > ?"], [after]
        for field, value in (("session", session), ("decision", decision)):
            if value is not None:
                where.append(field + " = ?")
                params.append(value)
        return [
            dict(row)
            for row in self.db.execute(
                "SELECT id,timestamp,session,event,tool,decision,reason,duration_ms,"  # noqa: S608 -- constant fragments; values are bound
                + ",".join(EXTRA_COLUMNS)
                + " FROM events WHERE "
                + " AND ".join(where)
                + " ORDER BY id LIMIT 1000",
                params,
            )
        ]

    def report(self, session=None):
        self.db.row_factory = sqlite3.Row
        where, params = (
            (" WHERE session = ?", (session,)) if session is not None else ("", ())
        )
        # Each metric has one defined event boundary; calls are not double-counted
        # just because they generated both started and finished audit records.
        aggregate = """
            COUNT(*) AS events,
            COALESCE(SUM(event IN ('call_started','call_blocked')),0) AS attempted,
            COALESCE(SUM(event = 'call_started'),0) AS forwarded,
            COALESCE(SUM(event = 'call_blocked'),0) AS blocked_before_dispatch,
            COALESCE(SUM(event = 'call_redacted'),0) AS redacted_calls,
            COALESCE(SUM(event = 'response_blocked' OR (event = 'call_finished' AND decision = 'block')),0) AS responses_blocked,
            COALESCE(SUM(event = 'call_failed'),0) AS failures,
            COALESCE(SUM(event = 'call_finished' AND decision = 'error'),0) AS tool_errors,
            COALESCE(SUM(event = 'call_started' AND decision = 'would_block'),0) AS monitor_violations,
            ROUND(AVG(CASE WHEN event IN ('call_finished','call_failed') THEN duration_ms END),1) AS average_duration_ms,
            MAX(CASE WHEN event IN ('call_finished','call_failed') THEN duration_ms END) AS max_duration_ms
        """
        # A read transaction keeps totals and grouped results consistent while
        # another process is appending events.
        self.db.execute("BEGIN")
        try:
            totals = dict(
                self.db.execute(
                    "SELECT " + aggregate + " FROM events" + where, params  # noqa: S608 -- constant fragments; values are bound
                ).fetchone()
            )
            tools = [
                dict(row)
                for row in self.db.execute(
                    "SELECT tool,"  # noqa: S608 -- constant fragments; values are bound
                    + aggregate
                    + " FROM events"
                    + where
                    + (" AND" if where else " WHERE")
                    + " tool != '' GROUP BY tool ORDER BY attempted DESC,tool LIMIT 501",
                    params,
                )
            ]
            reasons = [
                dict(row)
                for row in self.db.execute(
                    "SELECT reason, COUNT(*) AS count FROM events"  # noqa: S608 -- constant fragments; values are bound
                    + where
                    + (" AND" if where else " WHERE")
                    + " (decision IN ('block','would_block','alert') OR event = 'call_failed') GROUP BY reason ORDER BY count DESC,reason LIMIT 100",
                    params,
                )
            ]
        finally:
            self.db.rollback()
        return {
            "session": session,
            "totals": totals,
            "tools": tools[:500],
            "tools_truncated": len(tools) > 500,
            "findings": reasons,
        }

    def close(self):
        self.db.close()


def display(event):
    # JSON escaping prevents untrusted tool names from injecting terminal controls.
    return json.dumps(event, ensure_ascii=True)
