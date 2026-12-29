"""A deliberately small tools-only MCP server and upstream client."""

import asyncio
import re
import time
from pathlib import Path

from .security import Guard, encode, fingerprint, poisoned
from .transport import Backend, BackendError, LIMIT, VERSIONS
from .http_transport import HTTPBackend
from .jsonio import loads
from . import __version__
from .sandbox import protect_state
from .approvals import Approvals
from .protections import inspect_catalog, inspect_response
from .schema import validate as validate_schema, validate_output


class Gateway:
    def __init__(self, config, audit, mode="enforce", baseline=None):
        self.config, self.audit, self.mode = config, audit, mode
        self.audit.configure(config["policy"])
        self.guard = Guard(config["policy"])
        self.backends = {}
        self.approved = None
        self.baseline = baseline
        self.routes = {}
        self.catalog_components = {}
        self.approvals = Approvals(audit.path.parent) if config["policy"].get("approvals", {}).get("enabled", False) else None
        # 0 (default) refreshes the upstream catalog before every call.
        self.refresh_seconds = config["policy"].get("catalog", {}).get("refresh_seconds", 0)
        self.clock = time.monotonic
        self.cached_tools = None
        self.fresh_until = 0.0
        # Open alert keys: an unchanged finding is recorded once, not per call.
        self.open_changes = set()
        self.open_listing_findings = set()

    async def start(self):
        try:
            for name, spec in self.config["servers"].items():
                if self.config["policy"].get("require_sandbox") and "url" not in spec and "sandbox" not in spec:
                    raise ValueError("Local server sandbox is required")
                if "sandbox" in spec:
                    protect_state(spec["sandbox"], self.audit.path.parent)
                backend_type = HTTPBackend if "url" in spec else Backend
                backend = backend_type(name, spec, self.config["timeout_seconds"])
                self.backends[name] = backend
                await backend.start()
            tools = await self.discover()
            current = self.snapshot(tools)
            self.approved = self.baseline if self.baseline is not None else current
            self.audit.record("session_started", decision=self.mode)
            return tools
        except BaseException:
            await self.close()
            raise

    async def discover(self):
        from .catalog import components
        tools, routes, hashes = [], {}, {}
        for name, backend in self.backends.items():
            # Clear first: a notification during this listing marks it stale again.
            backend.catalog_stale = False
            for tool in await backend.tools():
                if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", tool["name"]):
                    raise BackendError("invalid_tool_name")
                if not isinstance(tool.get("inputSchema"), dict):
                    raise BackendError("invalid_tool_schema")
                alias = name + "__" + tool["name"]
                if alias in routes:
                    raise BackendError("duplicate_tool_name")
                routes[alias] = (backend, tool["name"])
                hashes[alias] = components(tool)
                # Drop extensions/annotations: upstream claims are not trusted.
                public = {k: tool[k] for k in ("description", "inputSchema", "outputSchema", "title") if k in tool}
                public["name"] = alias
                tools.append(public)
        if len(encode(tools).encode()) > LIMIT // 2:
            raise BackendError("aggregate_catalog_too_large")
        self.routes = routes
        self.catalog_components = hashes
        self.cached_tools = tools
        self.fresh_until = self.clock() + self.refresh_seconds
        if self.guard.window is not None:
            self.guard.window.destinations = {alias: backend.name for alias, (backend, _) in routes.items()}
        return tools

    async def catalog(self, force=False):
        """Return (tools, refreshed). Reuse the catalog only within the configured TTL."""
        if (not force and self.cached_tools is not None and self.refresh_seconds > 0 and self.clock() < self.fresh_until
                and not any(backend.catalog_stale for backend in self.backends.values())):
            return self.cached_tools, False
        return await self.discover(), True

    def snapshot(self, tools):
        # Bind approvals to configured command, arguments, cwd and environment,
        # without storing any of those possibly sensitive values in the file.
        return {"version": 2, "configuration": fingerprint(self.config), "tools": {t["name"]: fingerprint(t) for t in tools}, "components": self.catalog_components}

    def changed(self, tool, tools):
        current = self.snapshot(tools)
        return (self.approved.get("configuration") != current["configuration"] or self.approved.get("tools", {}).get(tool) != current["tools"].get(tool) or bool(self.approved.get("components", {}).get(tool)) and self.approved["components"][tool] != current["components"].get(tool))

    def catalog_findings(self, tools):
        from .catalog import differences
        changes = differences(self.approved, self.snapshot(tools))
        current = set()
        for change in changes:
            reason = change["reason"]
            if change["fields"]:
                reason += ":" + ",".join(change["fields"])
            key = (change["tool"], reason)
            current.add(key)
            if key not in self.open_changes:
                self.audit.record("catalog_change", change["tool"], "alert", reason)
        # Resolved changes drop out, so a later recurrence is alerted again.
        self.open_changes = current
        return changes

    async def list_tools(self):
        tools = await self.discover()
        self.catalog_findings(tools)
        visible, current = [], set()
        for tool in tools:
            p = self.config["policy"]
            reason = "tool_changed" if p.get("block_tool_changes", True) and self.changed(tool["name"], tools) else "tool_poisoning" if p.get("block_poisoning", True) and poisoned(tool) else None
            private_metadata = inspect_catalog(tool['name'], tool, p)
            reason = reason or (private_metadata[0] if private_metadata else None)
            reason = reason or validate_schema(tool['inputSchema'], definition_only=True) or validate_output(tool)
            if reason:
                current.add((tool["name"], reason))
                if (tool["name"], reason) not in self.open_listing_findings:
                    self.audit.record("catalog_finding", tool["name"], "alert", reason)
                if self.mode == "enforce":
                    continue
            visible.append(tool)
        self.open_listing_findings = current
        return {"tools": visible}

    async def call(self, params):
        # Audit failures propagate: never forward an unaudited protected action.
        import sqlite3
        with self.audit.call_context() as context:
            name = params.get("name", "") if isinstance(params, dict) else ""
            self.audit.record("call_received", name)
            try:
                return await self._call(params)
            except sqlite3.Error:
                raise
            except Exception:
                event = "call_failed" if context["dispatched"] else "call_blocked"
                self.audit.record(event, name, "error" if context["dispatched"] else "block", "inspection_failed")
                return self.blocked("inspection_failed; outcome may be unknown" if context["dispatched"] else "inspection_failed")

    async def _call(self, params):
        if set(params) - {"name", "arguments", "_meta"}:
            raise ValueError("Unsupported tools/call parameters")
        name, args = params.get("name"), params.get("arguments", {})
        if not isinstance(name, str) or not isinstance(args, dict):
            raise ValueError("Tool name and argument object required")
        started = time.monotonic()
        # Refresh before dispatch unless a bounded TTL is configured. Neither
        # prevents a dishonest server from lying or changing after the check.
        tools, refreshed = await self.catalog()
        tool = next((t for t in tools if t["name"] == name), None)
        if tool is None and not refreshed:
            tools, refreshed = await self.catalog(force=True)
            tool = next((t for t in tools if t["name"] == name), None)
        self.catalog_findings(tools)
        if tool is None:
            self.audit.record("call_blocked", "", "block", "unknown_tool")
            return self.blocked("unknown_tool")
        p = self.config["policy"]
        schema_reason = validate_schema(tool['inputSchema'], args)
        redacted = 0
        if self.mode == "enforce":
            args, reasons, redacted = self.guard.prepare_call(name, args)
            self.audit.findings(["sensitive_data:" + c for c in self.guard.last_categories])
        else:
            reasons = self.guard.inspect_reasons(name, args)
        if schema_reason:
            reasons.append(schema_reason)
        if redacted:
            rewritten_schema_reason = validate_schema(tool['inputSchema'], args)
            if rewritten_schema_reason:
                reasons.append(rewritten_schema_reason)
        # Check before dispatch: a result that can never be validated would be
        # withheld only after the tool had already taken effect.
        output_reason = validate_output(tool)
        if output_reason:
            reasons.append(output_reason)
        from .security import matches
        if self.approvals is not None and matches(name, p.get("approvals", {}).get("tools", [])):
            reasons.append("operator_approval_required")
        if p.get("block_tool_changes", True) and self.changed(name, tools):
            reasons.insert(0, "tool_changed")
        if p.get("block_poisoning", True) and poisoned(tool):
            reasons.insert(0, "tool_poisoning")
        reasons.extend(inspect_catalog(name, tool, p))
        self.audit.findings(reasons)
        reason = reasons[0] if reasons else None
        if reason and self.mode == "enforce":
            approved = False
            settings = p.get("approvals", {})
            patterns = settings.get("reasons", ["sensitive_data:*", "sensitive_data_transfer"])
            # Every violation must be approvable. An approved recipient change
            # cannot mask a separate secret or hard policy violation.
            if self.approvals is not None and all(r != "sensitive_data:opaque_payload" and (r == "operator_approval_required" or matches(r, patterns)) for r in reasons):
                status, identifier = self.approvals.claim_or_request(self.audit.session, name, fingerprint(self.config), fingerprint(tool), reasons, args, settings.get("ttl_seconds", 120))
                approved = status == "consumed"
                if not approved:
                    self.audit.record("call_blocked", name, "block", "approval_" + status)
                    return self.blocked("approval_" + status + ("; request_id=" + identifier if identifier else "") + ("; request_arguments_redacted=true" if redacted else ""))
            if not approved:
                self.audit.record("call_blocked", name, "block", reason)
                return self.blocked(reason)
            self.audit.record("approval_consumed", name, "allow", "exact_request_approved")
            reason = None
        # Write intent before dispatch; audit failure prevents the operation.
        if redacted:
            self.audit.record("call_redacted", name, "allow", "sensitive_fields_removed")
        self.audit.record("call_started", name, "would_block" if reason else "allow", reason or "policy_passed")
        self.guard.record_dispatch(name, args)
        backend, original = self.routes[name]
        try:
            result = await backend.request("tools/call", {"name": original, "arguments": args})
            if not isinstance(result.get("content"), list) or not isinstance(result.get("isError", False), bool):
                raise BackendError("invalid_tool_result")
            # This MVP inspects text and structured JSON only. Do not silently
            # bypass inspection via images, embedded resources or custom blocks.
            if any(not isinstance(block, dict) or block.get("type") != "text" or not isinstance(block.get("text"), str) for block in result["content"]):
                self.audit.record("response_blocked", name, "block", "unsupported_content")
                return self.blocked("unsupported_content")
            public = {k: result[k] for k in ("structuredContent", "isError") if k in result}
            public["content"] = [{"type": "text", "text": block["text"]} for block in result["content"]]
            self.guard.observe(name, public)
            output_reason = validate_output(tool, public)
            public, response_reasons, response_redacted = inspect_response(name, public, p, self.mode == "enforce", audit_findings=self.audit.findings)
            if response_redacted and not output_reason:
                output_reason = validate_output(tool, public)
            if output_reason:
                response_reasons.append(output_reason)
            self.audit.findings(response_reasons)
            if response_reasons:
                self.audit.record("response_finding", name, "block" if self.mode == "enforce" else "would_block", response_reasons[0])
            if response_redacted:
                self.audit.record("response_redacted", name, "allow", "sensitive_fields_removed")
                public.setdefault("_meta", {})["mcpsentry_response"] = {"redacted": True, "fields_changed": response_redacted}
                public["content"].append({"type": "text", "text": "MCP-Sentry redacted sensitive data from this tool response."})
            decision = "block" if response_reasons and self.mode == "enforce" else "would_block" if response_reasons else "error" if public.get("isError") else "allow"
            self.audit.record("call_finished", name, decision, response_reasons[0] if response_reasons else "tool_error" if public.get("isError") else "completed", int((time.monotonic() - started) * 1000))
            if decision == "block":
                return self.blocked(response_reasons[0])
            if redacted:
                public.setdefault("_meta", {})["mcpsentry"] = {"redacted": True, "fields_changed": redacted}
                public["content"].append({"type": "text", "text": f"MCP-Sentry removed sensitive data from {redacted} configured field(s) before forwarding this call."})
            return public
        except BackendError:
            self.audit.record("call_failed", name, "error", "backend_failure", int((time.monotonic() - started) * 1000))
            return self.blocked("backend_failure; outcome may be unknown, do not retry blindly")

    @staticmethod
    def blocked(reason):
        return {"isError": True, "content": [{"type": "text", "text": "MCP-Sentry blocked: " + reason}]}

    async def close(self):
        for backend in reversed(list(self.backends.values())):
            await backend.close()
        self.backends.clear()
        self.cached_tools, self.fresh_until = None, 0.0
        self.open_changes, self.open_listing_findings = set(), set()
        self.guard.values.clear()
        self.guard.last_inspection = None
        if self.guard.window is not None:
            self.guard.window.history.clear()
            self.guard.window.destinations.clear()
            self.guard.window.untracked_until = 0
        if self.approvals is not None:
            self.approvals.close()
            self.approvals = None


async def serve(gateway):
    """Serialized stdio endpoint. stdout contains protocol messages only."""
    import sys
    reader = asyncio.StreamReader(limit=LIMIT + 1)
    protocol = asyncio.StreamReaderProtocol(reader)
    transport, _ = await asyncio.get_running_loop().connect_read_pipe(lambda: protocol, sys.stdin.buffer)
    initialized = ready = False
    started = False
    try:
        while True:
            try:
                raw = await reader.readline()
                if not raw:
                    break
                if len(raw) > LIMIT:
                    gateway.audit.record("protocol_rejected", decision="block", reason="invalid_request")
                    break
            except ValueError:
                gateway.audit.record("protocol_rejected", decision="block", reason="invalid_request")
                break
            request_id = None
            notify = False
            try:
                message = loads(raw)
                if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
                    raise ValueError("Invalid JSON-RPC request")
                notify = "id" not in message
                request_id = message.get("id")
                if not notify and (isinstance(request_id, bool) or not isinstance(request_id, (str, int))):
                    raise ValueError("Invalid request id")
                method, params = message["method"], message.get("params", {})
                if not isinstance(params, dict):
                    raise ValueError("params must be an object")
                if notify:
                    if method == "notifications/initialized" and initialized:
                        ready = True
                    continue
                if method == "ping":
                    result = {}
                elif method == "initialize" and not initialized:
                    requested = params.get("protocolVersion")
                    version = requested if requested in VERSIONS else "2025-11-25"
                    result = {"protocolVersion": version, "capabilities": {"tools": {}}, "serverInfo": {"name": "MCP-Sentry", "version": __version__}}
                    initialized = True
                elif not ready:
                    raise ValueError("Initialize the MCP session first")
                elif method in {"tools/list", "tools/call"}:
                    if not started:
                        try:
                            await gateway.start()
                            started = True
                        except Exception:
                            if method == "tools/call":
                                with gateway.audit.call_context():
                                    gateway.audit.record("call_blocked", params.get("name", ""), "block", "backend_failure")
                            raise
                    result = await gateway.list_tools() if method == "tools/list" else await gateway.call(params)
                else:
                    response = {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "Only tools/list and tools/call are supported"}}
                    sys.stdout.write(encode(response) + "\n")
                    sys.stdout.flush()
                    continue
                response = {"jsonrpc": "2.0", "id": request_id, "result": result}
            except (ValueError, TypeError, RecursionError):
                gateway.audit.record("protocol_rejected", decision="block", reason="invalid_request")
                response = {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": "Invalid request or parameters"}}
            except Exception:
                # Backend messages and arguments must never leak via errors.
                response = {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32603, "message": "Gateway unavailable; check local configuration and backend health"}}
            if not notify:
                sys.stdout.write(encode(response) + "\n")
                sys.stdout.flush()
    finally:
        transport.close()
        await gateway.close()


def read_baseline(path):
    if path is None:
        return None
    path = Path(path)
    if path.stat().st_size > LIMIT:
        raise ValueError("Baseline too large")
    data = loads(path.read_bytes())
    if not isinstance(data, dict) or data.get("version") not in (1, 2) or not isinstance(data.get("configuration"), str) or not isinstance(data.get("tools"), dict):
        raise ValueError("Invalid baseline")
    if any(not isinstance(k, str) or not isinstance(v, str) or not re.fullmatch(r"[a-f0-9]{64}", v) for k, v in data["tools"].items()):
        raise ValueError("Invalid baseline tool hashes")
    if data["version"] == 2:
        from .catalog import FIELDS
        parts = data.get("components")
        if not isinstance(parts, dict) or set(parts) != set(data["tools"]):
            raise ValueError("Invalid baseline components")
        for fields in parts.values():
            if not isinstance(fields, dict) or set(fields) != set(FIELDS) or any(not isinstance(v, str) or not re.fullmatch(r"[a-f0-9]{64}", v) for v in fields.values()):
                raise ValueError("Invalid baseline component hashes")
    return data
