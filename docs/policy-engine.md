# Policy engine

Status: implemented JSON policy v1, experimental gateway. No YAML dependency, subscription, remote identity provider or cloud policy service is required.

`python3 -m mcpsentry validate --config examples/resource-policy.json` validates offline without launching tools. `policy-test --config ... --input ...` evaluates synthetic scenarios; see [advanced policies](ADVANCED_PROTECTION.md) for the existing scenario format. Validation rejects unknown configuration keys, malformed rules, unsupported policy versions, duplicate JSON object keys and nonfinite numbers. Missing `schema_version` means legacy v1; `id` and `description` are optional bounded metadata. Error diagnostics omit arbitrary exception text and paths.

```json
{
  "schema_version": 1,
  "id": "workstation-default",
  "description": "Reviewed local development tools",
  "default": "deny",
  "allow": ["filesystem__read", "environment__get"],
  "resources": {"rules": [
    {"id": "protect-files", "tool": "filesystem__read", "path": "/path", "kind": "file"},
    {"id": "protect-environment", "tool": "environment__get", "path": "/name", "kind": "environment"}
  ]}
}
```

Place this object under `policy` in a full config. **Resource rules require explicit bindings to real tool names and JSON argument pointers.** No inference that a tool reads files is trusted. The supplied full example uses inert fixture servers for validation only; adapt bindings to your reviewed server schema before deployment.

## Deterministic behavior

- Explicit tool deny wins over allow. Absent default means deny. Resource rules, argument constraints, call budgets, recipient/destination constraints and DLP checks apply conjunctively to an admitted tool.
- Every matching resource rule must pass. Built-in sensitive defaults and additional `deny` patterns take precedence over `allow`; allow lists narrow access and cannot exempt built-in protected names. Missing/malformed fields or ambiguous paths are blocked.
- Eligible redaction is opt-in and limited to configured pointers/categories. All remaining policy checks are rerun before forwarding; unresolved or uninspectable content is blocked in enforce mode. Masking uses the existing replacement mechanism, not reversible tokenization.
- Catalog poisoning/change checks and catalog DLP can block even when request arguments pass. The gateway reports a first reason, but approval must satisfy every reason. Hard failures, opaque content and resource restrictions cannot be approved. Credentials remain blocked by default; explicitly configuring `secret_in_arguments` as an overridable reason permits an operator to approve that exact request and weakens this boundary.
- Real local exact-action approval is available for explicitly eligible reasons/tools. It is bound to the session/config/tool/arguments, expires and is single-use. There is no remote enterprise approval workflow.
- Responses are inspected by default; response redaction and response DLP configuration are separate from outgoing configuration. Catalog DLP cannot be waived with ordinary outgoing field exemptions.
- Enforce mode fails closed on inspection/parser failures. Monitor mode intentionally forwards observed violations and is unsuitable for a privacy boundary. Audit persistence failure before dispatch prevents execution; after execution the outcome may already have side effects.

The implementation is a central Guard plus reusable catalog/response enforcement; it is not a general ABAC language. Team, organization and actor identity rules are **planned**, not accepted from arbitrary MCP `_meta`. Server/tool selection and environment are locally configured trusted context. Policy version is the schema version, not a cryptographically authenticated policy release.

## Catalog refresh

By default the gateway re-lists every upstream catalog immediately before each `tools/call` (`refresh_seconds: 0`). For deployments with remote or slow servers, a bounded cache can be enabled under `policy`:

```json
{"catalog": {"refresh_seconds": 30}}
```

- Valid range is 0–300 seconds. A client `tools/list` always refreshes and restarts the window.
- A cached catalog is discarded early when a server sends `notifications/tools/list_changed` (stdio, or inline SSE on HTTP), and an unknown tool name forces one refresh before it is rejected.
- **Trade-off:** a server that silently changes a tool definition without notifying is detected up to `refresh_seconds` later. Approval baselines, change blocking, poisoning checks and catalog DLP still run on every call against the cached definitions; neither mode prevents a dishonest server from changing behavior after the check.
- `catalog_change` and `catalog_finding` audit alerts are recorded once while a finding is unchanged, not on every call or listing. A resolved finding that recurs is recorded again.

## Sensitive resources

File defaults include `.env*`, SSH files, AWS credentials, `.npmrc`, `.pypirc`, `.netrc`, private-key bundles, credentials/secrets JSON, Terraform state and common production/secret manifest names. Environment defaults cover API keys, secret/token/password/private-key names and `DATABASE_URL`; ordinary `LOG_LEVEL` is not blocked solely for being configuration.

Paths use bounded percent decoding, Unicode normalization, slash normalization and conservative case folding. Traversal segments, control characters, schemes and interpolation syntax are rejected. Only strings or bounded lists of strings are accepted. Glob patterns are name/path restrictions, not a filesystem sandbox. Symlink resolution on a remote server cannot be determined here. Generic opaque-file DLP also applies and may independently block a reference even when its resource rule passes.

## Detector settings

Under `policy.dlp.detectors` (or `policy.responses.dlp.detectors`):

```json
{"international": ["es_dni", "it_codice_fiscale"], "entropy": {"enabled": false, "threshold": 4.5}, "min_confidence": 0.0}
```

International checksum rules and entropy are optional; known cloud/webhook signatures are enabled by default. `min_confidence` filters these extension detectors, never disables baseline rules. Confidence is a heuristic rating, not a calibrated probability. Built-in sensitive field/context/custom dictionary controls remain documented in [data protection](DATA_PROTECTION.md).

## Trusted destination migration

The legacy `sensitive_destinations` list remains syntactically accepted but grants no inspection exemption. Previously it skipped tracked-source transfer, saturation and cross-call tracked-value checks. All destinations now receive those checks, including when ordinary DLP is disabled. A trusted-list entry does not authorize a transfer or override an explicit deny. Existing workflows relying on the exemption will now block; use reviewed source minimization, eligible redaction or exact-action approval instead of a blanket trust bypass.
