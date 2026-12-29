# Changelog

## Unreleased — Community security foundation

- **Behavior change:** output schemas are now enforced. Results whose `structuredContent` is missing or does not match the declared `outputSchema` are withheld. Tools whose output schema uses unsupported keywords, including local `$ref`/`$defs`, are hidden and blocked before dispatch in enforce mode, as input schemas already were. Tools without an output schema are unaffected.
- Added a tag-driven release workflow that checks versions and changelog, tests the built wheel, and drafts a GitHub release with SBOM, checksums, evaluation results and signed provenance. PyPI publishing is off until a distribution name is chosen; `mcp-sentry` on PyPI is an unrelated project.
- Added issue forms, a pull request template and a code of conduct. Blank public issues are disabled so vulnerability reports go to private reporting.
- Documented macOS and Linux as the supported platforms. The CLI and setup now refuse Windows with a fixed message before reading configuration or creating state; previously they failed later with a generic error. macOS runs in CI.
- CI now enforces Ruff pyflakes, bugbear and bandit rules and a 75% branch-coverage floor including subprocesses, runs CodeQL, and pins actions to commit SHAs updated by Dependabot. The macOS document memory watchdog calls `/bin/ps` by absolute path instead of searching `PATH`.
- Documented private vulnerability reporting in SECURITY.md, restructured ROADMAP.md into versioned public milestones, removed unused imports and added Ruff F401 to CI.
- Added optional bounded catalog caching (`policy.catalog.refresh_seconds`, default 0 = refresh before every call) with early invalidation on `notifications/tools/list_changed` and forced refresh for unknown tools. Catalog change/finding alerts are now recorded once per unchanged finding instead of on every call or listing.

- Added bounded input-schema and tool-argument validation before dispatch and after redaction, with fixed audit codes and explicit unsupported-schema blocking. Added conformance/adversarial tests and documented supported keywords and public/private documentation boundaries.

- Removed the tracked-transfer/cross-call/capacity bypass for legacy `sensitive_destinations`; trusted entries now receive the same checks. Added nested structured-content secret withholding and privacy-safe audit regression coverage.

- Versioned policy metadata and offline `validate`; strict bounded JSON rejects duplicate keys, nonfinite numbers and excessive depth.
- Explicit file/environment tool argument rules with conservative normalization and deny precedence.
- Local detector protocol, safe finding metadata, cloud/webhook signatures, optional Spanish/Italian checksums and entropy detection.
- Allowlisted audit schema 2 with HMAC identifiers, correlation IDs, detection category presence and owner-only no-link state files. Historic rows are preserved; report tool identifiers change for new rows.
- Audit lifecycle coverage for inspection/startup failures, fixed CLI diagnostics and retained category metadata after redaction.
- Catalog inspection distinguishes schema declarations from sensitive examples/defaults.
- Adversarial regressions, reproducible evaluator/benchmarks, build/static/advisory CI checks and architecture/privacy/threat-model documentation.
- Core remains MIT, local and dependency-free. Enterprise control plane, runtime agent and LLM gateway remain planned.


## 0.7.0

- Add a token-protected loopback dashboard with read-only audit access, session/decision filters, timeline search, live refresh and metadata export.
- Add interactive and preview-first Claude Desktop/Cursor setup, absolute launch paths, explicit direct-entry removal, private backups and change-aware rollback.
- Package dashboard assets and desktop launcher with the Python distribution.


## 0.6.0

- Hash-only tool metadata component baselines and field-level change reports, including annotations.
- Exact domain destination rules with internal/external lists, unknown blocking and optional external approval.
- Independent response DLP, explicit response redaction and expanded injection patterns.
- Offline synthetic policy scenarios with session history, virtual time and expected decisions.
- Runnable example policy/scenarios and CI checks.


## 0.5.0

- Add opt-in sensitive string-field redaction with safe-text preservation, whole-field removal for secrets/encodings, full policy rechecks and visible rewrite notices.
- Add private offline `redact` output, protected recipient/routing fields, redaction audit metrics and exact rewritten-request approval binding.
- Reconstruct bounded cross-call fragment channels across tools/servers, including independently encoded fragments, tracked source values and custom terms; keep dispatched data in session memory only.
- Add `demo --features` and adversarial tests for completing-call blocks, history expiry, blocked-attempt isolation, non-mutating monitor behavior and raw-data-free audit records.

## 0.4.0

- Add opt-in Docker isolation for local MCP servers, with no network, non-root execution, read-only files/root, dropped capabilities and resource constraints. Required isolation fails closed.
- Support a maintained pdfminer.six extraction fallback and discover the macOS Cursor launcher outside PATH. Official SDK client/server and pdfminer-backed PDF checks were executed in a dedicated offline-installed Python 3.13 environment.
- Add atomic single-use, expiring action approvals bound to the exact request, session, configuration and tool metadata, plus terminal review/confirmation and mandatory approval tool patterns.
- Extract Office XML text and optional PDF text in a limited worker; unsupported/incomplete documents remain blocked. No OCR or legacy Office parsing.
- Add built-in context cues and an opt-in local command/Ollama classifier that can add findings but never clear deterministic findings.
- Add runtime diagnostics, official SDK/PDF/Docker integration tests and strict inert Claude smoke checks. Local integration blockers remain documented; these checks are not claimed as passed without execution.

## 0.3.0

- Inspect nested outbound arguments and keys for credential formats, private keys, personal-data patterns, financial checksums, and labeled sensitive fields.
- Decode bounded inline Base64, URL/HTML escapes, hex, JSON, readable byte arrays, gzip/zlib, and ZIP content; reject recognized opaque attachments and file references by default in enforce mode.
- Add scoped tool/field/category exceptions, custom literals and environment-provided terms, and custom sensitive fields. All categories block by default; this can require new exceptions for previously allowed workflows.
- Normalize tracked source values and supported encoded outbound representations before transfer checks.
- Add offline `check` and a twelve-scenario `demo --dlp`; detection output never includes matched values.

This remains heuristic inspection of routed arguments, not complete PII recognition or OS-level egress control. Monitor mode continues to forward violations.

## 0.2.0

- Connect remote MCP tool servers using scoped Streamable HTTP: POST JSON and inline SSE, negotiated protocol headers, environment-provided authentication headers, and session lifecycle.
- Validate DNS destinations and pin addresses to sockets; reject redirects and unsafe addresses; require explicit remote-network authorization.
- Apply nested argument constraints using JSON pointers and share per-session call budgets across tool-name patterns.
- Summarize attempts, forwarding, blocks, failures, tool errors, and latency with `report`; filter and format live audit events.
- Preserve existing stdio configuration and default enforcement behavior.

HTTP listener, OAuth, background SSE streams, full schema validation, sandboxing, and interactive approvals remain outside this release. Live network integration tests require an environment that allows loopback sockets.

## 0.1.0

- Initial local stdio gateway, policy engine, sensitive-value tracking, metadata baseline checks, redacted audit events, and inert demo.
