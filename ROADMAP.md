# Product roadmap

Vision: **MCP-Sentry — The Security and Governance Layer for Agentic AI.**

Community Edition remains independently deployable, MIT-licensed and useful without registration or mandatory cloud services. Enterprise differentiation is organization-wide operations, not weakened Community protection.

> **Reading this roadmap.** Items marked ✅ are implemented and tested in this repository. Everything else is intent, not a promise of current protection. MCP-Sentry is **experimental** and has not had an independent security audit. See [security limitations](docs/security-limitations.md) before relying on it.

## Principles that do not change

- **Local first.** No account, telemetry or vendor service is required for the Community gateway, now or later.
- **Fail closed.** In enforce mode, anything that cannot be inspected is blocked, not waved through.
- **No payloads in logs.** Audit, diagnostics and future exports carry allowlisted metadata only.
- **Evidence before claims.** A capability is listed as implemented only with executable tests; measurements are published with their methodology.
- **Protection is not paywalled.** Enterprise work adds organization-wide operations, never stronger detection held back from Community.

## Status at a glance

| Phase | Deliverable | Status | Acceptance evidence |
| --- | --- | --- | --- |
| 1 — Secure foundation | Strict configuration, privacy-safe audit, fail-closed inspection, explicit file/environment policies, threat model | **Largely implemented**; independent review outstanding | Automated negative/benign cases, real MCP subprocess tests, metadata-injection tests and documented residual risk |
| 2 — Advanced Community | Rich local detectors, policy context, schema/client compatibility, performance and evaluation corpus | **In progress** | Reproducible false-positive/negative measurements; supported protocol regression suites |
| 3 — Enterprise | Authenticated policy distribution, trusted identity, tenant isolation, central audit, retention and SIEM adapters | Design only | Threat model, tenant isolation tests, authorization review and operational requirements before implementation |
| 4 — Broader AI platform | Provider-aware LLM gateway, host runtime agent, egress enforcement and incident workflows | Design only | Actual interception/enforcement tests for each new boundary; no coverage claims before then |

## Milestones

Milestones are ordered; scope inside a milestone may move as evidence comes in. Version numbers are targets, not dates.

### v0.8 — Public preview (launch readiness)

Goal: anyone can install, evaluate and report issues safely, with honest expectations.

- ✅ Bounded tool-argument schema validation with post-redaction revalidation ([details](docs/schema-validation.md)).
- ✅ Optional bounded catalog caching with `list_changed` invalidation and de-duplicated catalog alerts ([details](docs/policy-engine.md#catalog-refresh)).
- ✅ Release pipeline: version tags build, test and draft a GitHub release with SBOM, checksums and signed provenance ([details](docs/releasing.md)).
- [ ] **PyPI publishing:** the job exists but is off. The name `mcp-sentry` belongs to an unrelated project, so a distribution name must be chosen first.
- ✅ CI hardening: Ruff pyflakes, bugbear and bandit rules, subprocess-aware coverage with a 75% floor, CodeQL, Dependabot and SHA-pinned actions.
- ✅ Supported platforms: macOS and Linux, both tested in CI; Windows is refused with a clear message ([details](docs/deployment.md#supported-platforms)).
- [ ] **Verified quickstart:** `pip install <distribution name>` → `mcpsentry setup` → working Claude Desktop/Cursor session, checked on a clean macOS and Linux machine and recorded in [deployment](docs/deployment.md).
- ✅ Private vulnerability reporting enabled on GitHub and documented in [SECURITY.md](SECURITY.md).
- ✅ Issue and pull request templates, code of conduct.
- [ ] **Community health:** labelled good-first issues.
- ✅ Unused imports removed; CI now fails on new ones (Ruff F401).
- ✅ Release hygiene: benchmark and detector-evaluation results attached to each release.

### v0.9 — Protocol coverage

Goal: fewer legitimate workflows blocked purely because the gateway cannot inspect them.

- ✅ Output-schema enforcement: `structuredContent` is validated against a tool's `outputSchema`, with the same fixed-code, fail-closed behavior as input validation ([details](docs/schema-validation.md#output-schemas)).
- [ ] **Richer content blocks:** inspect text `resource` blocks and `resource_link` metadata with the existing scanner; explicit, audited policy for images and other uninspectable types instead of a blanket block.
- [ ] **Cancellation and concurrency:** honor `notifications/cancelled`, keep `ping` responsive during slow tools, and process independent requests concurrently with per-backend ordering.
- [ ] **Resources and prompts:** proxy `resources/list|read` and `prompts/list|get` through the same inspection and audit path, so clients cannot route around the gateway via those features.
- [ ] **Schema subset growth:** local `$ref`/`$defs`, `prefixItems`, `contains`, `multipleOf`, and `pattern` under a bounded, non-backtracking matcher. Remote references stay unsupported.
- [ ] **Audit write performance:** batch per-call lifecycle events without weakening the "intent recorded before dispatch" guarantee. Today audit commits dominate per-call latency.

### v0.10 — Evidence and assurance

Goal: measurable confidence instead of fixture-level confidence.

- [ ] **Fuzzing:** property-based and coverage-guided fuzzing for strict JSON parsing, schema validation, redaction and resource-path normalization, run in CI.
- [ ] **Detector corpus:** grow the 16-case evaluation set into a labelled benign/sensitive corpus with representative workloads; publish false-positive and false-negative rates per category before loosening any rule.
- [ ] **Client and server matrix:** documented, repeatable compatibility runs against desktop clients and production HTTP/TLS MCP servers.
- [ ] **Independent review:** external review of parser, redactor, approval and audit boundaries, with findings and fixes published.

### v1.0 — Stable Community Edition

Exit criteria, all required:

- [ ] Policy schema v1 compatibility guarantee and a written deprecation policy; semantic versioning for the CLI and configuration.
- [ ] Independent review completed and its findings resolved or documented as accepted risk.
- [ ] Supported platforms, clients and protocol versions listed with passing regression suites.
- [ ] Published, reproducible performance and detection measurements for the release.

### Local operations (ongoing, any milestone)

Small, self-contained improvements that don't depend on Enterprise identity or key management:

- [ ] `mcpsentry audit prune --older-than <duration>` local retention with compaction.
- [ ] Dashboard: optional local resolution of pseudonymous tool identifiers for the owner, time-range filters and summary charts.
- [ ] `mcpsentry policy init --from-catalog` to draft a deny-by-default allowlist from discovered tools.
- [ ] A published JSON Schema for the policy file, for editor validation and autocomplete.

## Phase 3 and 4 prerequisites

These remain design work. Each requires its own threat model and tests before any code is labelled supported. See [enterprise architecture](docs/enterprise-architecture.md).

- **Trusted identity and context:** actor/team/tenant derived from authenticated transport or OS bindings, never from client `_meta`.
- **Signed policy distribution:** signature verification, root rotation, monotonic versions, rollback protection and last-known-safe offline behavior.
- **Durable audit export and SIEM:** bounded buffering, acknowledgements, backpressure and visible loss; tamper evidence only after key management and recovery are specified.
- **Source-side minimization and provider interception:** for sensitive data that pattern matching cannot reliably recognize.
- **Runtime agent and LLM gateway:** separate enforcement boundaries with real interception tests; no claims of host, provider or egress coverage before then.

## How to influence this roadmap

- Open an issue describing the workflow MCP-Sentry blocks or fails to protect. Real (sanitized) scenarios move items up.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), never in public issues.
- Contributions are welcome against any unchecked item; see [CONTRIBUTING.md](CONTRIBUTING.md). Security-boundary changes need negative tests alongside benign ones.

See [assessment and implementation order](docs/ASSESSMENT.md) for how earlier priorities were chosen.
