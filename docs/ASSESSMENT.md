# Repository assessment and implementation plan

Assessment baseline: commit `4b04668`, package 0.7.0. No user changes were present. No applicable AGENTS.md files were found in the repository or ancestor directories. The MIT license remains unchanged. This work stays local unless separately authorized for publication.

## Existing foundation

| Area | Baseline evidence | Status / constraint |
| --- | --- | --- |
| Architecture | Python 3.11+, standard-library modular monolith; `Gateway`, `Guard`, `OutboundInspector`, `Audit` | Implemented; reuse rather than replace |
| MCP | Client stdio; upstream stdio and bounded POST JSON/inline SSE; four protocol versions | Implemented subset; no inbound HTTP, OAuth, resources, tasks or server-driven requests |
| DLP | Nested fields, token signatures, checksums, normalization, bounded decoding, Office/PDF workers, local classifier | Experimental heuristic coverage; no reusable rich finding contract |
| Policy | Default deny, explicit deny precedence, destinations, constraints, budgets, exact-action approvals | Implemented; no schema version or policy identity |
| Responses / catalog | Default result DLP, explicit redaction, catalog inspection and baselines | Implemented; catalog schema-label false positives need attention |
| Runtime | Optional fixed Docker profile and minimized subprocess environment | Implemented narrowly; no general host runtime agent or network proxy |
| Logging | SQLite events, no intentional payload logging, local dashboard | Dynamic aliases/reasons are persisted without an allowlist; CLI prints some raw exception strings |
| Configuration | JSON validation and unknown-key rejection | Duplicate JSON keys, malformed types and deeply nested inputs need hardening |
| Distribution | Setuptools, CLI, MIT, optional document/SDK extras | No production dependency lock or completed installed-environment vulnerability audit |
| CI | Python 3.11–3.13 tests; optional SDK/PDF/Docker job | No static/security analysis or reproducible benchmark/evaluation job |
| Operations | Single local owner, serialized calls, bounded messages/history | No tenancy, central identity, HA, retention or tamper-evident logging |
| Documentation | README and focused controls/setup/protection guides | Some stale security defaults; no formal threat model/architecture/roadmap |

Baseline command: `python3 -m unittest discover -s tests -v`. Result in the sandbox: 162 discovered, 150 passed, 12 skipped, no failures, 8.353 seconds. Socket-dependent and optional integration checks require separate validation. Passing fixtures do not establish production readiness.

## Prioritized gaps

1. **P0 — Audit metadata injection and local state safety.** Tool/server names can encode secrets; free-form event/reason values are not allowlisted. SQLite creation follows symlinks. Introduce explicit metadata serialization, pseudonymous identifiers, safe state handling, correlation and version metadata. Existing logs need separate operator review; do not silently rewrite them.
2. **P0 — Failures before dispatch lack reliable call audit coverage.** Catalog/inspection errors may bypass call events. CLI error handling exposes arbitrary ValueError and filesystem details. Add a fail-closed call boundary and controlled diagnostics without exception text.
3. **P1 — File/environment access needs explicit bindings.** Generic opaque-file DLP does not express a `read_file(path)` or `get_env(name)` policy. Add deterministic tool/JSON-pointer rules with bounded lexical normalization, protected defaults, and no shell parsing or pretend OS enforcement.
4. **P1 — Ambiguous configuration and wire JSON.** Reject duplicate keys, non-finite numbers and malformed structures before execution. Add a versioned policy envelope and an offline validation command.
5. **P1 — Detector extensibility and false positives.** Preserve the decoder and redactor; add typed value-free finding metadata and bounded local detectors. Improve catalog schema handling without weakening actual examples/default inspection.
6. **P1 — Evidence and operations.** Extend adversarial tests, add evaluation and performance scripts, static/security checks and package validation. Record optional dependency audit scope and unexecuted integrations.
7. **P2 — Future platform.** Document MCP/LLM adapter, runtime-agent and control-plane boundaries. Leave enterprise identity, tenants, central exports and provider enforcement planned until real trusted transports and operational requirements exist.

## Implementation sequence

1. Harden strict JSON/configuration and privacy-safe audit serialization; migrate SQLite additively.
2. Add call correlation and fixed failure outcomes with fail-closed semantics.
3. Implement file/environment rules and versioned policy metadata with offline validation.
4. Add reusable local detection metadata and selected bounded detectors; preserve legacy policy behavior where safe.
5. Add regression/adversarial tests, realistic benign fixtures, deterministic fuzz cases and measurable benchmarks.
6. Run full tests, static checks, installed-package checks and dependency audit; review all changed security boundaries.
7. Update existing guides and add architecture, STRIDE threat model, roadmap, privacy, contribution, enterprise and compliance-control documentation. Report limitations and evidence honestly.

No cloud account, commercial dependency, payment feature, mandatory model service or licensing restriction is introduced. This plan is intentionally narrower than a full enterprise platform: enforceable Community controls come first.
