# Community security foundation — implementation report

Historical foundation report for commit `f3db96c` (subsequently pushed). Later schema-validation work and its verification are documented in [schema validation](schema-validation.md); the counts below describe the foundation snapshot.

Completed local implementation pass: 2026-12-07. Scope: Phase 1 hardening and selected Phase 2 capabilities in the existing repository. Phase 1 is substantially strengthened, **not a declaration of production readiness or completion of the full product vision**. A local commit was subsequently authorized. No push, history rewrite, license change, commercial dependency or social-post file is part of this work.

## Executive outcome

MCP-Sentry now has stricter trust-boundary parsing, explicit MCP file/environment access rules, extensible local detector metadata, safer catalog inspection and privacy-preserving audit schema 2. Existing request/response inspection, redaction, approvals, HTTP/stdio adapters and bounded tracking were reused. The README adopts the broader security/governance vision while marking the runtime agent, LLM gateway and enterprise control plane as planned.

The full local suite discovers **187 tests: 186 pass, one Docker integration is skipped**. This adds 25 focused security regressions to the initial 162-test repository. Optional PDF extraction and official MCP SDK client/server tests ran successfully. Static checks, demos, offline policy scenarios, package builds and an installed-wheel smoke test passed. There is no independent security audit or production load verification.

## Initial assessment and priorities

The repository was a Python standard-library modular monolith with tools-only stdio downstream, stdio/HTTP upstreams, policy defaults, two-way DLP, catalog fingerprinting, exact-action approvals, document inspection, Docker profile, dashboard and substantial tests. No AGENTS.md was found in the repository/ancestor instruction search. Initial tracked working tree was clean; existing components and MIT license were preserved.

Initial sandbox baseline: 162 discovered, 150 passed, 12 skipped, 8.353 seconds. Skips included socket restrictions and missing optional prerequisites. The prioritized [assessment](ASSESSMENT.md) and [roadmap](../ROADMAP.md) were written before substantial changes.

| Gap found | Severity/priority | Change and evidence |
| --- | --- | --- |
| Untrusted aliases/reason strings persisted in audit | P0 privacy boundary | Allowlisted codes/fields and HMAC identifiers; metadata-injection and export tests |
| SQLite state could follow links | P0 local state safety | Owner/no-link regular-file checks, private key/database modes; symlink/hardlink tests |
| Inspection/startup failures could lack call audit | P0 visibility | Correlated received/blocked/failed lifecycle; fail-before-dispatch tests; malformed-wire rejection audit |
| Arbitrary ValueError/filesystem detail printed by CLI | P0 diagnostics | Fixed safe configuration/operational diagnostics; secret-bearing filename/error tests |
| Duplicate keys, nonfinite numbers and malformed structures | P1 parser/policy ambiguity | Shared bounded strict JSON at config/wire/baseline boundaries; duplicate/depth/exponent tests |
| No explicit sensitive file/env access binding | P1 policy gap | Tool/pointer rules, protected patterns, normalization, conjunctive deny; benign and bypass cases |
| Detector extension metadata absent | P1 extensibility | Trusted Detector/Signal/Finding contract; output bounds, exception fail-closed; metadata/overflow tests |
| Catalog schema labels caused false positives | P1 compatibility | Separate declarations from defaults/examples; benign schema and sensitive default regressions |
| Missing reproducible measurement/governance docs | P1 operational evidence | Evaluator, benchmarks, dependency audit, formal threat model, architecture/privacy docs and CI additions |

## Architectural changes and implemented functionality

The implementation remains a modular monolith. New modules are `jsonio.py`, `resources.py` and `detectors.py`. The existing Guard remains the request-policy authority; shared DLP/redaction is used by response/catalog protection. No replacement protocol stack or speculative enterprise service was introduced.

Policy schema v1 accepts legacy files without a version, validates optional IDs/descriptions and adds explicit file/environment rules. Explicit deny wins. Resource policies require real tool/argument mappings; no host filesystem enforcement is implied. Parsing now rejects ambiguous inputs, including exponential overflow to infinity; stdio response IDs must be integer matches rather than Python boolean-equivalent IDs.

New local signatures cover Azure keys/SAS, Google OAuth and webhook secrets. Optional Spanish DNI and standard Italian fiscal-code checksum rules and entropy detection are implemented. Baseline PII/credential labels, dictionaries and context rules remain. Detector findings contain metadata, not matched values; structured locations remain memory-only. Confidence is heuristic. The engine is reusable without assuming an LLM-provider gateway exists.

Audit schema 2 adds UUID event/correlation identifiers, policy/schema/engine versions, category presence and payload-retention status. Dynamic identifiers are HMAC pseudonyms. Allowlisted codes and explicit SQL export fields prevent arbitrary attributes from being persisted/exported. Category metadata survives successful redaction. Intent is committed before dispatch; write failures prevent unaudited execution at that boundary. Dashboard reads retain compatibility with old schemas and expose available new metadata without writing state.

## Security scenario evidence

All referenced test files are under `tests/`. Fixtures contain synthetic data only. This table maps requested scenarios to actual executable tests, not to interfaces or documentation alone.

| Requested scenario | Evidence |
| --- | --- |
| 1. Secret/API key in result | `test_model_boundary.py`: default response payload withheld from client/audit |
| 2. Nested DB password | `test_evolution.py`: nested password/private-key response |
| 3. Private key returned | Same response test; existing DLP/private-key fixtures |
| 4. Unauthorized outgoing sensitive transfer | `test_gateway.py`: real calls/pre-forward blocks; `test_protections.py`: destination cannot bypass body DLP |
| 5. Email redaction | `test_protections.py`: response redaction/no mutation; evolution metadata-retention test |
| 6. Sensitive environment variable | `test_evolution.py`: protected names and values; benign LOG_LEVEL |
| 7. Sensitive file access | Evolution explicit rules, percent/slash/traversal variants and pre-dispatch blocking |
| 8–9. Allowed and blocked audit | Gateway real calls, payload-exclusion tests; evolution correlated events |
| 10. No raw secrets in logs | Audit metadata injection/export tests; CLI and malformed-protocol stdout/stderr tests; gateway audit-exclusion tests |
| 11. Malicious response instructions | Gateway response poison withheld; protection poisoning/monitor tests |
| 12. Conflicting policies | Security deny-overrides-allow; evolution resource deny precedence |
| 13. Policy/inspection failure | Evolution injected inspection failure before dispatch; gateway audit failure prevents forwarding |
| 14. Oversized/encoded/fragmented payload | `test_dlp.py`, `test_redaction_leaks.py`, model-boundary response limits |
| 15. Sensitive audit metadata injection | Evolution untrusted code/name/reason tests, no-link state and export allowlist |
| 16. Benign calls | Real gateway demo, benign resource/environment cases, ordinary schema declarations |
| 17. MCP compatibility | External stdio protocol test; official SDK client and upstream server integration tests |
| 18. Protocol-valid sanitized response | Model-boundary dual-redaction notices; response redaction/gateway tests |
| 19. Inspection failure cannot bypass | Detector exception/output-bound tests, gateway failure tests, opaque/limit tests |
| 20. Unsupported content policy | Gateway binary-content fails closed; document/opaque tests; no fabricated successful scan |

The 100 seeded file-path variants are deterministic adversarial generation, not an exhaustive fuzzer. No line/branch coverage percentage was measured. The scenario map and executed tests establish fixture coverage only; arbitrary data formats, clients and enterprise behavior remain unverified.

## Validation results

| Check | Result |
| --- | --- |
| Final full unittest suite, optional extras installed, local sockets/watchdog permitted | 187 discovered; 186 passed; 1 skipped; 14.128 seconds |
| Skipped test | Docker network/filesystem isolation requires explicit opt-in and prebuilt image; not run in this pass |
| New regression coverage | 21 tests in evolution module plus four follow-up tests in security/gateway suites passed |
| Core demo | Six inert checks passed |
| Feature demo | Four redaction/cross-call checks passed |
| Offline protection policy scenarios | Four steps passed |
| Resource config validation | Valid schema v1, two fixture definitions; no server launch |
| Ruff | Focused E9/F63/F7/F82 checks passed; unused-import check on new modules/scripts/tests passed |
| Formatting/compilation/diff hygiene | New modules/scripts formatted; compileall and git diff --check passed |
| Packaging | Source archive and wheel built; no-dependency wheel install and demo outside checkout passed |
| Dependency audit | 60 installed packages checked, no known advisories after temporary pip upgrade; local package skipped by advisory service |
| GitHub Actions | Workflow updated; remote CI not executed because changes were not pushed |

The first optional PDF test in the restricted environment failed closed because its macOS memory watchdog could not run. It passed with required OS access; no watchdog was disabled. The initial advisory scan flagged old pip 25.0.1 in the temporary environment; updating that environment to 26.3 cleared the reported findings. Core runtime dependencies remain empty. Source review/test evidence is separate from vulnerability-database coverage.

## Measurements and interpretation

[Performance methodology and results](performance.md): median request inspection 0.833 ms, response inspection 1.078 ms, policy plus inspection 0.840 ms, audit commit 0.715 ms; approximately 64 KB inspection 101.684 ms. These are local synthetic microbenchmarks, not end-to-end session/production throughput. Native memory, TLS/upstream execution, adversarial concurrent-session load and isolated policy-only cost are not measured.

The deliberately small 16-case detector dataset reports 8 true positives, 5 true negatives, 1 false positive and 2 false negatives. The two misses are unlabeled personal/business facts; a public email is overclassified. Rates are dataset-specific, not marketing accuracy claims. Raw aggregate artifacts and scripts are checked in for reproduction.

## Follow-up reviewer findings

A review identified a real bypass: `sensitive_destinations` skipped tracked-value matching, tracking saturation and cross-call tracked-value inspection. Those exemptions were removed. The legacy configuration key remains accepted without granting exemptions; this deliberately tightens behavior for existing configurations. Tests cover direct transfers, the DLP-disabled fallback, saturated tracking, split transfers, pre-dispatch blocking and privacy-safe audit evidence. Benign calls still pass.

Response DLP already traversed nested `structuredContent`; the follow-up adds explicit gateway-level evidence with harmless text and a secret in a nested object inside an array. The test asserts that no structured result or raw secret reaches the client, the response is blocked, and audit category metadata excludes the secret. No response-scanner bypass was found in that scenario.

## Compatibility and operational trade-offs

- Legacy policy files remain valid; duplicate/nonfinite JSON and unsupported versions now fail. Error messages are intentionally less detailed to avoid sensitive strings; validation gives a safe schema-oriented diagnosis.
- Tool/server/policy identifiers in new audit rows are pseudonyms. Consumers relying on raw aliases must adapt. Stable pseudonyms depend on retaining the private audit key. Existing rows are preserved, not sanitized.
- Category counts are presence flags, not number of matched values. Per-detector finding locations are not persisted. No trusted actor identity is fabricated.
- Optional resource rules can conservatively reject valid but ambiguous paths. Remote filesystem aliases cannot be resolved locally. Schema-label handling improves legitimate tool discovery without waiving sensitive examples/defaults.
- Response inspection remains enabled by default; earlier response-default changes already existed in the baseline. Monitor mode, disabled checks and deliberately configured approval exceptions remain explicit weaker modes.
- Package version remains 0.7.0 with changes in Unreleased; no release was published. Python 3.12 was exercised locally; CI's 3.11/3.13 matrix has not run on this unpushed tree.

## Community versus Enterprise, residual risk and next priorities

The [capability matrix](enterprise-architecture.md) preserves local DLP, tool policies, approvals, audit and dashboard in Community. Enterprise differentiation is planned centralized management, authenticated identity, isolation, retention and integration. No subscription mechanism exists.

[Threat model](../THREAT_MODEL.md) and [limitations](security-limitations.md) document remaining risks: unknown/obfuscated/fragmented data, source-side overexposure, malicious server behavior, prompt-injection false negatives, post-dispatch side effects, direct LLM/host/network bypass, same-user audit tampering, disk failures and trusted plugin execution. This gateway cannot guarantee that all personal information never reaches a model.

Remaining technical debt/priorities:

1. Independent security review of parser/redactor/approval/state boundaries; broader labeled workload corpus and fuzzing.
2. Full tool-argument schema validation and verified desktop-client workflows; source-side minimized tools for data that must never reach models.
3. Profile large payloads and run real multi-session resource/backpressure tests before production latency/scalability claims.
4. Improve safe configuration diagnostics without reflecting arbitrary user strings; introduce deployment dependency locks and operational retention procedures.
5. Design trusted identity, signed policy distribution, durable export, tenant isolation and key lifecycle before control-plane/SIEM work.
6. Implement real runtime/LLM interception as separate future boundaries before claiming filesystem, provider or enterprise-wide egress enforcement.

The [roadmap](../ROADMAP.md) preserves four phases. Phase 1 has practical tested improvements, but independent assurance, production operations and universal detection are not completed. Phase 2 detector extension work is selective; Phases 3–4 are documented extension designs only.

## Files changed

Inventory for this implementation; aggregate benchmark/advisory artifacts contain no payloads. Runtime audit/test state remains ignored and is not included.

- `.github/workflows/ci.yml`
- `ARCHITECTURE.md`
- `CHANGELOG.md`
- `CONTRIBUTING.md`
- `PRIVACY.md`
- `README.md`
- `ROADMAP.md`
- `SECURITY.md`
- `THREAT_MODEL.md`
- `docs/ADVANCED_PROTECTION.md`
- `docs/ASSESSMENT.md`
- `docs/DASHBOARD_SETUP.md`
- `docs/DATA_PROTECTION.md`
- `docs/IMPLEMENTATION_REPORT.md`
- `docs/MODEL_BOUNDARY_REVIEW.md`
- `docs/audit-logging.md`
- `docs/benchmarks/dependency-audit.json`
- `docs/benchmarks/detector-evaluation-v1.json`
- `docs/benchmarks/local-synthetic-v1.json`
- `docs/compliance-mapping.md`
- `docs/deployment.md`
- `docs/enterprise-architecture.md`
- `docs/performance.md`
- `docs/policy-engine.md`
- `docs/security-limitations.md`
- `examples/resource-policy.json`
- `mcpsentry/audit.py`
- `mcpsentry/cli.py`
- `mcpsentry/config.py`
- `mcpsentry/dashboard.py`
- `mcpsentry/detectors.py`
- `mcpsentry/dlp.py`
- `mcpsentry/gateway.py`
- `mcpsentry/http_transport.py`
- `mcpsentry/jsonio.py`
- `mcpsentry/protections.py`
- `mcpsentry/resources.py`
- `mcpsentry/security.py`
- `mcpsentry/transport.py`
- `scripts/benchmark.py`
- `scripts/client_smoke.py`
- `scripts/evaluate_security.py`
- `tests/test_evolution.py`
- `tests/test_gateway.py`
- `tests/test_security.py`
