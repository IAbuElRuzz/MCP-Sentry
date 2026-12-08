# Product roadmap

Vision: **MCP-Sentry — The Security and Governance Layer for Agentic AI.**

Community Edition remains independently deployable, MIT-licensed and useful without registration or mandatory cloud services. Enterprise differentiation is organization-wide operations, not weakened Community protection.

| Phase | Deliverable | Acceptance evidence |
| --- | --- | --- |
| 1 — Secure foundation (current work) | Strict configuration, privacy-safe audit, fail-closed inspection, explicit file/environment policies, threat model | Automated negative/benign cases, real MCP subprocess tests, metadata-injection tests and documented residual risk |
| 2 — Advanced Community (incremental) | Rich local detectors, policy context, improved schema/client compatibility, performance and evaluation corpus | Reproducible false-positive/negative measurements; supported protocol regression suites |
| 3 — Enterprise (planned) | Authenticated policy distribution, trusted identity, tenant isolation, central audit, retention and SIEM adapters | Threat model, tenant isolation tests, authorization review and operational requirements before implementation |
| 4 — Broader AI platform (planned) | Provider-aware LLM gateway, host runtime agent, egress enforcement and incident workflows | Actual interception/enforcement tests for each new boundary; no coverage claims before then |

## Current Phase 2 increment

Bounded tool-argument schema validation is implemented for common object/array/type/value constraints and combinators, with post-redaction revalidation and explicit rejection of unsupported features. See [schema support and tests](docs/schema-validation.md). Full general JSON Schema support, references and output-schema enforcement remain unfinished.

## Next priorities after this implementation

- Independently review parser, redactor, approval and audit boundaries.
- Broaden the synthetic/adversarial corpus with representative workloads; measure false positives before loosening rules.
- Verify desktop clients and production HTTP/TLS servers in controlled environments.
- Establish local trusted context and authenticated policy-update requirements before organization-level authorization.
- Design source-side minimization and explicit provider interception for sensitive information that cannot be safely recognized by pattern matching.
- Add tamper-evident retention/export only after key management, recovery and delivery semantics are specified.

See [assessment and implementation order](docs/ASSESSMENT.md). No future capability in this roadmap is a promise of current protection.
