# Security limitations and deployment boundaries

**Status: experimental. No independent audit or complete confidentiality guarantee.**

1. Only traffic routed through the gateway is inspected. Direct host filesystem/shell/network actions and direct LLM requests bypass it. A future runtime agent/LLM gateway is not installed by this implementation.
2. DLP recognizes supported patterns, labels, contexts and bounded encodings. Unlabeled personal facts, unknown proprietary material, adversarial transformations, images, encryption and fragments outside tracking windows can evade recognition. Block raw-record tools and minimize data at source when no personal data may reach a model.
3. File/environment policies require explicit tool-to-argument bindings. They inspect declared arguments, not actual remote filesystem resolution; symlink/hardlink aliases and dishonest tool implementations require upstream/OS controls.
4. Allowed tools can perform side effects before a sensitive/error response is withheld. A timeout does not establish that no action occurred. Destination-field rules do not prevent arbitrary backend egress.
5. Monitor mode, disabled response DLP, category exemptions and permissive approval settings weaken protection intentionally. Use enforce mode, reviewed defaults and least privilege. Exact-action operator approval is not an identity provider.
6. Prompt-injection heuristics are defense in depth, not a guaranteed security boundary. Tool schema change detection does not validate server behavior; tool arguments and structured results receive bounded subset schema validation, but full general JSON Schema support is not implemented. A result that matches its schema can still be false or harmful. Unsupported schema keywords are rejected in enforce mode; see [schema compatibility](schema-validation.md).
7. Client-facing transport is stdio. Upstream HTTP support is tools-oriented bounded POST JSON/inline SSE, not every MCP streaming/resource feature. OAuth, server-driven requests, prompts/resources/tasks and opaque output forwarding are unsupported.
8. The local user, code, configuration, parent directories and optional executables are trusted. Same-user processes can replace policy, alter audit or bypass the gateway. Use separate OS identities and reviewed Docker/server restrictions where required.
9. Audit pseudonyms and timing remain sensitive metadata. Legacy rows may contain aliases. No automatic retention, cryptographic tamper evidence, encrypted database, RBAC or SIEM service is provided.
10. Built-in inspection is bounded by bytes/nodes/depth, but synchronous detector execution has no hard preemption. Custom trusted Python detectors can hang if written incorrectly. Broad production throughput, HA, concurrency and multi-tenant isolation have not been established.
11. Optional document parsers and local semantic engines broaden the trusted computing base. Worker limits are not general OS sandboxes; external programs must not log payloads. Official SDK tests are not proof that every desktop application is compatible.

See [threat model](../THREAT_MODEL.md), [privacy](../PRIVACY.md), [measurements](performance.md) and [implementation report](IMPLEMENTATION_REPORT.md) for evidence and outstanding work.
