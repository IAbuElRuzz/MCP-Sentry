# Privacy

Community Edition requires no account and sends no telemetry by default. It runs locally and forwards approved calls to operator-configured MCP servers. Those servers and AI clients have their own storage/network behavior. No general outbound LLM/provider interception is implemented.

Requests and responses necessarily exist in gateway memory during inspection. Bounded sensitive-source/cross-call state is memory-only and cleared when the gateway closes; Python does not guarantee secure memory erasure. Core classifiers are local. Opt-in semantic commands receive inspected content as trusted software; a loopback Ollama endpoint is not proof that its chosen model is local. Review such integrations before enabling them.

New audit events store allowlisted decision metadata, not request/response payloads. Dynamic tool/server/policy identifiers use HMAC with a private local `audit.key`; pseudonyms and timing remain potentially personal metadata. This is pseudonymization, not anonymity or encryption. See [audit schema and failure semantics](docs/audit-logging.md).

Existing audit rows are preserved during additive schema migration and may retain raw aliases from older releases. Migration does not sanitize historic rows or exported files. Operators should stop the gateway, review retention obligations, protect or retire old state, and create a fresh private state directory when historical metadata must not remain. No automatic deletion is performed.

Audit DB/key files are owner-only; keep the directory and its ancestors under trusted ownership. Backups and dashboard exports require equivalent controls. The dashboard is local/token-protected and read-only; don't publish it through a proxy. There is no implemented role-based audit access, encryption-at-rest integration, automatic retention or tamper-evident event chain. Use OS encrypted storage and an organizational retention policy where appropriate.

Separate operational artifacts matter: configs can contain operator-supplied sensitive terms; catalog baselines contain tool names and hashes; setup rollback backups contain original client settings. Interactive approval review deliberately prints the exact request to the operator terminal and should never run in a recorded/shared terminal with real sensitive data. Audit and normal error output do not print that content. Tests and evaluation fixtures use synthetic information only.
