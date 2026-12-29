# Architecture

**Status: implemented experimental MCP gateway; broader platform planned.** MCP-Sentry retains its standard-library modular monolith, client-facing stdio endpoint and independently configured stdio/HTTP upstreams. No control plane, account or telemetry service is required. MIT licensing is unchanged.

```mermaid
flowchart LR
    C[AI client: untrusted arguments] --> G[Community MCP Gateway]
    G --> S[Reviewed MCP servers]
    S --> G
    G --> C
    G --> D[Local DLP and policy engines]
    G --> A[Private metadata audit]
    CP[Planned enterprise control plane] -. authenticated policy distribution .-> G
    LG[Planned LLM gateway] -. reuse detection and policy .-> D
    RA[Planned runtime agent] -. host enforcement integration .-> G
```

## Existing boundaries reused

| Responsibility | Implementation | Extension boundary |
| --- | --- | --- |
| Protocol | `gateway.py`, `transport.py`, `http_transport.py`, `jsonio.py` | Backend adapters; strict bounded JSON; complete-message inspection |
| Detection | `dlp.py`, `detectors.py`, `documents.py`, `semantic.py` | Trusted local `Detector` protocol; metadata-only `Finding` results |
| Decisions | `security.py`, `schema.py`, `protections.py`, `resources.py`, `redaction.py` | Deterministic Guard plus response/catalog inspection; JSON policy v1 |
| Stateful controls | `leaks.py`, `approvals.py`, `catalog.py` | Bounded local session history, exact-action approval, metadata fingerprints |
| Audit | `audit.py`, `dashboard.py` | Allowlisted schema 2 SQLite events; future sinks must preserve durability/failure semantics |
| Operations | `cli.py`, `config.py`, `setup.py`, `sandbox.py` | Offline validation/testing, explicit client setup, optional fixed Docker profile |

Protocol adapters should produce normalized complete messages before invoking inspection. Detectors classify; they do not choose destinations or authorize identities. The Guard decides; the Gateway dispatches only after an audit intent succeeds. Response enforcement uses the same inspector and redactor. There is no separate duplicate enterprise DLP engine.

```mermaid
sequenceDiagram
    participant C as MCP client
    participant G as Gateway
    participant P as Policy and DLP
    participant A as Audit
    participant S as MCP server
    C->>G: tools/call
    G->>A: received + generated correlation ID
    G->>S: refresh tool catalog
    G->>P: catalog + request inspection
    P-->>G: block or safe request
    G->>A: blocked OR dispatch intent
    opt Allowed request
        G->>S: tools/call
        S-->>G: complete result
        G->>P: response inspection and optional redaction
        G->>A: completed, blocked, redacted or failed
        G-->>C: checked result or fixed error
    end
```

## Inspection and policy pipelines

```mermaid
flowchart LR
    J[Strict bounded JSON] --> W[Nested fields and text]
    W --> X[Bounded normalization and decoding]
    X --> D[Signatures, labels, checksums, context]
    D --> F[Value-free findings; paths memory-only]
    F --> P[Deterministic policy]
    P --> R[Optional eligible redaction]
    R --> I[Reinspect]
    I --> E[Enforce before forwarding]
```

```mermaid
flowchart TD
    C[Catalog and tool integrity] --> D[Explicit deny and default deny]
    D --> R[Resource, constraint, budget and destination rules]
    R --> I[DLP and cross-call findings]
    I --> H{Hard violation?}
    H -->|Yes| B[Block in enforce mode]
    H -->|No| A[Eligible redaction or exact-action approval]
    A --> Q[Recheck all applicable constraints]
    Q --> F[Audit intent then dispatch]
```

These diagrams show logical boundaries; exact code order determines first reported reason. All unresolved reasons must pass, not just the first. Monitor mode observes and forwards; it is not a privacy boundary. See [policy precedence](docs/policy-engine.md).

## Protocol and scalability

Supported versions remain `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`. Tools are the supported MCP capability. HTTP upstream POST responses support bounded JSON or inline SSE; bytes are buffered until a complete accepted response, not streamed to the client before inspection. Resource/prompt/task APIs, OAuth negotiation and general resumable streaming are not implemented. Unsupported content is rejected, not represented as successfully scanned.

One stdio session serializes client calls. Independent processes provide independent sessions; shared-memory multi-tenant routing and horizontal HA are not implemented. Existing limits bound wire payloads, traversals, decoded content, document extraction, cross-call windows and tool budgets. Synchronous local detector code has no hard preemption; only reviewed bounded detectors belong in-process. Microbenchmarks are in [performance](docs/performance.md).

## Decisions and prerequisites

Keep a modular monolith: the current tests and adapters already enforce the relevant boundary; replacing them would increase risk. Policy v1 adds metadata and explicit resource bindings without replacing existing JSON semantics. No client-supplied identity/team field grants authority. A future remote service requires authenticated transport, trusted identity derivation, tenant isolation, quotas, key management and durability design before reuse at scale.

Tool input schema definitions and actual original/redacted arguments receive [bounded validation](docs/schema-validation.md). Structured results are checked against declared output schemas. Unsupported schemas fail closed in enforce mode. This is an experimental subset, not general JSON Schema conformance.
