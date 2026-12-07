# Community and enterprise architecture

The existing MIT Community Edition remains independently deployable, with no account, subscription or required external service. Core protections are not weakened to create commercial differentiation. No licensing/payment infrastructure is introduced.

| Capability | Community now | Future enterprise / platform |
| --- | --- | --- |
| MCP tool request/response/catalog inspection | Implemented, experimental | Reuse the same engines |
| Local deterministic DLP and policy | Implemented | Centrally distributed tenant policies: planned |
| Explicit file/environment argument rules | Implemented for bound MCP tools | Host runtime enforcement: planned |
| Local exact-action approvals | Implemented | Organizational workflow: planned |
| Metadata audit and local dashboard | Implemented | Durable aggregation, retention, SIEM: planned |
| Optional fixed Docker profile | Implemented; deployment verification required | General host agent: planned |
| SSO/OIDC/SAML, RBAC, teams | Not supported | Planned, requires authenticated identity |
| Multi-tenancy, HA and horizontal scaling | Not supported | Planned with isolation/load tests |
| LLM provider governance/residency | Not supported | Planned LLM gateway |
| Certification/compliance guarantee | Not provided | Not implied by any future integration |

```mermaid
flowchart TD
    I[Planned identity provider] --> C[Planned control plane]
    C --> P[Versioned signed policy distribution: planned]
    P --> G[Independent Community gateway instances]
    G --> D[Existing local detection and enforcement]
    G -. durable metadata export: planned .-> A[Planned audit aggregation]
    A --> S[Planned SIEM adapters]
    R[Planned runtime agent] --> G
    L[Planned LLM gateway] --> D
```

## Extension contracts and prerequisites

- **Detectors:** the implemented Python `Detector` protocol emits bounded `Signal` metadata. It is trusted local code; no arbitrary plugin import from config. Future isolated classifiers need execution, memory and privacy budgets.
- **Policy distribution:** build on validated JSON schema v1, but require signature verification, trusted root rotation, monotonic release versions, rollback protection and last-known-safe/offline behavior before remote delivery. None are claimed today.
- **Identity/context:** derive actor, team and tenant from authenticated transport/OS bindings, never from client `_meta`. Bind approval and policy evaluation to that context before offering remote multi-user operation.
- **Audit sinks:** retain allowlisted metadata and explicit failure semantics. A future adapter must define bounded buffering, durable acknowledgments, backpressure, retries and loss visibility. Do not treat an unacknowledged network send as a durable audit record.
- **Secrets integration:** provide credentials only to the intended transport/backend, without placing them in audit, model context or policy output. Vault/AWS Secrets Manager/Azure Key Vault need scoped identities, rotation and destination-bound authorization.
- **SIEM/observability:** Sentinel, Splunk, Elastic, Datadog and OpenTelemetry are design targets, not implemented integrations. No speculative SDK dependencies were added. Traces must never capture request bodies or arbitrary exception attributes.
- **Tenant isolation:** separate state, keys, processes, policies, approvals, rate limits and data caches. The current local SQLite store is not a multi-tenant access-control boundary.

Phases 3 and 4 remain design work. Community operation must continue without control-plane reachability; any future requirement to contact a vendor would need an explicit product decision, not a hidden runtime dependency.
