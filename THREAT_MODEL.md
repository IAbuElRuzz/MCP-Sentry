# Threat model — STRIDE

Status: development threat model, not an independent security audit. Scope: Community gateway as implemented in the current working tree. See [assessment](docs/ASSESSMENT.md), [architecture](ARCHITECTURE.md) and [security limitations](docs/security-limitations.md).

## Assets, actors and assumptions

Assets: customer content transiting in memory, credentials, tool privileges, policy/configuration, approval capabilities, catalog baselines, audit integrity and availability. Attackers: compromised agents, malicious tools/servers, hostile response authors, dependency attackers and lower-privileged local users. A malicious administrator or process with the gateway user's privileges can modify code, policy and state; that principal is outside the enforcement trust boundary.

Trusted: operator-reviewed local configuration, executable paths, OS/runtime, approved server deployment and audit directory ownership. Untrusted: all client arguments, upstream content, advertised names/descriptions/schemas, request IDs, file paths and destination strings. Approval is a local operator action, not enterprise identity authentication.

```mermaid
flowchart LR
    subgraph U[Untrusted content]
        C[Client messages]
        S[MCP server messages]
    end
    subgraph L[Local trusted computing base]
        G[Gateway code]
        P[Owner policy and approval state]
        A[Audit DB and pseudonym key]
    end
    C --> G
    S --> G
    P --> G
    G --> A
    G --> C
    G --> S
    B[Direct filesystem or LLM traffic] -. bypasses gateway .-> O[Host or provider]
```

| STRIDE class / attack | Implemented mitigation | Residual risk / prerequisite |
| --- | --- | --- |
| Spoofing: client identity, fake tool metadata | No client identity grants; explicit tools; catalog changes checked; TLS upstream verification | No SSO/OIDC; malicious servers can lie; catalog hashes do not attest behavior |
| Tampering: duplicate JSON keys, policy ambiguity | Duplicate/nonfinite rejection, bounded JSON, validated schema v1, explicit deny precedence | Trusted local policy can intentionally disable checks; no signed policy distribution |
| Tampering: traversal and sensitive file access | Explicit tool/field rules, normalization, default sensitive-name denial, suspicious path rejection | Remote symlinks, hardlinks and server filesystem resolution require server/OS enforcement |
| Repudiation: absent/forged audit | Pre-dispatch durable event, UUID correlation, allowlist serialization, HMAC identifiers, SQLite owner permissions | Same-user edits/deletion, disk failure after side effect, no cryptographic event chain or retention enforcement |
| Information disclosure: secrets/PII | Request, response and catalog DLP; eligible redaction then reinspection; source/destination constraints | Unknown or inferred sensitive facts, encrypted/obfuscated/fragmented payloads and false negatives |
| Information disclosure: logs and metadata injection | Fixed reason/error codes, no payload audit, pseudonymous dynamic identifiers, suppressed backend stderr | Legacy rows, operator approval terminal, configuration/baseline files and trusted external classifiers need separate protection |
| Elevation: prompt injection/tool poisoning | Heuristic suspicious instruction detection, tool deny/allow, catalog fingerprint, least privilege and exact approval | Heuristics miss attacks; model behavior is not a security boundary; side effects may precede response block |
| Exfiltration: allowed tool sends to attacker | Configured recipient/destination rules and outgoing DLP; optional no-network Docker profile | Backend-independent egress and direct provider traffic bypass gateway; destination strings do not enforce server networking |
| Denial of service: huge/recursive/encoded messages | Wire/traversal/decode bounds, timeouts for backends/documents, serialized session, bounded tracking | CPU cost below limits, trusted plugin hangs, SQLite contention, shared-host resource exhaustion |
| Supply chain compromise | Standard-library core, optional dependency isolation, reproducible tests and vulnerability audit | Advisory scans cannot prove absence of malicious packages; pin/review deployment environments |
| Cross-tenant leakage | No multi-tenant service offered; separate process/state recommended | Tenant authorization/isolation must be designed before shared hosting |

## Data exfiltration boundary

```mermaid
flowchart TD
    A[Agent requests send] --> G[Gateway inspects fields and destination]
    G -->|Sensitive or unauthorized| B[Block and audit]
    G -->|Approved sanitized arguments| T[MCP tool]
    T --> R[Response inspection]
    R -->|Detected sensitive result| W[Withhold or redact and reinspect]
    R -->|No finding| C[Client receives result]
    T -. independent tool network activity .-> E[Outside gateway authority]
```

No claim of complete PII recognition, guaranteed prompt-injection prevention or complete secret erasure from memory. Cross-call controls cannot retract fragments already sent. Protect information that must never reach models through source-side minimization and denying raw-record tools, plus enforcement outside this gateway. Treat unsupported content as blocked; don't use monitor mode for confidential data.

## Verification and next review

`tests/test_evolution.py` covers path variants, environment rules, metadata injection, strict parsing, detector failures and safe schema declarations. Existing suites cover response/catalog boundaries, encoded and cross-call payloads, approvals, transport spoofing, injection and unsafe documents. [Implementation report](docs/IMPLEMENTATION_REPORT.md) records execution evidence and remaining verification gaps. Next independent review: parser/redactor boundaries, approval state, malformed MCP handling, local state files, resource limits and deployment trust assumptions.
