# Privacy-preserving audit logging

Status: implemented local SQLite schema 2. New writes serialize an explicit field allowlist. Raw arguments, responses, prompts, matches, file paths, headers and exception messages are not fields in the schema. Event/decision/reason codes are allowlisted; unrecognized codes become `invalid_audit_metadata`. Dynamic tool/server/policy names become stable HMAC pseudonyms using the local owner-only `audit.key`.

| Field | Meaning |
| --- | --- |
| `id`, `event_id`, `timestamp` | Local sequence, generated UUID, UTC Unix timestamp |
| `session`, `correlation_id` | Random session/call identifiers; client request IDs are not logged |
| `event`, `decision`, `reason` | Fixed operational/security codes |
| `tool`, `server`, `policy_id` | HMAC pseudonyms; server inferred only from gateway-qualified tool alias |
| `policy_version`, `engine_version`, `audit_schema_version` | Policy schema version, package version, event schema version |
| `detections` | JSON category presence map; `1` means observed in call, **not occurrence count** |
| `severity` | Operational classification: block/error/would-block is high, otherwise info; not a calibrated incident risk |
| `duration_ms` | Bounded end-to-end tool-call duration on completed/failed events |
| `payload_stored` | Always 0 for new events |

No actor/team/tenant identifier is fabricated: trusted enterprise identity is not implemented. Policy schema version is not a signed deployment revision. Metadata remains potentially personal information even after pseudonymization.

```mermaid
flowchart LR
    C[Call lifecycle] --> R[Fixed event and reason codes]
    R --> P[HMAC dynamic identifiers]
    P --> S[Explicit allowed fields]
    S --> D[Owner-only SQLite commit]
    D --> V[Read-only local dashboard or CLI export]
    D -. planned .-> E[Durable enterprise aggregation]
```

A received event and generated correlation ID precede call processing. Intent is committed before dispatch. Blocks, rewrites, failures and completion generate correlated events. Unknown tool or inspection failure does not need raw arguments in its event. Malformed/unparseable or oversized wire input produces a fixed `protocol_rejected` event without raw input or client ID. Such events cannot reliably be attributed to a tool/call and have no call correlation ID. This is not a byte-level packet log.

Audit write failure before dispatch prevents execution; it is surfaced as a generic gateway failure rather than ignored. Failure after upstream dispatch cannot undo effects, and the last durable event can be intent with no completion. Investigate such calls before retrying. No background queue silently drops events. Operators still need disk monitoring, state backups and alerting outside this single-user program.

Database migrations add columns without rewriting historic rows. Older rows can retain raw tool aliases and have null schema-2 fields. **Upgrading does not erase historical metadata.** Review old files/exports under your retention policy; use a fresh state directory when needed. New DB/key files reject symlinks/hardlinks and use owner-only permissions. Same-user attackers and untrusted parent directories remain outside this protection.

CLI `events` exports explicit fields; reports/dashboard aggregate metadata. Default exports are bounded to 1,000 event rows per fetch. Keep audit keys alongside protected backups if stable pseudonyms are required. Losing/replacing the key changes mappings. Tamper-evident chaining, encryption-at-rest integration, automatic retention, SIEM delivery, access-controlled searches and compliance exports are **planned**; SQLite commits alone do not provide these properties.
