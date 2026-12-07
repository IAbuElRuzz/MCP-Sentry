# Protect sensitive data before it reaches the model or another tool

**A useful answer should not require exposing the underlying personal record.** Start by giving the agent only tools that return the minimum data needed. Then inspect both incoming results and outgoing arguments at the gateway.

MCP-Sentry has two distinct data boundaries:

```mermaid
flowchart LR
    S[Source MCP server] --> R[Response inspection]
    R -->|Allowed or explicitly sanitized| A[AI client / model]
    A --> O[Outbound argument inspection]
    O -->|Allowed or explicitly sanitized| T[Destination MCP server]
    R -->|Finding remains| B[Withhold result]
    O -->|Finding remains| C[Block action]
```

These features work with the supported stdio and HTTP upstreams and require no container installation. The local gateway must see the raw data to inspect it; the goal is to prevent detected sensitive content from crossing the guarded boundary. An optional local classifier also receives inspected text if explicitly configured.

## Keep raw records away from the model

Response DLP is now **on by default** in enforce mode. Text blocks and structured results are inspected before delivery to the client, including tool-error results. Recognized sensitive data is withheld unless explicit response-redaction rules produce a result that passes reinspection. Upstream extensions and metadata are not passed through. Tool definitions are also checked because descriptions and schema examples enter model context.

For sources that must never be exposed, deny their raw-record tools with `policy.deny`; do not rely on recognizing every name, address or medical narrative. Provide separate reviewed tools that return only approved aggregates or sanitized summaries. `sensitive_sources` tracks later transfers; it does **not** by itself prevent an initial result from reaching the model.

| Data path | Protection | Boundary to remember |
| --- | --- | --- |
| Tool result → model | Default response DLP; explicit redaction | Detection is heuristic and can miss unrecognized personal information. |
| Tool definition → model | Catalog DLP plus change detection | Avoid real customer examples in descriptions and schemas. |
| Model → tool | Outbound DLP and destination restrictions | Direct client tools and bypass connections are outside coverage. |
| Several outgoing calls → destination | Bounded cross-call correlation | Earlier fragments may already have disclosed information. |
| Gateway → audit log | Decision metadata only | Pseudonymous identifiers and timing remain private metadata; older rows may contain raw aliases. |

**Do not use monitor mode as a privacy barrier.** It forwards policy violations. Disabling response DLP, removing block categories or adding allow rules also reduces protection. An approved recipient is not permission to expose the rest of a payload.

## Test a privacy-oriented policy

```sh
python3 -m mcpsentry policy-test --config examples/privacy-policy.json --input examples/privacy-scenarios.json
```

This synthetic exercise denies raw database reads, allows a benign internal action, blocks outgoing personal data, and withholds sensitive or unsupported results. It starts no MCP server and uses no production records. The example uses fixture server commands: adapt the reviewed server definitions and tool aliases before real use.

For a server that returns a text summary containing an email, explicit **response** redaction can retain surrounding safe text:

```json
{
  "responses": {
    "enabled": true,
    "redaction": {
      "enabled": true,
      "rules": [{
        "tool": "summary__read",
        "paths": ["/content/0/text"],
        "categories": ["email"]
      }]
    }
  }
}
```

Place this inside `policy`. A synthetic `Contact fictional.person@example.com` becomes `Contact [REDACTED]`. If another field still contains a finding, the entire result is withheld. This does not automatically cover other text blocks: select fields deliberately and keep whole-response reinspection enabled.

## See outbound redaction and fragment detection

Try the inert demo:

```sh
python3 -m mcpsentry demo --features
```

It redacts a plain email, removes an encoded sensitive field, allows an initial fragment and blocks a later call that completes an email. All tools are inert: nothing is emailed or sent over the network.

## Redact eligible content before forwarding

Redaction is **off by default** because it changes the requested action. Enable exact string-field rules inside `policy`:

```json
{
  "redaction": {
    "enabled": true,
    "rules": [
      {
        "tool": "mail__send",
        "paths": ["/body"],
        "categories": ["email", "phone", "payment_card", "credentials", "private_key", "tracked_data"]
      }
    ]
  }
}
```

`examples/redaction.json` is a runnable demo-server configuration. Replace the server with one you have reviewed and adjust the tool aliases/field pointers for its schema.

For plain email, phone, payment-card, IBAN and national-ID patterns, matched spans become `[REDACTED]` while surrounding text is preserved. Credentials/private keys, semantic/custom classifications and supported encoded payloads lose the **whole selected string** when reliable substring offsets are unavailable. The `tracked_data` category permits removing a string containing a value previously returned by a sensitive source. Empty fields stay strings; numeric values and objects are not silently converted or deleted.

The gateway then repeats the full policy/DLP check on the candidate, including argument constraints and cross-call history. If anything remains blocked, the original request is blocked rather than partly sanitized and forwarded. After a successful rewrite, the tool result gets a visible notice and `_meta.mcpsentry` redaction/count metadata. Audit events record `call_redacted` and a fixed reason, not original values, snippets or paths. `report` includes a `redacted_calls` metric.

Known recipient/routing/operation fields and explicitly configured recipient fields cannot be redaction targets. Sensitive keys, opaque files, failed/incomplete inspection, tool denies, call budgets, metadata changes and injection findings stay blocked. Unknown custom routing fields cannot be inferred automatically; administrators must select only content fields whose modification is acceptable to that tool. An empty or modified body can still be rejected by the upstream tool. Full JSON Schema validation remains outside this version.

Monitor mode **does not rewrite or block**: it forwards the original arguments and records violations. Redaction rules require DLP to remain enabled. Field allow rules still govern classification; opting a category out of DLP also reduces what can be redacted.

### Generate a private sanitized request file

Input format:

```json
{
  "name": "mail__send",
  "arguments": {"to": "team@example.com", "body": "Contact fictional.person@example.com"}
}
```

```sh
python3 -m mcpsentry redact --config examples/redaction.json --input request.json --output sanitized.json
```

The command starts no MCP servers. It writes a new owner-only file, refuses overwrites, and prints metadata only. If a violation remains, it exits `2` and writes no output. A successful fresh-session check has no live source history or upstream metadata; it is not proof that all sensitive content was found. The output retains unredacted argument values, so keep it private.

If mandatory approvals are enabled, redaction occurs first and the grant binds the **rewritten** arguments. The pending response says `request_arguments_redacted=true`. Review the sanitized request, not the original, using the approval CLI; retrying changed arguments cannot reuse the grant. No human approval silently authorizes a different post-approval rewrite.

The offline command cannot reproduce a rewrite that depends on live fragment history or source values. For that case, prepare and submit an explicitly sanitized request, then review its new approval. A mismatched request file is rejected rather than granting an unseen payload.

## Recognize sensitive content spread across calls

Cross-call inspection is enabled by default. Settings inside `policy`:

```json
{
  "cross_call": {
    "enabled": true,
    "window_seconds": 120,
    "max_calls": 16,
    "scope": "session"
  }
}
```

The window keeps only **dispatched arguments**, including attempts that later time out because they may already have executed. Blocked attempts and original pre-redaction values do not enter it. Data stays in process memory and is dropped on expiry/session close; it is never written into the audit database.

The detector reconstructs normalized field/value channels and an aggregate channel across tool calls. It looks for tracked source values, configured custom literals, and recognizable credential, key-marker, email, phone, card, IBAN and SSN patterns crossing the new call boundary. Independently Base64/Base64url-, URL-, HTML- or hex-encoded readable fragments get a decoded channel as well. Known exact fragments can be matched in order despite unrelated intervening calls. Validated fixed recipient fields are excluded from the reconstruction streams.

`scope: session` correlates calls across tools and servers. `scope: server` uses the actual upstream server identity in the gateway, reducing cross-server correlation. The window can cover 2–64 dispatched calls and 1–3600 seconds. It is not shared between processes or restarts.

A match produces `cross_call_sensitive_transfer`. In enforce mode the completing call is blocked before forwarding. If an explicit redaction rule can identify and clear its contributing string field, that field can instead be removed and the candidate rechecked. Ambiguous aggregate findings remain blocked. Reconstruction failures/capacity limits produce the hard `cross_call_tracking_capacity` reason and cannot be bypassed with an action approval.

**Previously sent fragments cannot be retracted.** This catches some completions, not every partial disclosure. A recipient may already have learned useful information from the first fragment. Reordering, arbitrary padding/transforms, selecting characters, unsupported encoding split across calls, encrypted payloads, or spreading fragments outside the retained window can evade detection. Pattern reconstruction can also flag benign combinations. Existing whole-value DLP findings continue through ordinary DLP/approval handling rather than being treated as new fragment completions.

The implementation caps each request's reconstruction at 4,096 nodes/32 structural levels, 128 field/encoding channels plus aggregates, 65,536 intermediate characters and 131,072 retained channel characters. History is limited to 32 destination buckets and two million retained characters overall, with bounded prefix-comparison work. In enforce mode, exceeding a cap blocks rather than silently dropping history. Monitor mode can forward beyond coverage; the tracking gap is reported until its window expires. These limits can block large benign payloads; `cross_call.enabled: false` disables reconstruction while leaving single-call DLP/source checks active.

Only routed MCP arguments are observed. This does not inspect an MCP server's independent network activity or the AI client's provider traffic, and does not guarantee detection of every sensitive disclosure.

## What a strict workplace deployment still needs

- Route every protected MCP server through the gateway and remove direct client entries that bypass it.
- Keep enforce mode, response DLP and all relevant categories enabled; review any exceptions as disclosures.
- Deny tools that return raw sensitive records. Prefer source-side minimization and reviewed aggregate outputs over relying only on pattern detection.
- Keep upstream permissions narrow. The gateway cannot police independent server file/network activity without additional isolation and egress controls.
- Treat synthetic tests as regression evidence, not proof of zero disclosure. Test your own synthetic formats and adversarial cases before deployment.

Personal information has no universal pattern. Unlabeled names, inferred identity, unfamiliar encodings and fragmented responses can evade detection. Cross-call correlation currently covers outgoing arguments, not an accumulating model conversation. The gateway cannot see prior chat history, pasted text, client-native tools, or the AI provider's storage/training behavior. It cannot remove data already sent to a model. A no-match result is not a guarantee of anonymity.

The [implementation review and regression tests](MODEL_BOUNDARY_REVIEW.md) cover default response blocking, structured and encoded results, error results, metadata stripping, inspection limits and sensitive catalog definitions. See [advanced protection](ADVANCED_PROTECTION.md) for troubleshooting and [runtime verification](CONTROLS.md) for wider integration limits.


## Extensible local detection and resource rules

The current foundation adds the trusted Python `Detector` protocol in `mcpsentry/detectors.py`. Detectors emit value-free metadata: category, detector ID, heuristic confidence, severity and recommended block action. `Finding` also carries the structured location in memory (excluded from repr/audit); its policy-ID tuple is unbound at classification time. The gateway audit attaches the configured policy pseudonym. Detection does not independently authorize forwarding.

Known Azure storage/SAS, Google OAuth and webhook signatures complement existing token/private-key/structured-field detection. Optional Spanish DNI and standard Italian fiscal-code checksums and entropy detection are configured under `dlp.detectors`; see [policy examples](policy-engine.md). Checksum validation recognizes format consistency, not a person's identity. Italian omocodia variants and universal international identifiers are not claimed. Baseline labels/context/custom dictionaries remain local and support organization-specific classification without cloud requests.

Extensions are trusted code injected programmatically, not imported from user policy. At most 16 injected detectors and 128 signals per detector are accepted; exceptions and invalid outputs produce an inspection-failure flag. In-process detector code must be bounded and cannot be forcibly stopped by this interface. Findings never contain matched values. Optional semantic commands have separate process limits and privacy assumptions.

Sensitive file/environment *access* rules bind tools to specific argument fields and run before dispatch. They complement response DLP; they do not resolve remote symlinks, inspect files on disk, or prevent direct host/LLM access. See [policy engine](policy-engine.md), [known limitations](security-limitations.md), and the deliberately honest [false-positive/negative dataset](performance.md).
