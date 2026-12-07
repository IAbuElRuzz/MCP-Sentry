# Advanced protection

**Give each tool a defined job, a defined destination, and a checked path back to the model.**

MCP-Sentry combines tool-definition checks, destination policies, response inspection and offline policy tests. These controls answer different questions; an approved destination does not make a sensitive response safe to expose.

| Workplace question | Control | Example |
| --- | --- | --- |
| Did the tool change since review? | Approved catalog baseline | A tool changes its input schema or description; withhold it pending review. |
| Where is this action going? | Destination rules | Allow an internal domain, require review for a known partner, block unknown domains. |
| What will the model receive? | Response DLP, enabled by default | Withhold a result containing a recognized credential or personal-data pattern. |
| Can useful text survive filtering? | Explicit response redaction | Replace an email in a selected text field, then recheck the complete response. |
| Will the policy behave as intended? | Offline scenarios | Exercise allow, block, approval and redaction cases using synthetic fixtures. |

```mermaid
flowchart LR
    A[Agent tool call] --> B[Catalog and argument checks]
    B --> C[Destination and approval checks]
    C --> D[Upstream tool executes]
    D --> E[Response inspection]
    E --> F[Allowed or sanitized result]
    E --> G[Withheld result]
```

**Behavior change:** response DLP now defaults to enabled when `policy.responses` is absent. Previously it was opt-in. Existing configurations remain syntactically valid, but sensitive results that previously passed may now be withheld. In enforce mode, detected sensitive tool metadata is also withheld from discovery and blocked on direct invocation. Explicit `responses.enabled: false` disables response DLP; it does not disable catalog DLP. Monitor mode remains observation-only and can expose original data. Use enforce mode for privacy boundaries.

## Start with a repeatable policy exercise

Run from the repository root:

```sh
python3 -m mcpsentry policy-test --config examples/protection-policy.json --input examples/policy-scenarios.json
```

The four synthetic scenarios demonstrate: an internal send allowed; an unknown destination blocked; an email in a response redacted; and an instruction-injection pattern in a response withheld. A passing run checks these fixtures, not arbitrary future inputs. The command starts no upstream server and sends no messages.

For a stricter example that denies raw database reads and checks both directions, see [the privacy policy exercise](DATA_PROTECTION.md#test-a-privacy-oriented-policy).

## Tool-change detection

Create an explicit approved baseline after reviewing a server:

```sh
python -m mcpsentry baseline --config mcpsentry.json --allow-exec --output baseline.json
python -m mcpsentry scan --config mcpsentry.json --allow-exec --baseline baseline.json
python -m mcpsentry run --config mcpsentry.json --allow-exec --baseline baseline.json
```

For HTTP servers use `--allow-network`; mixed configurations require both flags. These commands start/contact the configured servers. Baselines contain hashes, never descriptions, schemas, commands or environment values. Version 2 stores individual hashes for description, inputSchema, outputSchema, title and annotations. Scan reports `catalog_changes`, including additions, removals, configuration changes, and the names of changed fields. Audit events also report these field names. Changes to annotations such as readOnlyHint or destructiveHint are detected even though the gateway does not forward those untrusted claims to clients.

Tool descriptions, titles, input schemas and output schemas can themselves carry data into model context. Catalog DLP checks the public definition before discovery and direct dispatch; a reviewed baseline cannot override a sensitive-data finding. It uses all built-in categories and ignores response field exemptions. It also checks configured response custom terms and sensitive field labels. The catalog check does not invoke an optional classifier. It is conservative: a schema property label can trigger inspection, so reduce sensitive metadata at the server rather than embedding real records in descriptions or examples.

The gateway refreshes tool metadata before every dispatch. Changed/new tools are blocked by default. Removed tools cannot be called. Without an explicit baseline, the first discovery is pinned only for the current session. Version 1 baselines remain usable, but cannot report per-field differences or compare historical annotations. Baselines do not prove server behavior; servers can lie or change behavior without changing metadata.

## Destination policies

Destination rules supplement exact recipient allowlists and DLP:

```json
{
  "destinations": {
    "rules": [{
      "tool": "mail__send",
      "path": "/to",
      "kind": "email",
      "internal_domains": ["company.test"],
      "external_domains": ["partner.test"],
      "external_action": "approval",
      "unknown": "block",
      "allow_subdomains": false
    }]
  },
  "approvals": {"enabled": true}
}
```

Place these keys under `policy`. `kind` accepts `email`, `url`, or `domain`. Paths are exact JSON pointers and can select a string or a list of strings. Every matching rule must pass. Missing, empty and malformed destinations are blocked. Domains are normalized using IDNA and case folding. Subdomains require an explicit opt-in and use a dot boundary; `company.test.evil.test` never matches `company.test`.

Known external destinations can be allowed (default), blocked (`external_action: block`), or require the existing exact-request approval workflow (`approval`). Approval requires `approvals.enabled`. If a domain appears in both lists, the external restriction applies. Unknown domains are blocked by default; `unknown: allow` is an explicit relaxation. Rules do not classify domains automatically.

URL destinations require HTTPS and reject credentials, fragments and malformed ports. Their paths and query strings still undergo DLP. Only the email-category finding for an approved recipient field is exempted; secrets, tracked values and other data remain inspected. Being an internal destination never bypasses body inspection. Redaction cannot modify configured destination fields. These controls inspect declared arguments; they do not intercept a backend's independent network traffic, DNS changes or redirects.

## Response inspection

Response DLP is enabled by default, independently from outbound DLP. No response-redaction rule is enabled automatically: a finding withholds the result unless an explicitly selected rewrite clears it.

To preserve safe surrounding text, place this under `policy`:

```json
{
  "responses": {
    "enabled": true,
    "redaction": {
      "enabled": true,
      "rules": [{
        "tool": "mail__send",
        "paths": ["/content/0/text"],
        "categories": ["email"]
      }]
    }
  }
}
```

All returned text blocks and structuredContent undergo response DLP before reaching the agent. Response DLP accepts the same `dlp` configuration as outbound inspection, including category controls and scoped allow rules; it does not inherit outbound exemptions. Explicit redaction rules can target text and structuredContent string fields. A rewritten response is re-inspected in full; any remaining violation withholds the entire original response. Redactions add a visible notice and metadata. Injection-pattern findings are withheld rather than rewritten, and existing `block_poisoning` remains enabled by default even when response DLP is off.

Images, resource blocks and other unsupported content remain withheld by the tools-only gateway. Injection detection is heuristic, with false positives and false negatives. Withholding a response cannot undo upstream side effects. Sensitive-source tracking conservatively observes the original result before response filtering, in process memory only. Audit events contain fixed reason codes and HMAC-pseudonymous tool identifiers, never response bodies. Older database rows are not rewritten.

## Offline policy tests

```sh
python -m mcpsentry policy-test \
  --config examples/protection-policy.json \
  --input examples/policy-scenarios.json
```

No MCP server starts and no endpoint is contacted. The runner accepts a bounded JSON `steps` array. Each step has `name`, optional `arguments`, an optional simulated MCP text `response`, optional `advance_seconds`, and optional `expect`. Supported expectations are `allow`, `block`, `redact`, `response_block`, `response_redact`, and `approval_required`. Exit status is 0 when expectations pass, 2 on mismatch, and 3 for invalid inputs. Omitted expectations simply report the decision.

Allowed simulated dispatches update call budgets and cross-call history. Supplied responses update sensitive-source history and undergo response inspection. A virtual clock makes expiry tests deterministic. Output contains step numbers, decisions and reason codes, without payloads. Test files themselves may contain sensitive information: use synthetic fixtures. External semantic command configurations are rejected so tests cannot invoke classifiers. Local document parsing can use the existing bounded extraction worker. Tests do not execute approval grants, inspect live catalogs or establish server safety.

## Diagnose a blocked workflow

| Reason or outcome | What to inspect | Appropriate next step |
| --- | --- | --- |
| `tool_changed` | The approved baseline versus current definitions | Review the change and deliberately create a new baseline file. |
| `tool_sensitive_data:*` | Descriptions, schemas, examples and defaults | Remove sensitive content from the server's advertised definition. |
| `destination_unknown` | Exact destination field and configured domains | Correct the target or review a narrowly scoped destination rule. |
| `approval_pending` | The exact pending action in the approval CLI | Review its bound arguments; the dashboard cannot approve it. |
| `response_sensitive_data:*` | The source tool and category code | Return less data, deny that raw-data tool, or configure a narrow redaction rule. |
| `response_inspection_limit` | Result size and complexity | Reduce the response at its source; do not treat incomplete inspection as safe. |
| `response_inspection_failed` | Optional classifier availability | Restore the configured local inspection service and retest. |

A response block happens **after** the upstream tool executes. It can stop model exposure, but cannot undo an email, file change or other side effect. For those actions, use pre-dispatch restrictions too.

See the [dashboard guide](DASHBOARD_SETUP.md) for investigating metadata and the [data protection guide](DATA_PROTECTION.md) for privacy boundaries. None of these controls establish legal compliance or complete protection against every sensitive disclosure.
