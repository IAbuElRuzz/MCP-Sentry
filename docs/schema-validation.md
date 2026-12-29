# Tool argument schema validation

Status: **implemented bounded subset, experimental**. The gateway validates input schema definitions before tool exposure and checks actual call arguments before dispatch. Unsupported or malformed input schemas are hidden in enforce mode and blocked on direct invocation. Both original arguments and arguments rewritten by redaction must satisfy the schema. Schema violations cannot be approved around.

This increment is not full general JSON Schema support. It retains the dependency-free core and performs no network resolution, regular-expression execution, argument coercion or default insertion. An unsupported constraint is rejected explicitly instead of being silently ignored.

## Supported behavior

| Area | Keywords / behavior |
| --- | --- |
| Types | `type`, including union lists; boolean is distinct from number; integral floats satisfy integer |
| Objects | `properties`, `required`, `additionalProperties` (boolean/schema), `minProperties`, `maxProperties` |
| Arrays | `items` (single schema), `minItems`, `maxItems`, `uniqueItems` using JSON equality |
| Strings | `minLength`, `maxLength` in Unicode code points |
| Numbers | `minimum`, `maximum`, numeric `exclusiveMinimum`/`exclusiveMaximum` |
| Values | `enum`, `const`; JSON equality treats 1 and 1.0 as equal, but true and 1 as distinct |
| Logic | `allOf`, `anyOf`, `oneOf`, `not`, `if`/`then`/`else` |
| Nested schemas | Boolean and object subschemas; all branches checked for supported/valid schema definitions |
| Annotations | `title`, `description`, `$comment`, `default`, `examples`, `deprecated`, `readOnly`, `writeOnly`, `format` |

Annotations do not impose access control, insert defaults or modify arguments. In particular, `format` is annotation-only: use existing destination/DLP policies to enforce email/URL restrictions. The root input schema must be an object; empty `{}` accepts any protocol-valid argument object. Draft 2020-12 (the MCP default) and explicit draft-07 URIs are accepted for this shared subset.

Unsupported features include `$ref`/`$defs`/`definitions`, `$id`, custom vocabularies, `pattern`/`patternProperties`, `multipleOf`, `prefixItems`/tuple schemas, `contains`, dependencies, `propertyNames`, unevaluated keywords, content-decoding keywords and arbitrary extension keywords. References are never fetched, even if they look local. Valid schemas using those features are deliberately unavailable in enforce mode until a safe implementation is added. Do not remove meaningful server constraints merely to make validation pass.

## Enforcement and privacy

`schema.py` returns only fixed codes: `schema_invalid`, `schema_unsupported`, `schema_inspection_limit`, `schema_inspection_failed`, `arguments_schema_invalid`. No field paths, values, schemas, regular expressions or validator exception text are returned or logged. Audit events record these codes and existing pseudonymous identifiers/correlation IDs.

Limits per evaluation: 50,000 budgeted traversal/comparison steps, depth 32, and 1 MiB of charged string/key characters including repeated equality comparisons. The existing transport byte limits also apply. Combinatorial schemas and quadratic uniqueness/enum work exhaust the budget and fail closed. No payload/schema cache is introduced. These are deterministic work bounds, not a hard wall-clock or memory-isolation sandbox.

Monitor mode retains its documented weaker behavior: it exposes/forwards violations and records `would_block` calls. Use enforce mode for a security boundary. Existing catalog fingerprint and catalog DLP checks still apply; a structurally valid schema does not attest server behavior or authorize a tool. Response DLP continues independently, including nested `structuredContent`.

```mermaid
flowchart TD
    S[Refreshed input schema] --> D[Bounded definition validation]
    D -->|Unsupported or invalid| B[Hide or block in enforce mode]
    D --> V[Validate original arguments]
    V --> P[DLP and policy checks]
    P --> R[Optional redaction]
    R --> V2[Validate rewritten arguments]
    V2 --> A[Audit intent]
    A --> T[Dispatch only if all checks pass]
```

## Output schemas

A tool that declares `outputSchema` is held to it, using the same keyword subset, limits and fail-closed rules.

| Situation in enforce mode | Result |
| --- | --- |
| Output schema malformed or using unsupported keywords | Tool hidden; direct calls blocked **before dispatch**, so no side effect happens for a result that could never be checked |
| `structuredContent` missing or not matching | Whole response withheld with `output_schema_mismatch` |
| Tool error (`isError: true`) without `structuredContent` | Passed on after normal response inspection |
| Tool error with `structuredContent` | Must match the schema |
| No `outputSchema` declared | Not checked |

Response DLP and redaction still run, and their findings are reported first. A redacted result is checked again; if redaction breaks the schema, the response is withheld. Choose redaction paths whose schema accepts `[REDACTED]` or an empty string. Text blocks are not compared with the structured value, so a server can send text that disagrees with it.

Withholding a mismatched response does **not** undo the tool call. Codes are `output_schema_invalid`, `output_schema_unsupported`, `output_schema_inspection_limit`, `output_schema_inspection_failed` and `output_schema_mismatch`. As with input schemas, none can be approved around, and monitor mode records `would_block` and forwards.

**Compatibility:** some server frameworks generate output schemas with `$defs`/`$ref` for nested types. Those tools become unavailable in enforce mode until local references are supported; see the [roadmap](../ROADMAP.md).

## Verification

`tests/test_output_schema.py` covers matching, mismatched and missing results, tool errors, unusable definitions, DLP precedence, redaction, monitor mode and payload-free failures.


`tests/test_schema.py` covers nested object/array constraints, JSON equality, numeric/boolean distinctions, required fields, additional properties, combinators, invalid schemas, unsupported constraints in unvisited branches, resource bounds, seeded numeric cases and fail-closed evaluator exceptions. Gateway tests verify no invalid dispatch, benign compatibility, hidden unsupported tools, redaction revalidation, privacy-safe auditing and monitor behavior.

An optional reference comparison checks 330 schema/value pairs (15 schemas × 22 values) against `jsonschema.Draft202012Validator` supplied by the existing interop extra. It adds no core runtime dependency. This is subset regression evidence, not the complete official JSON Schema conformance suite. General reference resolution and broader protocol/client compatibility remain follow-up work.

Reproduce:

```sh
python3 -m unittest discover -s tests -p test_schema.py -v
python3 -m unittest discover -s tests -v
```

Protocol reference: [MCP tools and JSON Schema usage](https://modelcontextprotocol.io/specification/2025-11-25/server/tools). The spec defaults schemas to 2020-12; supporting a bounded subset must not be presented as complete dialect support.


Local verification on 2026-12-07: 205 tests discovered, 204 passed, one opt-in Docker integration skipped, 17.238 seconds. All 18 new schema tests passed with optional interop dependencies installed, including the 330 reference comparisons; without that extra the reference comparison skips. Ruff error checks, compileall, source/wheel builds, the installed-wheel six-check demo and the four-check feature demo passed. No runtime dependency was added. These results do not establish full dialect conformance or verified compatibility with every desktop client.
