# Model-facing data boundary review

Historical review snapshot. For the subsequent Community foundation changes and current test counts, see [implementation report](IMPLEMENTATION_REPORT.md).

This implementation review closes specific exposure paths; it is not a certification or proof of zero disclosure.

## Changes

- Response DLP now defaults to enabled. In enforce mode, recognized sensitive text and structured results are withheld before delivery to the MCP client. Explicit response redaction remains opt-in and must pass complete reinspection.
- Tool metadata is inspected during discovery and before direct invocation. A baseline approval does not override sensitive catalog findings. The scan command also reports these findings.
- Disabling nested response DLP while leaving response inspection implicitly enabled is rejected.
- Argument and response redaction metadata are both retained when both rewrites occur.
- The synthetic demo now withholds its credential-bearing database result; its source values remain only in local session tracking.

This changes behavior for configurations that omitted `responses`: results previously forwarded may now be blocked. Review policies and restart the gateway after updating. Explicitly disabled response inspection and monitor mode remain privacy-reducing choices.

## Verification in this environment

The full unittest run discovered 162 tests: **156 passed, 6 skipped**, with no failures. Loopback HTTP and dashboard tests ran with local socket access. The skipped integrations were one Docker isolation check, three optional PDF checks, and two official MCP SDK checks; their dependencies or opt-in prerequisites were absent.

Eight additional model-boundary regression tests cover defaults, outgoing-exception isolation, nested/encoded/error results, inspection limits, metadata stripping, catalog examples and direct invocation, and simultaneous argument/response redaction notices. The live stdio process test also verifies the fixture credential and customer reference are absent from its returned result.

Both six-step privacy policy scenarios and four-step advanced protection scenarios passed. The ordinary and feature demos passed. These checks use synthetic data and do not measure real-world detection accuracy.

## Remaining limits that matter for privacy

| Limit | Practical response |
| --- | --- |
| Unrecognized personal information or inferred identity | Deny raw-data tools; return reviewed minimized outputs at the source. |
| Fragments across separate model responses | Do not expose a source whose partial data is sensitive. Outgoing correlation does not inspect accumulated model context. |
| Client-native tools, direct MCP entries, pasted text or previous chat | Enforce routing and client/provider controls outside MCP-Sentry. |
| Side effects before a response is withheld | Restrict actions before dispatch; response blocking cannot undo execution. |
| Independent upstream file/network activity | Use appropriate server permissions, isolation and egress controls. |
| Monitor mode, disabled response DLP or permissive exceptions | Keep enforce mode and review all exceptions as potential disclosures. |
| Conservative metadata checks flag legitimate schema labels | Minimize advertised metadata and test server compatibility before deployment. |

See [Data protection](DATA_PROTECTION.md) for a runnable policy exercise and [Advanced protection](ADVANCED_PROTECTION.md) for configuration and diagnostics.
