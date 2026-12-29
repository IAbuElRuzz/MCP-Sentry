# Local deployment

Status: implemented single-user stdio gateway on macOS/Linux, Python 3.11+. Start with synthetic tools; review the target MCP server before granting execution/network authority.

## Supported platforms

| Platform | Status | Evidence |
| --- | --- | --- |
| Linux (x86-64), Python 3.11–3.13 | Supported | Full test suite and demos in CI on every pull request |
| macOS, Python 3.12 | Supported | Full test suite and demos in CI on every pull request |
| Windows | **Not supported** | Every command except `--help`/`--version` exits with status 3 before reading configuration or creating state; CI checks this |

Windows is refused, not degraded, because the gateway relies on POSIX controls with no tested equivalent: owner and permission checks on audit files, `O_NOFOLLOW` and `fcntl` locking, process-group termination of upstream servers, `/dev/fd` environment passing, and `resource` limits on document and classifier workers. WSL runs a Linux environment but has not been tested. Other POSIX systems may work and are also untested.

macOS document workers have a weaker, polled memory limit than Linux; see [runtime controls](CONTROLS.md).

## Install

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e .
.venv/bin/python -m mcpsentry demo
.venv/bin/python -m mcpsentry validate --config examples/resource-policy.json
.venv/bin/python -m mcpsentry doctor
```

The core has no runtime dependencies. Optional extras are `.[documents]`, `.[documents-pdfminer]` and `.[interop]`; install only needed extras in an isolated environment. The SDK extra is for interoperability testing, not mandatory gateway operation. Lock reviewed dependency versions in deployment environments and repeat vulnerability checks when updating.

Use the [README client configuration](../README.md#connect-your-mcp-client) and [setup guide](DASHBOARD_SETUP.md) for client stdio wiring. Configuration validation does not start servers or prove the server implements the configured tool names. Explicit execution/network flags authorize upstream activity; don't enable broad access merely to silence a policy error. Remove alternate direct server entries if they would bypass the gateway.

Keep policy, baseline and state in owner-controlled directories. New audit DB/key files are mode 0600. Use enforce mode and a private state directory per user/session deployment; don't share one installation as an unauthenticated service. Preserve the audit key with protected backups if stable pseudonyms matter. Plan disk capacity and retention externally.

The repository's Docker example is an optional **upstream server isolation profile**, not an enterprise gateway cluster. See [runtime controls](CONTROLS.md) and `examples/Dockerfile.demo`. No Kubernetes HA/multi-tenant manifests are shipped because identity, durability and isolation prerequisites are not implemented.

The local dashboard is read-only and token-protected on loopback. Do not expose it through a public proxy. Troubleshoot with `doctor`, `validate`, `events`, `report` and synthetic `policy-test`; never paste private payloads or approval terminal output into public issues. Generic CLI errors deliberately avoid raw exception/path disclosure.

Official MCP SDK interoperability and local protocol tests verify a supported tools workflow. Claude Desktop/Cursor setup support does not mean every released client version was exercised here. Claude Code, VS Code, Codex and custom clients require a controlled compatibility test before claiming support for their full workflows.
