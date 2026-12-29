# Releasing

Status: pipeline implemented; **no release has been published yet, and MCP-Sentry is not on PyPI.**

> [!WARNING]
> The PyPI project named `mcp-sentry` is unrelated: it is an MCP server for Sentry.io. `pip install mcp-sentry` does **not** install this software. Install from this repository until a release says otherwise.

## Cut a release

1. In a pull request, set the same version in `pyproject.toml` and `mcpsentry/__init__.py`, and rename the changelog's *Unreleased* heading to exactly `## X.Y.Z`.
2. After merging, check it locally: `python3 -m scripts.release_notes vX.Y.Z` prints the notes or explains the mismatch.
3. Tag the merge commit and push the tag: `git tag -a vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z`.
4. Review the draft GitHub release, then publish it.

The tag must match both versions and have changelog entries, or the workflow stops before building. Tags such as `v0.8.0rc1` are marked as prereleases.

## What each release contains

| File | Content |
| --- | --- |
| Wheel and source archive | Built once on GitHub Actions after the test suite passes; the wheel is installed alone and runs the demo |
| `SHA256SUMS` | Checksums of both packages |
| `sbom.cdx.json` | CycloneDX SBOM of a clean environment containing only the wheel; optional extras are not included |
| `detector-evaluation.json` | Output of `scripts/evaluate_security.py`, a small synthetic fixture and not an accuracy estimate |
| `benchmark.json` | Output of `scripts/benchmark.py` on a shared CI runner; compare methods, not absolute numbers |

Packages also get signed build-provenance and SBOM attestations. Verify a downloaded file with:

```sh
gh attestation verify mcp_sentry-X.Y.Z-py3-none-any.whl --repo IAbuElRuzz/MCP-Sentry
```

An attestation shows which workflow and commit built a file. It is not a security review of the code.

## Enable PyPI publishing

The `pypi` job is skipped until all of this is done:

1. Choose a distribution name that is free, and set `project.name` in `pyproject.toml`. PyPI also rejects names that differ from an existing one only by punctuation, so `mcpsentry` is likely to be refused. The import package and the `mcpsentry` command can stay as they are.
2. On PyPI, add a pending trusted publisher: owner `IAbuElRuzz`, repository `MCP-Sentry`, workflow `release.yml`, environment `pypi`. No API token is stored.
3. In the repository settings, create the `pypi` environment with a required reviewer, then set the Actions variable `PYPI_PUBLISH` to `true`.

PyPI publishing runs after the draft release is created and waits for the environment's reviewer. A published PyPI version cannot be replaced, so review the draft first.
