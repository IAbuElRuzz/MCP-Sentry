# Contributing

Participation is covered by the [code of conduct](CODE_OF_CONDUCT.md). Unchecked [roadmap](ROADMAP.md) items are open to contributors; comment on or open an issue first for anything that changes a security boundary.

Keep the MIT license and Community Edition independently usable. Read [architecture](ARCHITECTURE.md), [security policy](SECURITY.md) and [threat model](THREAT_MODEL.md) before changing interception, approvals or audit behavior.

Use Python 3.11+ and synthetic fixtures only. Never commit real credentials/customer data, captured prompts, local state, setup backups or promotional drafts. Inspect `git diff` before sharing changes. Preserve existing protocol tests and explicitly document changes to security defaults.

```sh
python3 -m unittest discover -s tests -v
python3 -m mcpsentry demo
python3 -m mcpsentry demo --features
python3 -m mcpsentry validate --config examples/resource-policy.json
python3 -m mcpsentry policy-test --config examples/protection-policy.json --input examples/policy-scenarios.json
PYTHONPATH=. python3 scripts/evaluate_security.py
PYTHONPATH=. python3 scripts/benchmark.py --iterations 100
```

In a development virtual environment, run `pip install -r .github/requirements-ci.txt` and install needed optional extras. Run `ruff check mcpsentry tests scripts` (rules in `pyproject.toml`: pyflakes, bugbear, bandit; suppress only reviewed lines, with a reason), `python -m compileall -q mcpsentry tests scripts`, `python -m build`, then audit the installed environment with `pip-audit`. For coverage including gateway subprocesses, run `python -m coverage run -m unittest discover -s tests`, `coverage combine`, then `coverage report`; CI fails below 75%. Pin new GitHub Actions to a full commit SHA. Format newly introduced modules with Ruff; avoid unrelated wholesale formatting changes. CI runs core Python versions and optional integrations separately.

New security code needs benign, adversarial and failure cases. Add end-to-end tests when behavior crosses protocol boundaries. Ensure errors and event metadata cannot serialize raw payloads. Local detector plugins must be bounded and must return value-free metadata; never load untrusted Python plugins from policy files. Mark planned functionality as planned, and record skipped tests and unmet prerequisites in implementation reports.
