# Documentation index and publication boundaries

Public product documentation belongs in this repository so reviews and releases keep code and documentation aligned. A website/wiki can render or link these files; avoid maintaining conflicting copies.

| Document | Purpose |
| --- | --- |
| [Main README](../README.md) | Installation, value, implemented features and current boundaries |
| [Architecture](../ARCHITECTURE.md) | Components, enforcement pipeline and trust boundaries |
| [Security policy](../SECURITY.md) / [threat model](../THREAT_MODEL.md) | Reporting, threats, mitigations and residual risks |
| [Privacy](../PRIVACY.md) / [audit logging](audit-logging.md) | Data handling, metadata schema and retention considerations |
| [Policy engine](policy-engine.md) / [schema validation](schema-validation.md) | Configuration, deterministic decisions and argument validation |
| [Data protection](DATA_PROTECTION.md) / [advanced protection](ADVANCED_PROTECTION.md) | Detection, redaction and usage examples |
| [Deployment](deployment.md) / [dashboard setup](DASHBOARD_SETUP.md) | Local installation and operation |
| [Releasing](releasing.md) | Release steps, artifact verification and PyPI status |
| [Roadmap](../ROADMAP.md) / [enterprise architecture](enterprise-architecture.md) | Implemented versus planned capabilities |
| [Security limitations](security-limitations.md) / [performance](performance.md) | Explicit limits and reproducible measurements |
| [Foundation report](IMPLEMENTATION_REPORT.md) | Historical implementation evidence, not a live CI status page |

Keep these elsewhere, in an access-controlled workspace appropriate to their sensitivity:

- Production configurations, credentials, private environment values and client backups.
- Customer records, raw prompts/tool payloads, incident captures and audit exports.
- Organization-specific deployment topology, private risk assessments and unpublished vulnerability details.
- Marketing/social-post drafts unless their publication is explicitly requested.

Markdown is just a format; it does not make content safe to publish. Public reports and examples must use synthetic data and contain no private deployment information. CI run status belongs in GitHub Actions; dated local verification notes should state their scope and remain distinguishable from current results.
