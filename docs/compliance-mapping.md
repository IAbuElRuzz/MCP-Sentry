# Technical control mapping

This is an engineering aid, not legal advice, certification or a declaration of compliance. Applicability depends on deployment, data, organizational role and jurisdiction. The gateway implements only part of a broader control environment. References reviewed 2026-12-06; no exact standard-clause conformance is asserted.

| Framework / objective | Implemented technical contribution | Partial or outside scope |
| --- | --- | --- |
| GDPR data minimization, protection by design and security | Routed-data blocking/redaction, metadata-only audit, private local state | Lawful basis, rights handling, retention, DPIAs, controller/processor obligations and complete data-flow coverage remain organizational responsibilities |
| SOC 2 assurance over system controls | Deterministic access decisions, audit evidence and regression tests | Operating effectiveness, access reviews, independent examination, incident response and organizational controls are not supplied |
| ISO/IEC 27001 information security management | Threat model, least-privilege tool rules, sensitive-data controls and local event evidence | No ISMS, certification, organization-wide risk assessment or full control implementation |
| ISO/IEC 42001 AI management | Documented AI interaction risks, limitations and policy evidence | Management system, governance ownership and lifecycle oversight remain outside product scope |
| NIST AI RMF Govern/Map/Measure/Manage | Threat boundaries, reproducible evaluations, documented policy and residual risks | Human governance and broader AI lifecycle outcomes are not established by this gateway |
| OWASP LLM and MCP security guidance | Injection heuristics, sensitive-output filtering, explicit tool authorization, catalog checks, request/response inspection | No guaranteed injection prevention, universal tool safety, runtime isolation or model-output trust |
| EU AI Act, where applicable | Technical logs, risk documentation and operator controls may support system-level evidence | No determination of system classification, organizational role, applicable obligations or conformity assessment |

Primary references: [GDPR](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng), [AICPA SOC services](https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services), [ISO/IEC 27001](https://www.iso.org/standard/27001), [ISO/IEC 42001](https://www.iso.org/standard/42001), [NIST AI RMF Core](https://airc.nist.gov/airmf-resources/airmf/5-sec-core/), [OWASP GenAI guidance](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/README.md), [OWASP MCP governance](https://github.com/OWASP/OWASP-MCP-Governance-and-Risk-Project/blob/main/reference.md), [MCP security practices](https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices), [EU AI Act](https://eur-lex.europa.eu/eli/reg/2024/1689/oj/eng).

Implementation evidence belongs in [the report](IMPLEMENTATION_REPORT.md), not in claims of certification. Future identity, retention, SIEM and enterprise policy capabilities remain [planned](enterprise-architecture.md).
