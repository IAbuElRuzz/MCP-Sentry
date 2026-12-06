# Workplace evidence behind the chart

Reviewed December 6, 2026. The chart deliberately labels the publication year: these are 2025 findings, not measurements of current adoption or MCP-Sentry performance.

## Sources and populations

| Finding | Denominator and scope | Primary source |
| :--- | :--- | :--- |
| 46% reported using agents to fully automate workflows or business processes | Leaders surveyed for Microsoft's 2025 Work Trend Index. The overall research surveyed 31,000 workers in 31 countries; this percentage concerns the leader subgroup, not all workers. | [Microsoft, April 23, 2025](https://blogs.microsoft.com/blog/2025/04/23/the-2025-annual-work-trend-index-the-frontier-firm-is-born/); [report and methodology](https://www.microsoft.com/en-us/worklab/work-trend-index/2025-the-year-the-frontier-firm-is-born) |
| 63% had no AI governance policy or were developing one | Breached organizations studied by IBM/Ponemon, not all employers. | [IBM, July 30, 2025](https://newsroom.ibm.com/2025-07-30-ibm-report-13-of-organizations-reported-breaches-of-ai-models-or-applications,-97-of-which-reported-lacking-proper-ai-access-controls) |
| 97% reported lacking AI access controls | The subset reporting compromised AI models or applications; this subset represented 13% of the study sample. It is not a 97% breach rate. | Same IBM source. |

IBM sponsored and analyzed Ponemon Institute research on 600 organizations that experienced breaches between March 2024 and February 2025. The release does not provide an exact subgroup count for the 97% statistic; do not infer one from rounded percentages.

## Interpretation

The chart uses separate 0–100% bars. The populations and questions differ: do not add the percentages, interpret them as a trend, or infer causation. Vendor-sponsored research supplies context, not independent product validation.

The practical question for MCP users is whether tool actions have explicit permissions, destination restrictions, review points and useful audit records. MCP-Sentry implements a scoped layer of these controls for traffic routed through it. It does not cover every workplace AI application, server-internal activity or client-native tool.

No customer deployment outcomes, measured breach reduction, detection accuracy, financial savings or enterprise certification are claimed. The six-case synthetic demo is a functional example, not a security benchmark.

## Reproduce the chart

The chart is drawn from the three stated percentages, without generated imagery or invented data. On macOS with Swift installed:

```sh
swift scripts/render_workplace_chart.swift docs/assets/mcp-sentry-workplace.png
```

The renderer uses AppKit and is a documentation utility, not a runtime dependency.
