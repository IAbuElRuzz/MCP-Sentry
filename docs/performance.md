# Reproducible performance and detector evaluation

Measured 2026-12-06 on local Darwin x86_64, Python 3.12.11. These are development microbenchmarks with synthetic data, not a production SLA or independent security evaluation. Raw aggregate results: [latency/memory](benchmarks/local-synthetic-v1.json), [detector evaluation](benchmarks/detector-evaluation-v1.json), [dependency audit](benchmarks/dependency-audit.json).

```sh
PYTHONPATH=. python3 scripts/benchmark.py --iterations 100
PYTHONPATH=. python3 scripts/evaluate_security.py
```

| Operation | Median ms | p95 ms | Iterations |
| --- | ---: | ---: | ---: |
| Request inspection, approximately 512-byte benign text | 0.8330 | 1.2084 | 100 |
| Response inspection, same text envelope | 1.0776 | 1.3434 | 100 |
| Known synthetic secret detection | 0.1386 | 0.1710 | 100 |
| Synthetic email detection | 0.1308 | 0.1357 | 100 |
| Policy plus request inspection | 0.8395 | 0.9530 | 100 |
| Approximately 64 KB benign payload inspection | 101.6843 | 133.0009 | 20 |
| SQLite audit event including commit | 0.7149 | 0.9237 | 100 |

Request inspection averaged 1,113 operations/s; four independent inspector instances in threads achieved 1,191 operations/s aggregate in this run. These are **not concurrent MCP-session throughput** and do not include upstream execution, TLS, discovery, network, multiple audit events or disk exhaustion. Python-tracked peak allocation for one 64 KB inspection was 762,184 bytes; this excludes native allocations and is not process RSS. Policy timing includes inspection; isolated policy-only latency has not been measured. No statistically controlled before/after speedup claim is made.

The large-payload cost is material. Profile decoding/normalization and repeated matching before promising low overhead at scale. Keep wire/decoded/traversal limits and do not replace them with unbounded queues. Synchronous trusted detector execution is not preempted by a wall-clock watchdog. Future load tests must cover actual concurrent sessions, cancellation, tail latency, SQLite contention, backpressure and memory under adversarial input.

## False positives and false negatives

The checked-in synthetic-v1 dataset has 16 cases: 10 marked sensitive and 6 benign. It deliberately contains known misses and a public-email false positive. Outbound inspection with the Spanish checksum detector enabled produced:

| Outcome | Count |
| --- | ---: |
| True positive | 8 |
| False negative | 2 |
| True negative | 5 |
| False positive | 1 |

False-negative rate: 2/10 (20%); false-positive rate: 1/6 (16.7%) **within this small curated dataset only**. These numbers must not be used as population accuracy estimates. The misses are an unlabeled person's description and unknown proprietary plans; the false positive is a public support email. The policy cannot infer public status from email syntax. Real workloads require representative labeled data, operator-reviewed exceptions and repeated measurement. Enabling entropy can flag identifiers/hashes; it is off by default. Heuristic detector confidence is not calibrated probability.

The wider unit/integration suite tests policy enforcement, transformations, opaque/oversized payloads, private keys, protocol validity, audit privacy, failures and cross-call controls. A passing test is evidence for its fixture, not evidence that arbitrary private information will always be recognized.

## Dependency snapshot

The core has no runtime dependencies. The optional/test environment audit checked 60 installed packages and reported no known advisories after updating that environment's pip from 25.0.1 to 26.3. The local `mcp-sentry` package was skipped because it was not found on PyPI; its source was reviewed/tested separately, not certified by the advisory scan. Optional versions included MCP SDK 1.30.0, pypdf 7.3.0 and pdfminer.six 20260107. This is a point-in-time scan, not a guarantee about all allowed dependency versions or future vulnerabilities.
