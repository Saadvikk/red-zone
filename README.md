# Red Zone

A streaming detection engine, built from scratch, that protects a fictional NFL
ticketing platform from **credential stuffing** and **ticket-drop bots**.

Everything is measured against a synthetic traffic generator that emits labeled
ground truth, so every detection claim in this repo is reproducible with one command.

```
python -m redzone demo
```

## Status: Milestone 1 (baseline) complete

| Milestone | Scope | Status |
|---|---|---|
| M1 | Event schema, labeled generator, baseline threshold engine, scorecard | Done |
| M2 | Rule DSL (parser, evaluator, hot reload) | Next |
| M3 | Sketch-based state (Bloom filter, count-min) for distributed attacks | Planned |
| M4 | Anomaly scoring, compared head to head with rules | Planned |
| M5 | Benchmarks, profiling, results write-up (port hot path to Go/Rust?) | Planned |

## Baseline results (seed 7, 12,832 events, 4,001 malicious)

| Campaign | Type | Event recall | Time to detect |
|---|---|---|---|
| stuff-noisy-0/1 | Credential stuffing, one fast IP | ~98% | under 1s |
| bot-burst-0 | Ticket bots, many requests per account | 69% | 1.8s |
| bot-swarm-0 | Ticket bots, many accounts per IP | 26% | 22.9s |
| **stuff-dist-0** | **Credential stuffing, 150 IPs, low and slow** | **0%** | **missed** |

Overall: precision 95.1%, recall 37.7%, false-positive rate 0.88%.
Results are stable across seeds 1 to 7 (precision 95 to 99%, recall 37 to 38%).

**The headline is the miss.** Per-IP thresholds cannot see an attack spread over
150 IPs that each try about once every 40 seconds. That campaign is 55% of all
malicious events, which is why overall recall is low. Closing that gap with
global, sketch-based state is the goal of M3, and the 78 false alerts from
`purchase_rate_per_ip` (shared stadium/NAT IPs) are the goal of M4.

## How it works

```
generator --> events.jsonl + labels.jsonl (labels kept separate from events)
events    --> Engine --> alerts
alerts + labels --> evaluate --> precision / recall / per-campaign time-to-detect
```

- `redzone/events.py`: event schema and JSONL I/O
- `redzone/generator.py`: seeded benign traffic (typos, game-day spike, shared NAT) plus 4 attack types
- `redzone/engine.py`: sliding-window state and declarative threshold rules
- `redzone/evaluate.py`: event-level and campaign-level scoring
- `redzone/cli.py`: `generate`, `run`, `demo`

## Quick start

```
pip install -e ".[dev]"     # no runtime dependencies, stdlib only
pytest -q
python -m redzone demo --seed 7
python -m redzone generate --out data && python -m redzone run
```

## Detections (baseline)

| Rule | Condition | Maps to |
|---|---|---|
| login_failures_per_ip | 10+ failed logins from one IP in 60s | ATT&CK T1110.001, OWASP OAT-007 |
| login_fanout_per_ip | 6+ distinct accounts failing from one IP in 60s | ATT&CK T1110.004, OWASP OAT-008 |
| purchase_burst_per_account | 3+ purchases by one account in 10s | OWASP OAT-005 |
| purchase_rate_per_ip | 15+ purchases from one IP in 30s | OWASP OAT-005 |

## Caveats

- All traffic is synthetic and written by me, so results show how the engine behaves
  on these attack models, not on real-world traffic. Generator assumptions are in `DESIGN.md`.
- Throughput numbers (hundreds of thousands of events/sec in pure Python) come from a small
  dataset on one machine and are not yet a proper benchmark. That is M5.
