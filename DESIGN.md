# Design decisions

A running log of what was decided and why. Newest at the bottom.

## M1

**Python first, not Go.** Iteration speed matters more than raw speed while the
detection logic is still changing. The hot path is small and isolated in
`engine.py`, so a Go or Rust port in M5 is a contained task, and a before/after
comparison is a better story than starting fast.

**Labels live in a separate file.** The engine only ever sees `Event`, which has
no label field, so ground truth cannot leak into detection by accident. Events
missing from `labels.jsonl` are benign.

**Rules are data, not code.** `RuleSpec` describes a detection (event type,
group-by key, window, threshold, metric) and one generic `ThresholdRule` runs
them. The M2 DSL will compile to `RuleSpec`, so the engine does not change.

**Window semantics are (now - width, now].** An event exactly `width` seconds
old has expired. Pinned by `tests/test_window.py`. Each window keeps a running
multiset so `count()` and `distinct()` are both O(1) reads.

**Two scoring levels.** Event-level precision/recall is strict (events before a
threshold trips count as misses, which is realistic). Campaign-level recall and
time-to-detect answer the operational question: did we catch it, and how fast?

**Idle state is swept.** Windows with no recent events are dropped every 50,000
operations so memory tracks active entities, not all entities ever seen.

## Generator assumptions (read before trusting any number)

- Benign users log in about once an hour with a 6% typo rate; 30% sit behind
  3 shared NAT IPs; 25% rush the ticket drop at human speed.
- Noisy stuffing: one datacenter IP, about 5 attempts/sec.
- Distributed stuffing: 150 residential IPs, one attempt per IP every 20 to 60s.
- Bot burst: 40 accounts, 6 to 10 purchases each at about 0.4s spacing.
- Bot swarm: 60 accounts from one IP, one purchase each.
- Real attackers adapt. These are fixed profiles, so the numbers measure
  coverage of known behaviors, not resilience to an adaptive adversary.

## Known limitations of the baseline (drives later milestones)

1. **Distributed stuffing is invisible** to per-IP rules (0% recall). M3: global
   failure-rate tracking and count-min sketch heavy hitters on targeted accounts.
2. **Swarm bots are caught late** (26% recall, ~23s). The per-IP purchase
   threshold is high to avoid flagging shared NAT IPs. M4: anomaly features such
   as timing regularity and user-agent/device entropy.
3. **Shared IPs cause false positives** (78 alerts from `purchase_rate_per_ip`).
   Thresholds are a blunt tool when legitimate traffic concentrates on one IP.
4. No alert suppression or blocking, so a firing entity alerts on every
   subsequent event. Acceptable for scoring, not for a production pager.
