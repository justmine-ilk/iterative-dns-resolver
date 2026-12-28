---
name: dns-compare-dig
description: Compare this project's resolver with dig and run the EDNS, cache and timing experiments. Use when building or running tools/compare.py, judging whether a differing IP or TTL is a bug, or writing the results section.
---

# Comparing the resolver with dig

The domain list, verdicts and experiments are defined in `PLAN.md` section 8. The user's language is Vietnamese.

## Setup

Run both programs in WSL Ubuntu, in the same session, one right after the other. Record date, network and `dig -v` with every result set.

`tools/compare.py` may call `dig` through `subprocess`. Code in `resolver/` may not.

## For each domain

```
python3 -m resolver NAME TYPE --json
dig @1.1.1.1 NAME TYPE +noall +comments +answer
dig +norecurse @<last server the resolver asked> <final name> TYPE +noall +comments +answer
```

Compare RCODE, CNAME chain and the *set* of addresses, ignoring order and letter case.

## Verdicts

- **MATCH**: same RCODE and same address set.
- **MATCH-CDN**: different addresses, same CNAME chain, and the direct authoritative query supports the resolver's answer.
- **MISMATCH**: anything else. Investigate it with the debugging steps in the `dns-resolver-dev` skill.

Never relabel a MISMATCH as MATCH-CDN without the authoritative check.

Differences that are not bugs:

- Lower TTL from `1.1.1.1`: its cached copy has been counting down.
- Different CDN addresses: they depend on the asking resolver's location and change within seconds.
- `dig +trace` stopping at a CNAME: it does not follow aliases into another zone.
- A partly different CNAME chain at a CDN: rerun both at once before deciding.

## Experiments

1. EDNS on and off: TCP fallbacks, bytes received, time.
2. Cold cache, warm cache, and only the TLD cached: number of queries.
3. Timing: 10 runs per domain; report median, minimum and maximum. State that `1.1.1.1` has a warm shared cache, so this is not a like-for-like race.

Wait at least 1 second between runs.

## Output

- `results/<date>-compare.csv`: name, type, both RCODEs, both address sets, chain, queries, TCP fallbacks, times, verdict, note.
- `results/<date>-raw/`: untouched output of both programs.

Every number in the report must come from a file in `results/`. Report failures and outliers as they are; do not rerun until the numbers look good.
