---
name: dns-resolver-dev
description: Rules and checklists for writing, changing, testing or debugging this project's iterative DNS resolver (message.py, transport.py, cache.py, iterative.py). Use before touching anything in resolver/ or tests/, and when a lookup returns a wrong answer, hangs or times out.
---

# Developing the iterative DNS resolver

Read `PLAN.md` section 6 first: it fixes the module interfaces, the CLI and the algorithm. Change an interface there before changing it in code.

This is a graded course project. Keep code simple enough for a student to explain line by line, and explain each non-obvious step when handing work over. The user's language is Vietnamese.

## Hard constraints

- `resolver/` imports the standard library only. No `dnspython`, no `socket.getaddrinfo`, `gethostbyname` or `create_connection` with a hostname: they resolve names through the OS and defeat the assignment.
- Every outgoing query has RD=0 and goes to a root, TLD or authoritative server, never to a public resolver.
- Servers are addressed by IPv4 literal.

## Wire format

- All integers are big-endian (`!` in `struct`).
- Label: at most 63 bytes. Whole name: at most 255 bytes. The root name is a single zero byte.
- Length byte with top bits `11` is a pointer (14-bit offset). `01` and `10` are invalid.
- A pointer must target an offset lower than the current name's start; each jump must go lower still. Anything else raises `DNSFormatError`.
- After a pointer, parsing resumes 2 bytes after the *first* pointer.
- Names inside NS, CNAME, MX and SOA RDATA can be compressed: decode against the full message, then continue at `rdata_start + rdlength`.
- Unknown types keep raw RDATA. OPT (41) is not a normal record: its class field is a UDP size, its TTL field holds flags.
- `parse()` raises only `DNSFormatError`; check bounds before every read.

## Transport

- New UDP socket per query, `connect()`ed so the kernel filters source address and port; random 16-bit ID from `secrets`.
- Accept a datagram only if QR=1 and ID, qname (case-insensitive), qtype and qclass all match. Otherwise ignore it and keep waiting until the original deadline; do not restart the timer.
- TC=1: discard the UDP answer and repeat over TCP. TCP has a 2-byte length prefix and needs a `recv_exact` loop.
- FORMERR with EDNS: retry once without EDNS.
- `ConnectionResetError` and `OSError` mean "this server failed", not "the lookup failed".
- Never more than 3 queries to one address over one transport (RFC 9520). This project uses 2.

## Resolution

Classify in the exact order of `PLAN.md` 6.3. Points that are easy to get wrong:

- A referral counts only if its zone is strictly below the current zone and is a suffix of qname.
- Accept glue only if its owner is one of the referral's NS names and lies inside the zone of the server that sent it.
- A missing glue address is a normal case, resolved recursively with the same shared budget.
- Keep a set of in-progress `(name, type)` pairs to break circular NS dependencies.
- NODATA (NOERROR, no matching record) is not NXDOMAIN.
- Glue and referral NS records go in the cache with a low rank and are never returned as an answer.
- Negative TTL is `min(SOA TTL, SOA MINIMUM)`, capped at 3600 s.

## Testing

Write the offline test with a fake `exchange` before trying the network.

```
python3 -m pytest -q -m "not live"
python3 -m pytest -q -m live
python3 -m resolver hust.edu.vn --trace
```

Run these inside WSL Ubuntu. Live tests assert status and CNAME chain, never a fixed IP. Leave at least 1 second between repeated live runs.

## Debugging a wrong answer

1. Run with `--trace` and find the first step that looks wrong.
2. Ask that same server directly: `dig +norecurse @<server> <name> <type>`.
3. If dig agrees with the resolver, the DNS data is the cause. If not, save the raw response in `tests/golden/`, write a failing test, then fix.

Before reporting a change as done, run the offline tests and at least `hust.edu.vn`, `vnexpress.net` (glueless) and `www.microsoft.com` (CNAME chain), and show the real output.
