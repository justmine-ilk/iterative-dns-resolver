---
name: dns-trace-capture
description: Capture dig +trace traffic and annotate it packet by packet for the report. Use when recording or reading a DNS pcap, explaining a dig +trace output, choosing Wireshark filters, or writing the trace-analysis section.
---

# Capturing and annotating `dig +trace`

Goal: every DNS packet in the pcap has a correct one-line explanation. The user's language is Vietnamese.

## Capture

Needs `bind9-dnsutils` and `tcpdump` in WSL Ubuntu (`PLAN.md` section 4). `tcpdump` needs root: `sudo`, or `wsl -u root` from Windows.

Terminal 1:
```
sudo tcpdump -i any -w captures/trace.pcap port 53
```
Terminal 2, then stop terminal 1 with Ctrl+C:
```
dig @1.1.1.1 +trace +additional hust.edu.vn | tee captures/trace.txt
```

`@1.1.1.1` is needed in WSL: its built-in resolver (10.255.255.254) does not answer `. NS`.

Close browsers first to cut unrelated queries. Check that the capture includes both traffic to root/TLD servers and any lookups to the local resolver.

## Extract

From Git Bash, with field names checked against tshark 5.0.0:

```
"/c/Program Files/Wireshark/tshark.exe" -r captures/trace.pcap -Y dns -T fields -E header=y -E separator=, -E quote=d \
  -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e _ws.col.protocol \
  -e dns.id -e dns.flags.response -e dns.flags.authoritative -e dns.flags.truncated \
  -e dns.flags.recdesired -e dns.flags.recavail -e dns.flags.rcode \
  -e dns.qry.name -e dns.qry.type -e dns.count.answers -e dns.count.auth_rr -e dns.count.add_rr -e dns.time \
  > captures/trace.csv
```

Useful Wireshark filters: `dns.flags.truncated == 1`, `dns.flags.authoritative == 1`, `dns && tcp`, `ip.addr == 198.41.0.4`.

## Annotate

1. Pair each query with its response by ID, addresses and ports.
2. Split packets into two groups: **hierarchy** (root, TLD, authoritative) and **helper** (to the local resolver).
3. For each hierarchy step record: server and its role, question, RCODE, AA/TC/RD/RA, record counts, NS returned, glue, TTL, RTT, and what the client does next.
4. Match the steps to `captures/trace.txt` and account for every difference.

## Facts to get right

- `dig +trace` looks up name server addresses through the resolver in `resolv.conf` and does not print those lookups (ISC mailing list). This project's resolver uses glue instead. Confirm it in the capture before writing it in the report.
- A referral has AA=0, an empty answer section and NS records in authority. The final answer has AA=1.
- `edu.vn` is a separate zone, but the `.vn` servers also host it, so no `edu.vn` step appears. Verify with `dig +norecurse @<.vn server> edu.vn SOA`.
- `dig +trace` may request DNSSEC records (DS, RRSIG). Explain them in one sentence as out of scope.
- The parent's NS TTL can differ from the child's.

Only state what the capture shows. If a packet cannot be explained, list it as unexplained instead of guessing.
