# DNS and an iterative DNS resolver

> **Fill in before submitting:** university, course, lecturer, names and student IDs, and the work split in section 9.

## 1. Problem and goals

**The problem:** when a website does not open because of DNS, users cannot tell whether the fault lies in their own network, in the servers above the site, or in the site itself. So they do not know whom to contact.

The clearest example is the outage of 4 October 2021, when facebook.com could not be resolved for about five and a half hours. Cloudflare opened an incident because it feared its own resolver, 1.1.1.1, was at fault [10]. The real cause was a maintenance error that cut Facebook's backbone. Its name servers were still running, but their BGP routes were withdrawn, so nobody could reach them [11].

**How is this done today?** There are several ways to find the fault, but they are meant for people who know DNS:

*Table 1. Existing ways to find the fault*

| Method | What it tells you | Limit for ordinary users |
|---|---|---|
| Browser, Windows | Only that no address was found | On our test computer, a name in a broken zone (`v4-doc`) gave the same error code, 11001, as a name that does not exist |
| `dig @1.1.1.1` with Extended DNS Errors [9] | The reason, often with the name of the broken zone | You must know `dig` and read error codes |
| `dig +trace` | Every step from the root | You must read it and draw the conclusion yourself |
| DNSViz, Zonemaster [14] | A very thorough check of a zone, including DNSSEC | Made for zone administrators, and run from their own servers, so they cannot see faults in the user's network |

**Our approach:** the resolver walks down every level from the user's own computer, so it knows which levels still answer. The program then writes one sentence with its conclusion and says whom to contact. We did not invent a new diagnosis method. Our contribution is to put the walk, the conclusion and the picture into one small tool that people without DNS knowledge can read. Section 6.6 measures how often the conclusion is right.

**Tasks:**

1. Capture and annotate every step of `dig +trace` for `hust.edu.vn`.
2. Write a resolver that uses only sockets and asks the root, TLD and authoritative servers in turn until it has an IP address.
3. Compare the results with `dig`.
4. From the steps taken, conclude where DNS is broken and why.
5. Compare with what the user's computer receives, to tell whether the fault is in the computer, the network, the domain or the website, and what to do.

**Main results:** in 10 test queries on 8 domain names, 7 matched `dig` in status, CNAME and data. The other 3 returned a different IP address; asking the authoritative server directly with `dig` gave the same IP as our resolver. The test set covers CNAME, name servers without glue, NXDOMAIN and NODATA.

For diagnosis, we broke all servers of one zone at a time on 17 real domain names, and the program drew the right conclusion in all 258 cases. When one server of the zone was left working, the name still resolved in 125 of 172 cases; almost every miss came from the limit of 15 seconds per lookup (section 6.6). The resolver itself does not detect DNSSEC signature errors, but on a computer whose DNS rejects bad signatures, the program recognised all 17 test cases with the help of 1.1.1.1.

## 2. Background

### 2.1 The DNS hierarchy and two kinds of queries

DNS translates names such as `hust.edu.vn` into IP addresses. It is a distributed database shaped like a tree [1]. A **zone** is the part of the tree that one group of servers is responsible for, and each group knows only its own part:

- **Root servers** know the servers of the top-level domains (TLDs), such as `.vn` and `.com`.
- **TLD servers** know the servers of the domains registered under them.
- **Authoritative servers** hold the actual records of a domain.

With a **recursive** query (flag RD=1), the client asks the server to find the final answer for it. The server does not have to accept; if it offers this service it sets RA=1. With an **iterative** query (RD=0), the server only says what it knows, usually "ask these servers instead", which is called a referral.

Our resolver sends only iterative queries and does the work of asking every level itself.

### 2.2 Message format

Every question and every reply has the same five parts [2]:

*Table 2. The five parts of a DNS message*

| Part | Content |
|---|---|
| Header (12 bytes) | ID, the flags QR, AA, TC, RD and RA, the error code RCODE, 4 counters |
| Question | The name, type and class being asked |
| Answer | The records that answer the question |
| Authority | NS records of the zone to ask next, an SOA when there is no result, or the zone's own NS records along with an answer |
| Additional | Extra information, most importantly glue |

Repeated names are **compressed** with a 2-byte pointer to an earlier occurrence.

### 2.3 Records, glue and TTL

Each resource record has five fields: name, type, class (always IN), TTL and data (RDATA).

*Table 3. Common record types*

| Type | Meaning |
|---|---|
| A, AAAA | IPv4 and IPv6 address |
| NS | A server responsible for the zone |
| CNAME | This name is an alias of another name |
| MX | Mail server and its priority |
| SOA | Management data of the zone. Its MINIMUM field limits how long "no such name" is remembered |
| TXT | Free text, for example to prove domain ownership or to fight forged email |
| PTR | The name that belongs to an IP address, used for reverse lookups |

Our resolver can ask for all of these except TXT and PTR.

**Glue** is the IP address of a name server, sent along by the parent zone. To ask `dns.hust.edu.vn` we need its IP address, but that address is stored inside the zone `hust.edu.vn` itself. Without glue there would be no way to start.

**TTL** is the number of seconds a record may stay in a cache. Negative results are cached too, for a time taken from the SOA record (RFC 2308 [5]).

### 2.4 UDP and TCP

DNS mostly uses UDP because a question and its answer usually take just two packets, with no time spent on opening a connection and no state to keep on the server. In return, the client must handle lost packets itself.

DNS switches to TCP when the reply does not fit: the server sets **TC=1** and the client asks again over TCP. The original UDP limit is 512 bytes. The extension **EDNS(0)** lets the client announce a larger size; we use 1232 bytes, the default of BIND and Unbound [6], [8]. Copying a whole zone (AXFR) also uses TCP.

## 3. Analysis of `dig +trace hust.edu.vn`

We ran this `dig` command [4] while `tcpdump` recorded port 53, and read the packets in Wireshark as in the DNS lab of [3]:

```
dig @1.1.1.1 +trace +additional hust.edu.vn
```

The capture has exactly 100 packets, that is 50 question and answer pairs, all over UDP.

### 3.1 The four main steps

*Table 4. The four main steps of `dig +trace hust.edu.vn`*

| Step | Packets | Server | Reply | Flags | Bytes | RTT |
|---|---|---|---|---|---|---|
| 0 | 1–2 | 1.1.1.1 | List of the 13 root servers | RD=1, RA=1 | 525 | 221 ms |
| 1 | 55–56 | d.root-servers.net (199.7.91.13) | Referral: 8 NS of `vn`, with A and AAAA glue | AA=0 | 931 | 58 ms |
| 2 | 89–90 | b.dns-servers.vn (203.119.73.105) | Referral: 2 NS of `hust.edu.vn`, with glue | AA=0, RA=1 | 662 | 9 ms |
| 3 | 99–100 | dns1.hust.edu.vn (202.191.56.194) | **A 202.191.59.134**, TTL 3600 | **AA=1** | 125 | 32 ms |

- **Step 0** asks a recursive resolver (RD=1) who the root servers are.
- **Steps 1 and 2** have an empty answer section. The information is in authority (NS) and additional (glue).
- **Step 3** is the real answer: AA=1 shows that this server is authoritative for `hust.edu.vn`.
- In steps 1 to 3 `dig` sends RD=0, so these are iterative queries.
- The RTT comes from the capture, so it differs by a few milliseconds from what `dig` prints.

![Figure 1. The four main steps of dig +trace, drawn from trace.pcap](figures/trace.png)

![Figure 2. The eight packets of the four main steps in Wireshark, filtered by server address](figures/wireshark.png)

Packet 56 shows what a referral looks like. This is the DNS part as decoded by Wireshark, shortened; the text after `<-` is our annotation:

```
Flags: 0x8000                              <- AA=0, TC=0, RD=0, RA=0
Answer RRs: 0                              <- the root does not hold this address
Authority RRs: 11                          <- 8 NS, 2 DS, 1 RRSIG
    vn: type NS, ns a.dns-servers.vn       <- "go and ask the .vn servers"
    vn: type NS, ns b.dns-servers.vn
    ...
Additional RRs: 17                         <- 8 A, 8 AAAA, 1 EDNS OPT
    b.dns-servers.vn: addr 203.119.73.105  <- glue; packet 89 goes to this IP
    ...
```

Packet 100 is the final answer. Figure 3 splits its 125 bytes into the five parts of section 2.2. Bytes 29–30 are `c0 0c`: the first two bits are 1, which marks a compression pointer, and the other 14 bits equal 12. So this name is the same as the name that starts at byte 12, `hust.edu.vn`.

![Figure 3. Packet 100: every byte of the A answer for hust.edu.vn](figures/packet.png)

### 3.2 The other 92 packets

Packets 3–54, 57–88 and 91–98 go to the local resolver of WSL (10.255.255.254). Here `dig` asks that resolver (RD=1) for the IP address of **every** name server it has just received: 13 for the root, 8 for `vn` and 2 for `hust.edu.vn`. Each name is asked for two types, A and AAAA:

(13 + 8 + 2) × 2 = 46 queries = 92 packets.

`dig` does not print these steps. It looks the addresses up again even though the referral already contained glue. Our resolver uses the glue directly, so it needs only **3 queries** for the same name.

### 3.3 Two details worth noting

**Why is there no `edu.vn` step?** `edu.vn` is a separate zone: asking a `.vn` server for the SOA of `edu.vn` returns AA=1 and a separate SOA. But the same group of servers serves both `vn` and `edu.vn`, so it answers straight away with a referral to `hust.edu.vn`. Packet 90 itself has evidence of this: its NSEC3 records lie under `edu.vn`, and their signatures name `edu.vn` as the signer.

**The unfamiliar records in steps 0 to 2** (DS, RRSIG, NSEC3) belong to DNSSEC, which protects data with signatures. They appear because `dig +trace` sets the DO flag in its queries. Step 2 has NSEC3 but no DS for `hust.edu.vn`: the server proves that this domain has not enabled DNSSEC. We do not process these records.

## 4. Design of the resolver

### 4.1 Modules

Figure 4 shows which module calls which, and Table 5 what each one does.

![Figure 4. The modules and which one calls which](figures/modules.png)

*Table 5. The modules*

| Module | Job |
|---|---|
| `message.py` | Converts between messages and bytes |
| `transport.py` | Asks one server once, over UDP and then TCP if needed |
| `roots.py` | IPv4 addresses of the 13 root servers |
| `iterative.py` | Decides whom to ask next |
| `cache.py` | Stores results until their TTL ends |
| `diagnose.py` | Concludes where the lookup broke, and why |
| `server.py` | Runs the resolver as a DNS server that `dig` can query |

**How does the resolver know where the root servers are?** Finding the address of a root server would itself need DNS, so a starting list must be built in. These are the 13 addresses in `roots.py`, copied from the `named.root` file published by InterNIC. It is the only data the program has to know in advance. `dig +trace` differs here: in step 0 it asks 1.1.1.1 for this list.

The resolver uses only the Python standard library; Streamlit is needed only for the demo page. The resolver rejects server addresses that are not IP addresses, so the operating system never resolves a name for it.

### 4.2 From a question to bytes

The function below builds a query. `!6H` means six 16-bit numbers, high byte first. The flags are 0, so RD=0: an iterative query.

```
def build_query(name, qtype, qid, edns_size=1232):
    flags = 0  # QR=0, opcode=0, RD=0
    arcount = 0 if edns_size is None else 1
    header = struct.pack("!6H", qid, flags, 1, 0, 0, arcount)
    question = encode_name(name) + struct.pack("!2H", qtype, IN)
    if edns_size is None:
        return header + question
    opt = b"\x00" + struct.pack("!HHIH", OPT, edns_size, 0, 0)
    return header + question + opt
```

`encode_name` writes a length before each part of the name and ends with a zero byte: `hust.edu.vn` becomes `04 hust 03 edu 02 vn 00`, 13 bytes in total. For this name the whole query is 40 bytes: a 12-byte header, a 17-byte question and an 11-byte EDNS OPT record.

Sending and receiving over UDP:

```
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.connect(address)
    sock.send(query)
    while True:
        sock.settimeout(_time_left(deadline))
        data = sock.recv(65535)
        try:
            message = parse(data)
        except DNSFormatError:
            continue
        if is_match(message):
            return message, len(data)
```

If the reply has TC=1, the program opens a TCP connection to the same server and sends the same question again. TCP is a stream of bytes with no packet boundaries, so each message must be preceded by a 2-byte length.

### 4.3 Algorithm

The resolver works in four steps, drawn in Figure 5:

1. If the answer is in the cache, use it.
2. Start from the deepest zone known in the cache, or from the root if nothing is known.
3. Ask the servers of the zone one after another and classify each reply:

*Table 6. Six kinds of replies and what to do*

| Kind | Sign | Action |
|---|---|---|
| ANSWER | The answer section has the record we want | Finish |
| CNAME | The answer section only has an alias | Look up the new name |
| REFERRAL | The authority section has NS records of a deeper zone | Ask those servers |
| NXDOMAIN | RCODE=3 | Finish: the name does not exist |
| NODATA | AA=1 or an SOA is present, but no record | Finish: the name exists, this type does not |
| LAME | Anything else, or AA=0 with RA=1 when it is not a referral | Try another server |

4. Prefer name servers that come with glue. When none of them works, pause to find the IP address of a name server without glue, then come back.

![Figure 5. The resolver's algorithm](figures/algorithm.png)

AA=0 with RA=1 is the sign of a recursive resolver, not an authoritative server, so such an answer is not used. Referrals are an exception, because the `.vn` servers also set RA=1 (section 3.1).

This is the output of `python -m resolver hust.edu.vn --trace`, shortened. Compared with section 3.1 it has the same three levels and the same final address, but no step 0 and none of the 92 extra packets.

```
1. zone .  ask l.root-servers.net (199.7.83.42)
   UDP 532 bytes, 58 ms, AA=0 TC=0 RCODE=0, answer=0 authority=8 additional=17
   => REFERRAL: next zone vn: 8 NS, 8 with usable glue
2. zone vn.  ask h.dns-servers.vn (202.47.142.105)
   UDP 109 bytes, 10 ms, AA=0 TC=0 RCODE=0, answer=0 authority=2 additional=3
   => REFERRAL: next zone hust.edu.vn: 2 NS, 2 with usable glue
3. zone hust.edu.vn.  ask dns1.hust.edu.vn (202.191.56.194)
   UDP 125 bytes, 11 ms, AA=1 TC=0 RCODE=0, answer=1 authority=2 additional=3
   => ANSWER: 1 record for hust.edu.vn
hust.edu.vn.  3600  IN  A  202.191.59.134
;; NOERROR, 3 queries, 81 ms
```

The two referrals are smaller than in section 3.1 because our resolver does not ask for DNSSEC signatures.

### 4.4 Why it always stops

- Every referral must lead to a zone deeper than the current one.
- Compression pointers must point backwards, so reading a name cannot loop forever. A name with more than 127 jumps is also rejected.
- One lookup may follow at most 10 CNAMEs and 4 levels of name servers without glue.
- At most 13 tries are spent on one zone each time it is asked, enough to ask every root server once.
- A server that has been silent twice is not asked again in the same lookup (RFC 9520 [8]).
- After 64 queries, 64 names to look up, or 15 seconds, the resolver asks no further server. A query already in progress is allowed to finish, so the real time can be a few seconds longer (up to 17 seconds in our measurements).

These overall limits also reduce the harm of attacks such as NXNSAttack [13], in which a hostile server returns a great many name servers without glue to make the resolver send queries on its behalf.

### 4.5 Protection against forged data

- A random ID and a new socket for every query. The reply must match the ID, name, type and class; the operating system filters the address and port (RFC 5452 [7]).
- Replies that do not match are ignored, but they do not extend the waiting time.
- Glue is trusted only for the name servers in the referral, and only if it lies inside the zone of the server that replied. A `.com` server may not decide the IP address of a name under `.net`.

These measures make forgery harder but do not rule it out. Only DNSSEC gives real certainty.

### 4.6 Diagnosis

Every server asked is put in one of three groups: it answered, it was silent, or it refused or reported an error. The resolver records the zone where it got stuck, that is, the zone in which no server could answer.

*Table 7. From signs to a conclusion*

| Sign | Conclusion |
|---|---|
| All root servers asked are silent | The user's network is probably offline or blocks port 53 |
| The upper levels answer, but all servers asked in one zone are silent | The servers of that zone are down or cut off |
| Some or all of its servers reply, but refuse or report an error | That zone is probably misconfigured |
| No IPv4 address can be found for any server of the zone | Its name servers are declared wrongly, or it only has IPv6 |
| NXDOMAIN, NODATA | DNS is not broken; the name or the record type does not exist |

Two cases we tried:

- **Simulated Facebook outage:** the 4 name servers of `facebook.com` are treated as silent. The root and `.com` still answer, so the conclusion is that `facebook.com` is broken. If only 3 servers are broken, the name still resolves.
- **A domain that is really broken:** `allow-query-none.extended-dns-errors.com`, misconfigured on purpose by a research group. Its servers return RCODE=5 (refused), and the conclusion is a misconfiguration.

This is a deduction from a single point of view. The resolver cannot tell a server that is down from a broken path to that server, so the conclusion names both possibilities.

### 4.7 Checking a website that does not open

Knowing what the real DNS servers say is not enough to help the user. More often the domain is fine, but the computer's own DNS is broken, the computer remembers an old address, or the web server is down. In those cases the resolver can only say "DNS works".

So `checkup.py` compares three results:

1. The answer of the real servers, found by our resolver.
2. The answer this computer receives, through `getaddrinfo`. This is used only for comparison and is never passed to the resolver.
3. Whether a secure connection to the site can be opened, and whether the certificate belongs to that name.

*Table 8. Conclusions from comparing the real servers with the user's computer*

| Real servers | This computer | Conclusion |
|---|---|---|
| Have an address | Finds it and can connect | DNS is fine |
| Have an address | Finds it, but the web server refuses connections or its certificate has expired | The website is at fault |
| Have an address | Gets another address that cannot be reached or verified, while the real one can | The computer's DNS gives a wrong address |
| Have an address | Finds nothing | Also ask 1.1.1.1: if it refuses because of a DNSSEC signature, the domain is at fault; if it finds the name, the computer's DNS is at fault |
| The root cannot be reached | Finds an address and can connect | The network blocks direct questions to the root, but the computer's DNS works |
| The root cannot be reached | Finds an address but cannot connect | DNS could not be checked, so the address itself may be wrong |
| The root cannot be reached | Finds nothing | No Internet, or a network that blocks DNS |
| One zone is broken | Still finds an address and can connect | The site still opens, perhaps thanks to a cache, but its DNS is broken |

1.1.1.1 is asked only when this computer cannot find or open the site, so the name of the site is not sent out without need.

### 4.8 The demo page

The `demo/` folder is a Streamlit page that reuses the modules above. It is opened with `python -m demo` and has four screens:

- **Walk from root:** plays the steps, shows the result next to `dig`, then asks again to show the cache.
- **Who broke it?** Three sites all end in SERVFAIL but are broken in three different places. The viewer can turn single name servers on and off.
- **Check a website:** paste any link, as described in section 4.7.
- **Measurements:** the results of section 6.

![Figure 6. The "Walk from root" screen: three levels, and the same address as dig](figures/app-walk.png)

![Figure 7. The "Who broke it?" screen: the simulated Facebook outage, with all four name servers silent](figures/app-blame.png)

The broken servers on the second screen are only simulated: the program sends them no packets. The page always says when it is simulating.

## 5. Testing

There are 386 tests: 369 run without a network, using fake servers and a fake network, and 17 query real servers. All of them pass.

- 10 real DNS packets are decoded by both our program and `tshark`, with the same result.
- The message parser receives 20,000 random or damaged packets without hanging or crashing.
- A test disables the operating system's name lookup functions and then resolves a real name, to show that the resolver does not need them.
- We planted faults in the code on purpose to see whether the tests notice them, and added tests where they did not.

**Cross-review with AI.** We used AI tools to play a review board (lecturer, DNS engineer, software engineer, audience), each reviewing independently, in several rounds. All significant faults they found were fixed, and faults in the code got a test:

- The first diagnosis measurement treated a silent server as an instant "broken" reply. Counting the full 2 seconds of waiting, the resolver ran out of its 15 seconds and could not name a zone in 11 of 84 cases. Section 6.6 shows the results after the fix.
- A hostile domain could make the resolver look up a great many name servers without spending any query, which bypassed every limit. The number of names to look up is now limited too.
- When the computer still remembered the old address of a domain whose DNS was broken, the program used to blame the web server.
- When a server lost one packet and then refused, the program called it silent instead of misconfigured.
- The demo page crashed on names that pass through eight or more zones, such as `www.apple.com`.

The full list is in `report/review.md` (in Vietnamese).

## 6. Comparison with `dig`

**Conditions.** The figures in section 3 and sections 6.1 to 6.5 were measured on 22 December 2026, those in section 6.6 on 27 December 2026. Everything ran on one computer in Vietnam, in Ubuntu 24.04 (WSL2), with Python 3.12.3 and dig 9.18.39. The raw data is in `captures/` and `results/`. A few single observations were checked by hand and not saved: the Windows error code 11001 (section 1), the SOA of `edu.vn` (section 3.3), the TTL of `vnexpress.net` on its second server (section 6.1), the size of root replies (section 6.2), asking `b.gtld-servers.net` with `dig` and its return on 27 December (section 6.5), and the failed connections to `www.bbc.co.uk` and the other run of the website check (section 6.6). The figures quoted for older versions of the program (11 of 84 in section 5, 21 of 26 in section 6.6) and the repeat of Method 1 were not kept as files either.

### 6.1 Resolution results

Compared with `dig @1.1.1.1`. When the IP addresses differ, we used `dig +norecurse` to ask the last authoritative server that our resolver had asked.

*Table 9. Results compared with `dig`*

| Query | Our resolver | `dig @1.1.1.1` | Verdict |
|---|---|---|---|
| `hust.edu.vn` A | 202.191.59.134 | same | MATCH |
| `google.com` A | 142.250.198.206 | 142.250.199.238 | MATCH-CDN |
| `example.com` A | 104.20.23.154, 172.66.147.243 | same | MATCH |
| `vnexpress.net` A | 111.65.250.2 | same | MATCH |
| `www.wikipedia.org` A | 1 CNAME, 103.102.166.224 | same | MATCH |
| `www.microsoft.com` A | 2 CNAMEs, 184.85.120.83 | same CNAMEs, 23.15.142.75 | MATCH-CDN |
| `www.bbc.co.uk` A | 2 CNAMEs, 146.75.44.81 | same CNAMEs, 4 IPs of the form 151.101.x.81 | MATCH-CDN |
| `khong-ton-tai-xyz123.com` A | NXDOMAIN | same | MATCH |
| `hust.edu.vn` MX | hust-edu-vn.mail.protection.outlook.com | same | MATCH |
| `hust.edu.vn` AAAA | NODATA | same | MATCH |

**MATCH-CDN** means that the IP addresses differ, but `dig` asking the last authoritative server directly gets exactly the IP our resolver returned. This shows that the resolver read that server's answer correctly; it does not prove why the addresses differ. The most likely reason is a CDN: such services return addresses that depend on who asks and when.

The **TTL** in `dig` is usually smaller, because 1.1.1.1 returns a cached copy that is counting down. The exception is `vnexpress.net`: 1.1.1.1 reported 9892 seconds, while both authoritative servers reported 7200. We have not found the reason.

### 6.2 Experiment 1: EDNS and TCP

Each name was resolved 5 times in each mode, always starting with an empty cache.

*Table 10. Use of TCP and number of queries, totals of 5 runs*

| Domain name | TCP uses, with EDNS | TCP uses, without EDNS | Queries, with EDNS | Queries, without EDNS |
|---|---|---|---|---|
| `hust.edu.vn` | 0 | 3 | 15 | 18 |
| `google.com` | 0 | 1 | 16 | 16 |
| `example.com` | 0 | 1 | 15 | 16 |
| `vnexpress.net` | 0 | 4 | 30 | 34 |
| `www.wikipedia.org` | 0 | 0 | 25 | 25 |
| `www.microsoft.com` | 0 | 10 | 47 | 55 |
| `www.bbc.co.uk` | 0 | 4 | 35 | 39 |
| `khong-ton-tai-xyz123.com` | 0 | 1 | 10 | 11 |
| **Total** | **0** | **24** | **193** | **214** |

With EDNS, TCP was never needed. Without EDNS, 24 replies were truncated and had to be asked again. The counts vary for three reasons: every run picks servers at random, not every server truncates in the same way, and the size of the reply depends on the TLD. The referral to `.org` from the root is only 420 bytes and is not truncated, so `www.wikipedia.org` never used TCP.

The query columns include queries that timed out. For example, `google.com` with EDNS is 15 queries plus 1 timeout.

In one query to a root server for `hust.edu.vn` without EDNS, the UDP reply had 493 bytes with TC=1, and asking again over TCP returned 521 bytes.

### 6.3 Experiment 2: cache

Knowing the servers of the TLD saves one question to the root. Once the answer is known, no packet is sent (Figure 8) and the lookup takes less than 1 ms. The cache helps even within a single lookup: `www.wikipedia.org` has a CNAME to `dyna.wikimedia.org`, and the second lookup does not have to ask the root about `.org` again.

![Figure 8. Queries with an empty cache, with the TLD servers known, and with the answer known](figures/cache.png)

### 6.4 Experiment 3: time

Figure 9 compares our resolver, starting with an empty cache, with `dig @1.1.1.1`.

![Figure 9. Median time of 10 runs](figures/timing.png)

Median of 10 runs in milliseconds, with the smallest and largest value in brackets.

*Table 11. Resolution time*

| Domain name | Our resolver, empty cache | `dig @1.1.1.1` | Timeouts of our resolver |
|---|---|---|---|
| `hust.edu.vn` | 188 (104–284) | 59 (31–119) | 0 |
| `google.com` | 238 (129–2240) | 59 (31–131) | 1 |
| `example.com` | 310 (192–2277) | 61 (39–79) | 2 |
| `vnexpress.net` | 363 (151–553) | 53 (35–139) | 0 |
| `www.wikipedia.org` | 752 (421–904) | 45 (27–131) | 0 |
| `www.microsoft.com` | 601 (468–2603) | 35 (31–123) | 2 |
| `www.bbc.co.uk` | 679 (258–2889) | 35 (27–67) | 1 |
| `khong-ton-tai-xyz123.com` | 197 (78–2264) | 63 (31–123) | 2 |

This is not a fair race. `dig` asks a single server, and that server has a cache shared by a huge number of people. Our resolver has to walk through every level.

**Why do some runs take more than 2 seconds?** In those runs a server did not reply: the resolver waits the full 2 seconds and then moves on to another server. All 8 timeouts in the table come from one server, `b.gtld-servers.net` (192.33.14.30), one of the 13 servers of `.com` and `.net`. No lookup failed because of it.

### 6.5 Experiment 4: packet loss

To check whether `b.gtld-servers.net` was really silent, we asked the 13 root servers and the 13 `.com` servers 12 times each. `b.gtld-servers.net` did not reply to any of the 12 queries; the other 25 servers replied every time. `dig` got no reply from it either, so our code is not the cause. This result only holds for our network at that time and does not mean that the server was down worldwide. By 27 December it was replying again.

### 6.6 Experiment 5: how often is the diagnosis right?

**Method 1: break one zone at a time.** We took 17 real, working domain names: 7 from the test set above and 10 new ones. For every zone on the path, the program treats its servers as broken, and we compare the conclusion with the zone that was broken. The broken servers are only simulated and receive no packets; the 2 seconds of waiting for each silent server are added to the resolver's clock. There are 86 zones, and each is tested with five kinds of failure.

*Table 12. Correct results when breaking one zone at a time*

| Kind of failure | 7 names from the test set | 10 new names |
|---|---|---|
| All servers silent | 30/30 | 56/56 |
| All servers refuse | 30/30 | 56/56 |
| Half silent, half refusing | 30/30 | 56/56 |
| One server works, the others are silent | 20/30 | 34/56 |
| One server works, the others are half silent, half refusing | 25/30 | 46/56 |

**The first three rows: 258 of 258 correct.** In 220 cases the conclusion named exactly the zone we broke. In 30 cases it named another zone that had also lost all its servers; for example, breaking `net` also breaks `com`, because the two share the same 13 servers. In the other 8 cases the name still resolved, thanks to name servers located elsewhere, and the program correctly reported that.

**The last two rows: 125 of 172 correct.** Here "correct" means that the name still resolves. In 40 of the 47 misses, 12 of the 13 servers of the root or of a TLD were broken. Every silent server costs 2 seconds, so within 15 seconds the resolver can try only about 8 of them and may give up before it reaches the working one. 46 of the 47 misses stopped at this time limit. When that happens, the conclusion may also name the wrong zone. These two rows change a little from run to run because servers are chosen at random.

The limit on tries per zone used to be 8. In that version, 21 of 26 misses were caused by that limit and not by the time, so we raised it to 13.

**Checking again with real waiting.** We repeated the first row with packets sent to 192.0.2.1, an address that never replies, so every wait really took 2 seconds. The result was 85 of 85 correct. The number of zones differs slightly from the table because `www.gov.uk` has name servers in several places, and each run passes through slightly different zones.

The 10 new names were not used while writing the diagnosis, but measuring them revealed faults that we then fixed. So this table shows that the program handles the situations we tried; it does not estimate its accuracy on arbitrary domain names. After the last code changes we ran Method 1 once more: the first three rows were again all correct (264 of 264), and the last two gave 129 of 176.

**Method 2: domain names with known answers.** `extended-dns-errors.com` has many names that are misconfigured on purpose, with the fault documented [12].

*Table 13. Results on names misconfigured on purpose*

| Group | Our resolver | `dig @1.1.1.1` |
|---|---|---|
| 2 normal names | 2/2, no error reported | 2/2 |
| 5 names with unusable servers | 5/5, correct zone named | 5/5, with a reason |
| 17 names with bad DNSSEC signatures | **0/17** | 17/17 |

One name in the group of 5 (`v6-doc`) was missed at first and was used to improve the program, so this group only shows that the known cases are handled.

The last group shows the greatest limit of the resolver: when a DNSSEC signature is wrong, 1.1.1.1 refuses to answer, while our resolver still returns the address.

**Method 3: the whole website check (section 4.7).** This time `checkup.py` ran on 17 real, working sites and on the names of method 2.

*Table 14. Results of the website check*

| Group | Correct |
|---|---|
| 17 working sites: the site can be reached | 16/17 |
| 2 normal names: DNS is fine | 2/2 |
| 5 names with unusable servers | 5/5 |
| 17 names with bad DNSSEC signatures | 17/17 |

The one miss is `www.bbc.co.uk`. The program said that the website could not be verified. That was true on our network that evening: the servers accepted connections, but 35 of 40 secure handshakes that we tried by hand got no reply within 5 seconds. In another run the site did open and the result was 17/17.

The DNSSEC results are possible because 1.1.1.1 checks the signatures and states the reason; we do not check them ourselves. If the computer uses a DNS server that does not check signatures and the site opens, the program does not report this fault.

Faults on the user's side were created for real in an isolated Linux environment (`tools/machine_faults.py`), three times each:

*Table 15. Five faults created on the user's side*

| Fault | The program's conclusion | Correct |
|---|---|---|
| The computer's DNS does not answer | Broken at the DNS server your computer uses | 3/3 |
| The hosts file points to 127.0.0.1 | Your computer's DNS gives a wrong address | 3/3 |
| An old address where nobody answers | Your computer's DNS gives a wrong address | 3/3 |
| The address of another server | Your computer's DNS gives a wrong address | 3/3 |
| Network unplugged | Your computer has no Internet | 3/3 |

## 7. Limitations and future work

- The resolver does not check DNSSEC. `checkup.py` makes up for this by asking 1.1.1.1, so it depends on a third party.
- When nearly all servers of the root or a TLD are broken, the resolver may give up too early (47 of 172 trials in section 6.6). A timeout shorter than 2 seconds would let it try more servers in the same time.
- Servers are chosen at random and slow ones are not remembered. Remembering the RTT as Unbound does would avoid waiting for the same silent server again when the resolver runs for a long time.
- The website check stops at the connection and the certificate. A site that returns error 500 or a blank page still counts as reachable.
- Servers are contacted over IPv4 only. A zone with IPv6 only is reported as having no usable address.
- The resolver asks only for the types A, AAAA, NS, CNAME, MX and SOA.
- There is a single point of view, so a server that is down cannot be told from a broken path to it.
- Browsers may use their own DNS (DNS over HTTPS), and then they get a different result from the operating system.
- We have not tested the conclusions with real users.
- Every level sees the full name; QNAME minimisation (RFC 9156) avoids this.
- Server mode supports only UDP, one query at a time. Without EDNS an answer cannot be longer than 512 bytes. NXDOMAIN replies have no SOA.

## 8. Conclusion

The resolver finds its own way from the root to an IP address. All 10 queries gave correct results: 7 matched `dig`, and 3 had a different IP address that the authoritative server confirmed. When all servers of a zone were broken, all 258 trials led to the right conclusion; when exactly one server was left, the name still resolved in 125 of 172 trials. When the domain is not at fault, the program goes on to compare with the user's computer to find faults in the computer, the network or the website.

The hard part was not the basic case but real situations: name servers without glue, chains of CNAMEs, truncated packets, and servers that do not reply.

## 9. Work split

| Member | Work |
|---|---|
| *(fill in)* | *(fill in)* |

## References

1. J. Kurose, K. Ross, *Computer Networking*, 8th ed., section 2.4.
2. [RFC 1034](https://www.rfc-editor.org/rfc/rfc1034.html), [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html): Domain Names.
3. [Wireshark Labs](https://gaia.cs.umass.edu/kurose_ross/wireshark.php): DNS.
4. `man dig`, BIND 9.18.
5. [RFC 2181](https://www.rfc-editor.org/rfc/rfc2181.html), [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308.html): trustworthiness of data, negative caching.
6. [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891.html), [RFC 7766](https://www.rfc-editor.org/rfc/rfc7766.html): EDNS(0), DNS over TCP.
7. [RFC 5452](https://www.rfc-editor.org/rfc/rfc5452.html): protection against forged answers.
8. [RFC 9520](https://www.rfc-editor.org/rfc/rfc9520.html), [RFC 9715](https://www.rfc-editor.org/rfc/rfc9715.html): caching of failures, avoiding IP fragmentation.
9. [RFC 8914](https://www.rfc-editor.org/rfc/rfc8914.html): Extended DNS Errors, detailed reasons sent along with SERVFAIL.
10. Cloudflare, [Understanding how Facebook disappeared from the Internet](https://blog.cloudflare.com/october-2021-facebook-outage/), 2021.
11. Meta, [More details about the October 4 outage](https://engineering.fb.com/2021/10/05/networking-traffic/outage-details/), 2021.
12. [Extended DNS Errors](https://extended-dns-errors.com/): misconfigured domain names for testing resolvers.
13. [NXNSAttack](https://blog.apnic.net/2020/05/21/nxnsattack-upgrade-resolvers-to-stop-new-kind-of-random-subdomain-attack/), APNIC Blog, 2020.
14. [DNSViz](https://dnsviz.net/) and [Zonemaster](https://zonemaster.net/): tools for checking zones.
