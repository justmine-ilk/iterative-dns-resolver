"""Dòng lệnh.

    python -m resolver NAME [TYPE] [--trace] [--json] [--no-edns] [--repeat N] [--timeout S]
    python -m resolver --serve 5300
"""

import argparse
import json
import sys
import time

from .diagnose import culprit, diagnose
from .iterative import Resolver
from .message import CNAME, MX, NS, QUERY_TYPES, SOA, TYPE_NAMES, DNSFormatError, clean_name
from .server import serve

EXIT_CODES = {"NOERROR": 0, "NXDOMAIN": 1, "NODATA": 1, "SERVFAIL": 2}


def dotted(name):
    return name + "."


def rdata_text(rr):
    if rr.type in (NS, CNAME):
        return dotted(rr.data)
    if rr.type == MX:
        return f"{rr.data.preference} {dotted(rr.data.exchange)}"
    if rr.type == SOA:
        numbers = " ".join(map(str, rr.data[2:]))
        return f"{dotted(rr.data.mname)} {dotted(rr.data.rname)} {numbers}"
    return str(rr.data)


def print_trace(result):
    for number, step in enumerate(result.steps, 1):
        indent = "    " * step.depth
        purpose = "find the NS address: " if step.depth else ""
        source = f"zone {dotted(step.zone)}  ask {step.ns} ({step.server})" if step.server else "read cache"
        print(f"{indent}{number}. {source}")
        print(f"{indent}   {purpose}{dotted(step.name)} {TYPE_NAMES[step.type]}")
        for p in step.replies:
            m = p.message
            print(f"{indent}   {p.proto.upper()} {p.size} bytes, {p.rtt_ms:.0f} ms, "
                  f"AA={int(m.aa)} TC={int(m.tc)} RCODE={m.rcode}, "
                  f"answer={len(m.answer)} authority={len(m.authority)} additional={len(m.additional)}")
        print(f"{indent}   => {step.kind}: {step.detail}\n")


def print_result(result, elapsed_ms):
    for rr in result.chain + result.answers:
        print(f"{dotted(rr.name)}\t{rr.ttl}\tIN\t{TYPE_NAMES[rr.type]}\t{rdata_text(rr)}")
    error = f" ({result.error})" if result.error else ""
    print(f";; {result.status}{error}, {result.queries} {'query' if result.queries == 1 else 'queries'}, {elapsed_ms:.0f} ms")
    print(";; Diagnosis:", *diagnose(result))


def to_dict(result, elapsed_ms):
    def record(rr):
        return {"name": rr.name, "type": TYPE_NAMES[rr.type], "ttl": rr.ttl, "data": rdata_text(rr)}

    return {
        "status": result.status,
        "error": result.error,
        "diagnosis": diagnose(result),
        "culprit": culprit(result),
        "answers": [record(rr) for rr in result.answers],
        "chain": [record(rr) for rr in result.chain],
        "queries": result.queries,
        "elapsed_ms": round(elapsed_ms, 1),
        "steps": [
            {
                "depth": s.depth, "zone": s.zone, "ns": s.ns, "server": s.server,
                "name": s.name, "type": TYPE_NAMES[s.type], "kind": s.kind, "detail": s.detail,
                "packets": [
                    {"proto": p.proto, "size": p.size, "rtt_ms": round(p.rtt_ms, 1),
                     "aa": p.message.aa, "tc": p.message.tc, "rcode": p.message.rcode}
                    for p in s.replies
                ],
            }
            for s in result.steps
        ],
    }


def main(argv=None):
    # Console Windows mặc định không phải UTF-8, in tiếng Việt sẽ lỗi.
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(prog="python -m resolver", description="Iterative DNS resolver")
    parser.add_argument("name", nargs="?", help="domain name, for example hust.edu.vn")
    parser.add_argument("type", nargs="?", default="A", type=str.upper, choices=QUERY_TYPES)
    parser.add_argument("--trace", action="store_true", help="print every step")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--no-edns", action="store_true", help="do not send EDNS, so UDP is limited to 512 bytes")
    parser.add_argument("--timeout", type=float, default=2.0, metavar="S", help="seconds to wait for each query")
    parser.add_argument("--repeat", type=int, default=1, metavar="N", help="ask N times, to see the cache")
    parser.add_argument("--serve", type=int, metavar="PORT", help="run as a DNS server on 127.0.0.1")
    args = parser.parse_args(argv)
    if (args.name is None) == (args.serve is None):
        parser.error("give a domain name, or --serve PORT")
    if args.repeat < 1:
        parser.error("--repeat must be greater than 0")
    if not 0 < args.timeout <= 60:
        parser.error("--timeout must be greater than 0 and at most 60 seconds")
    if args.serve is not None and not 1 <= args.serve <= 65535:
        parser.error("--serve needs a port from 1 to 65535")

    resolver = Resolver(edns_size=None if args.no_edns else 1232, timeout=args.timeout)
    if args.serve is not None:
        try:
            serve(resolver, args.serve)
        except OSError as error:
            parser.error(f"cannot open port {args.serve}: {error}")
        return 0

    for _ in range(args.repeat):
        start = time.perf_counter()
        try:
            result = resolver.resolve(clean_name(args.name), QUERY_TYPES[args.type])
        except DNSFormatError as error:
            parser.error(str(error))
        elapsed_ms = (time.perf_counter() - start) * 1000

        if args.json:
            print(json.dumps(to_dict(result, elapsed_ms), ensure_ascii=False, indent=2))
        else:
            if args.trace:
                print_trace(result)
            print_result(result, elapsed_ms)
    return EXIT_CODES[result.status]


if __name__ == "__main__":
    sys.exit(main())
