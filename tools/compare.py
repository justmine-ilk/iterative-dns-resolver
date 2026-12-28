"""So sánh resolver với dig và chạy các thí nghiệm trong PLAN.md mục 8.

Chạy trong WSL Ubuntu, từ thư mục gốc của project:
    python3 -m tools.compare            # chạy tất cả
    python3 -m tools.compare compare    # hoặc: edns, cache, timing, loss

Kết quả ghi vào results/<ngày>-*.csv, output gốc ghi vào results/<ngày>-raw/.
"""

import csv
import json
import platform
import re
import statistics
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from resolver.__main__ import to_dict
from resolver.iterative import Resolver
from resolver.message import NS, QUERY_TYPES
from resolver.roots import ROOT_SERVERS
from resolver.transport import QueryTimeout, exchange

DOMAINS = [
    "hust.edu.vn", "google.com", "example.com", "vnexpress.net", "www.wikipedia.org",
    "www.microsoft.com", "www.bbc.co.uk", "khong-ton-tai-xyz123.com",
]
CASES = [(name, "A") for name in DOMAINS] + [("hust.edu.vn", "MX"), ("hust.edu.vn", "AAAA")]
PUBLIC = "1.1.1.1"
RESULTS = Path(__file__).parent.parent / "results"
STARTED = datetime.now()
DIG_TIMEOUT = 2  # giây, bằng timeout của resolver để so sánh công bằng
PAUSE = 1  # giây nghỉ giữa hai lần hỏi cùng một tên, để không làm phiền server thật


# ---------------------------------------------------------------- chạy hai chương trình


def ours(name, qtype, resolver=None, **options):
    """Phân giải bằng resolver của mình, mặc định với cache rỗng. Trả về dict như --json."""
    resolver = resolver or Resolver(**options)
    start = time.perf_counter()
    result = resolver.resolve(name, QUERY_TYPES[qtype])
    return to_dict(result, (time.perf_counter() - start) * 1000)


def dig(server, name, qtype, *options):
    command = ["dig", f"@{server}", name, qtype, "+noall", "+comments", "+answer", "+stats",
               f"+time={DIG_TIMEOUT}", *options]
    return subprocess.run(command, capture_output=True, text=True, timeout=30).stdout


def parse_dig(output):
    """Lấy status, chuỗi CNAME, dữ liệu và thời gian từ output của dig."""
    status = re.search(r"status: (\w+)", output)
    records = [line.split(None, 4) for line in output.splitlines() if line and not line.startswith(";")]
    query_time = re.search(r"Query time: (\d+) msec", output)
    lost = output.count("timed out")
    return {
        "status": status[1] if status else "NO REPLY",
        "records": [(rtype, data.lower()) for _, _, _, rtype, data in records],
        "ttls": [int(ttl) for _, ttl, *_ in records],
        # "Query time" chỉ tính lần hỏi cuối, nên phải cộng thời gian của các lần timeout trước đó.
        "ms": int(query_time[1]) + lost * DIG_TIMEOUT * 1000 if query_time else None,
        "timeouts": lost,
    }


def split(records, qtype):
    """Tách thành (chuỗi CNAME, tập dữ liệu cần tìm)."""
    return ([data for rtype, data in records if rtype == "CNAME" != qtype],
            {data for rtype, data in records if rtype == qtype})


# ---------------------------------------------------------------- so sánh


def judge(mine, public, direct):
    """Kết luận theo PLAN.md mục 8. Mỗi tham số là (rcode, chuỗi CNAME, tập dữ liệu)."""
    if mine[0] not in ("NOERROR", "NXDOMAIN"):
        return "MISMATCH"  # hai bên cùng lỗi thì không phải là khớp
    if mine == public:
        return "MATCH"
    same_path = mine[:2] == public[:2]
    if same_path and mine[2] and direct[0] == "NOERROR" and mine[2] == direct[2]:
        return "MATCH-CDN"
    return "MISMATCH"


def compare_one(case):
    name, qtype = case
    mine = ours(name, qtype)
    public_text = dig(PUBLIC, name, qtype)
    # Server cuối cùng resolver đã hỏi cho chính tên này, không tính các lần tìm IP của NS.
    last = next((s for s in reversed(mine["steps"]) if s["depth"] == 0 and s["packets"]),
                {"server": "", "name": name})
    direct_text = dig(last["server"], last["name"], qtype, "+norecurse") if last["server"] else ""

    public, direct = parse_dig(public_text), parse_dig(direct_text)
    my_rcode = "NOERROR" if mine["status"] == "NODATA" else mine["status"]
    my_chain = [rr["data"] for rr in mine["chain"]]
    my_data = {rr["data"] for rr in mine["answers"]}
    public_chain, public_data = split(public["records"], qtype)
    _, direct_data = split(direct["records"], qtype)
    verdict = judge((my_rcode, my_chain, my_data),
                    (public["status"], public_chain, public_data),
                    (direct["status"], [], direct_data))

    raw = raw_dir() / f"{name}-{qtype}.txt"
    raw.write_text(f"### resolver\n{json.dumps(mine, ensure_ascii=False, indent=2)}\n\n"
                   f"### dig @{PUBLIC}\n{public_text}\n"
                   f"### dig +norecurse @{last['server']} {last['name']}\n{direct_text}", "utf-8")
    return {
        "name": name, "type": qtype, "verdict": verdict,
        "resolver_status": mine["status"], "dig_status": public["status"],
        "resolver_data": " ".join(sorted(my_data)), "dig_data": " ".join(sorted(public_data)),
        "authoritative_data": " ".join(sorted(direct_data)), "authoritative_server": last["server"],
        "chain": " ".join(my_chain), "dig_chain": " ".join(public_chain),
        "resolver_ttl": " ".join(str(rr["ttl"]) for rr in mine["chain"] + mine["answers"]),
        "dig_ttl": " ".join(map(str, public["ttls"])),
        "queries": mine["queries"], "resolver_ms": mine["elapsed_ms"], "dig_ms": public["ms"],
    }


# ---------------------------------------------------------------- thí nghiệm


def packets(run):
    return [p for step in run["steps"] for p in step["packets"]]


def timeouts(*runs):
    return sum(step["kind"] == "TIMEOUT" for run in runs for step in run["steps"])


def failed(*runs):
    return sum(run["status"] == "SERVFAIL" for run in runs)


def edns_one(name, runs=5):
    """Thí nghiệm 1: có và không có EDNS, mỗi lần đều bắt đầu với cache rỗng."""
    samples = {1232: [], None: []}
    for _ in range(runs):
        for size, collected in samples.items():
            collected.append(ours(name, "A", edns_size=size))
            time.sleep(PAUSE)
    row = {"name": name, "runs": runs}
    for size, collected in samples.items():
        label = "edns" if size else "no_edns"
        row[f"{label}_failed"] = failed(*collected)
        collected = [run for run in collected if run["status"] != "SERVFAIL"] or collected
        row[f"{label}_tcp"] = sum(p["proto"] == "tcp" for run in collected for p in packets(run))
        row[f"{label}_queries"] = sum(run["queries"] for run in collected)
        row[f"{label}_bytes_median"] = statistics.median(sum(p["size"] for p in packets(run)) for run in collected)
        row[f"{label}_ms_median"] = statistics.median(run["elapsed_ms"] for run in collected)
        row[f"{label}_timeouts"] = timeouts(*collected)
    return row


def cache_one(name):
    """Thí nghiệm 2: cache rỗng, cache chỉ biết TLD, cache đã có câu trả lời."""
    tld = name.rsplit(".", 1)[1]
    cold_resolver, tld_resolver = Resolver(), Resolver()
    cold = ours(name, "A", cold_resolver)
    warm = ours(name, "A", cold_resolver)
    time.sleep(PAUSE)
    ours(f"khong-ton-tai-de-nap-cache.{tld}", "A", tld_resolver)
    tld_known = ours(name, "A", tld_resolver)
    return {
        "name": name, "failed": failed(cold, tld_known, warm),
        "cold_queries": cold["queries"], "tld_known_queries": tld_known["queries"], "warm_queries": warm["queries"],
        "cold_ms": cold["elapsed_ms"], "tld_known_ms": tld_known["elapsed_ms"], "warm_ms": warm["elapsed_ms"],
        "cold_timeouts": timeouts(cold), "tld_known_timeouts": timeouts(tld_known),
    }


def timing_one(name, runs=10):
    """Thí nghiệm 3: thời gian của resolver (cache rỗng) và của dig hỏi resolver công cộng."""
    collected, public = [], []
    for _ in range(runs):
        collected.append(ours(name, "A"))
        public.append(parse_dig(dig(PUBLIC, name, "A")))
        time.sleep(PAUSE)
    mine = [run["elapsed_ms"] if run["status"] != "SERVFAIL" else None for run in collected]
    row = {"name": name, "runs": runs, "resolver_timeouts": timeouts(*collected),
           "dig_timeouts": sum(run["timeouts"] for run in public)}
    for label, times in (("resolver", mine), ("dig", [run["ms"] for run in public])):
        answered = [t for t in times if t is not None]
        row[f"{label}_failed"] = len(times) - len(answered)
        row[f"{label}_ms_median"] = round(statistics.median(answered), 1) if answered else None
        row[f"{label}_ms_min"] = min(answered, default=None)
        row[f"{label}_ms_max"] = max(answered, default=None)
    row["silent_servers"] = " ".join(sorted(
        step["server"] for run in collected for step in run["steps"] if step["kind"] == "TIMEOUT"))
    return row


def root_and_com_servers():
    """[(tên, IP)] của 13 root server và 13 server của .com."""
    resolver = Resolver()
    resolver.resolve("com", NS)
    _, com = resolver.cache.closest_zone("com")
    return [(ns, ip) for servers in (ROOT_SERVERS, com) for ns, ips in servers.items() for ip in ips]


def loss_one(server, runs=12):
    """Thí nghiệm 4: hỏi cùng một server nhiều lần, đếm số lần không có câu trả lời."""
    ns, ip = server
    lost = 0
    for _ in range(runs):
        try:
            exchange("example.com", QUERY_TYPES["A"], ip)
        except QueryTimeout:
            lost += 1
        time.sleep(PAUSE)
    return {"server": ns, "ip": ip, "runs": runs, "lost": lost}


# ---------------------------------------------------------------- ghi kết quả


def raw_dir():
    path = RESULTS / f"{STARTED:%Y-%m-%d}-raw"
    path.mkdir(parents=True, exist_ok=True)
    return path


def save(kind, rows):
    path = RESULTS / f"{STARTED:%Y-%m-%d}-{kind}.csv"
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    print(f"\n== {kind} -> {path.name}")
    for row in rows:
        print("  ".join(f"{key}={value}" for key, value in row.items() if value not in ("", None)))


EXPERIMENTS = {
    "compare": (compare_one, CASES),
    "edns": (edns_one, DOMAINS),
    "cache": (cache_one, DOMAINS),
    "timing": (timing_one, DOMAINS),
    "loss": (loss_one, root_and_com_servers),
}


def main(chosen):
    unknown = set(chosen) - set(EXPERIMENTS)
    if unknown:
        sys.exit(f"no such experiment: {', '.join(unknown)}; choose from: {', '.join(EXPERIMENTS)}")
    dig_version = subprocess.run(["dig", "-v"], capture_output=True, text=True).stderr.strip()
    (raw_dir() / "environment.txt").write_text(
        f"{STARTED:%Y-%m-%d %H:%M}\n{dig_version}\nPython {platform.python_version()}\n{platform.platform()}\n", "utf-8")
    for kind in chosen or EXPERIMENTS:
        function, items = EXPERIMENTS[kind]
        items = items() if callable(items) else items
        # Các tên khác nhau chạy song song, các lần hỏi cùng một tên thì cách nhau PAUSE giây.
        with ThreadPoolExecutor(13 if kind == "loss" else 4) as pool:
            save(kind, list(pool.map(function, items)))


if __name__ == "__main__":
    main(sys.argv[1:])
