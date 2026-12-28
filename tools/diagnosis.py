"""Đo xem phần chẩn đoán có chỉ đúng chỗ hỏng không (report.md mục 6.6).

Chạy trong WSL Ubuntu, từ thư mục gốc của project:
    python3 -m tools.diagnosis            # cả năm phép đo, khoảng 4 phút
    python3 -m tools.diagnosis inject     # hoặc: holdout, waiting, labelled, checkup

inject:   lấy tên miền thật đang chạy tốt, lần lượt làm hỏng từng zone trên đường đi, rồi xem công cụ
          có gọi đúng tên zone đó không. Server hỏng chỉ là giả lập, không gửi gói nào tới chúng; 2 giây chờ
          mỗi server im lặng được cộng vào đồng hồ của resolver chứ không chờ thật.
holdout:  như inject, trên các tên miền không dùng tới trong lúc viết và sửa phần chẩn đoán.
waiting:  như hai phép đo trên, chỉ với kiểu "im lặng" nhưng chờ thật: gói gửi tới 192.0.2.1, địa chỉ dành
          cho tài liệu nên không bao giờ có ai trả lời.
labelled: hỏi các tên miền cố ý cấu hình sai của extended-dns-errors.com, nơi đã ghi sẵn lỗi của từng
          tên, và so với lý do (EDE) mà 1.1.1.1 đưa ra.
checkup:  chạy checkup.py trên các trang đang chạy tốt (không được báo nhầm) và các tên miền cố ý sai ở trên.

Kết quả ghi vào results/<ngày>-diagnosis-*.csv.
"""

import csv
import random
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import checkup
from resolver import transport
from resolver.cache import Cache
from resolver.diagnose import culprit
from resolver.iterative import Resolver
from resolver.message import Message, NS
from resolver.roots import ROOT_SERVERS
from tools.compare import DOMAINS, PUBLIC, RESULTS, STARTED

HOLDOUT = [
    "github.com", "www.python.org", "vnu.edu.vn", "tuoitre.vn", "www.apple.com",
    "stackoverflow.com", "www.gov.uk", "mit.edu", "www.nytimes.com", "www.lemonde.fr",
]
NOBODY = "192.0.2.1"  # RFC 5737
LAB = "extended-dns-errors.com"
CONTROL = ["valid", "unsigned"]
LAME = ["allow-query-none", "allow-query-localhost", "v4-doc", "v6-doc", "not-auth"]
SIGNATURE = [  # chỉ sai phần DNSSEC, server vẫn trả lời bình thường
    "ds-bad-tag", "ds-bad-key-algo", "ds-bogus-digest-value", "no-zsk", "no-ksk", "no-dnskey", "bad-zsk", "bad-ksk",
    "no-dnskey-rrsig", "bad-dnskey-rrsig", "no-rrsig-all", "no-rrsig-a", "rrsig-exp-all", "rrsig-exp-a",
    "rrsig-exp-before-all", "rrsig-not-yet-all", "rrsig-not-yet-a",
]


# ---------------------------------------------------------------- làm hỏng từng zone


class Network:
    """Mạng thật, có nhớ câu trả lời để mỗi câu chỉ hỏi server thật một lần, và cho phép làm hỏng một số IP."""

    def __init__(self, wait=False):
        self.wait = wait  # chờ server im lặng thật, thay vì chỉ cộng giờ
        self.replies = {}
        self.broken = {}  # IP -> "silent" hoặc "refused"
        self.servers = {}  # zone -> {tên NS}, gom từ mọi referral đã thấy
        self.waited = 0.0  # số giây chờ giả lập, cộng vào đồng hồ của resolver

    def resolver(self):
        """Resolver mới, cache rỗng. Đồng hồ của nó tính cả thời gian chờ server hỏng, nên giới hạn 15 giây có tác dụng như thật."""
        return Resolver(self.exchange, Cache(lambda: time.monotonic() + self.waited))

    def exchange(self, name, qtype, server, *, edns_size, timeout):
        fault = self.broken.get(server)
        if fault == "silent":
            if self.wait:
                transport.exchange(name, qtype, NOBODY, edns_size=edns_size, timeout=timeout)
            self.waited += timeout
            raise transport.QueryTimeout("silent (simulated)")
        if fault == "refused":
            return transport.Reply(Message(0, 0x8005), server, "udp", 12, 0.0)  # RCODE=5
        key = (name, qtype, server)
        if key not in self.replies:
            self.replies[key] = transport.exchange(name, qtype, server, edns_size=edns_size, timeout=timeout)
        else:
            self.waited += self.replies[key].rtt_ms / 1000
        reply = self.replies[key]
        for rr in reply.message.authority:
            if rr.type == NS:
                self.servers.setdefault(rr.name, set()).add(rr.data)
        return reply

    def addresses(self, zone, healthy):
        """Mọi IPv4 của zone: các IP đã hỏi, cộng với IP của từng NS."""
        found = {step.server for step in healthy.steps if step.server and step.zone == zone}
        if zone == "":
            return found | {ip for ips in ROOT_SERVERS.values() for ip in ips}
        for ns in self.servers.get(zone, ()):
            for _ in range(3):  # mất gói thì hỏi lại, vì sót một server là làm hỏng chưa hết zone
                answers = self.resolver().resolve(ns).answers
                found |= {rr.data for rr in answers}
                if answers:
                    break
        return found


def inject_one(name, faults=("silent", "refused", "mixed", "one left, others silent", "one left, others mixed"), wait=False):
    network, rows = Network(wait), []
    healthy = network.resolver().resolve(name)
    path = list(dict.fromkeys(step.zone for step in healthy.steps if step.server))
    ips = {zone: network.addresses(zone, healthy) for zone in path}
    for zone in path:
        for fault in faults:
            broken = sorted(ips[zone])
            random.Random(name + zone).shuffle(broken)
            if fault.startswith("one left"):
                broken.pop()
            kinds = ["silent", "refused"] if "mixed" in fault else [fault.split()[-1]]
            network.broken = {ip: kinds[i % len(kinds)] for i, ip in enumerate(broken)}
            network.waited, start = 0.0, time.perf_counter()
            result = network.resolver().resolve(name)
            seconds, dead_ips, network.broken = network.waited + time.perf_counter() - start, set(network.broken), {}
            found = culprit(result)
            if found and found[1] not in ips:  # zone không nằm trên đường đi lúc bình thường
                ips[found[1]] = network.addresses(found[1], healthy)
            # Vài zone dùng chung server (.com và .net), nên có thể nhiều zone cùng hết server: chỉ zone nào cũng đúng.
            dead = [zone or "." for zone in ips if ips[zone] and ips[zone] <= dead_ips]
            if result.status == "NOERROR":
                dead = []  # vẫn phân giải được nhờ NS nằm ở zone khác, nên với tên này không có gì hỏng
            rows.append({
                "name": name, "broken_zone": zone or ".", "fault": fault, "broken_servers": len(broken),
                "expected": " or ".join(dead) or "not broken",
                "seconds": round(seconds, 1), "error": result.error, "status": result.status, "found": "not broken" if found is None and result.status == "NOERROR"
                else "unknown" if found is None else found[1] or ".",
                "kind": found[0] if found else "",
            })
            rows[-1]["correct"] = rows[-1]["found"] in (dead or ["not broken"])
    return rows


def inject(names=tuple(name for name in DOMAINS if not name.startswith("khong-ton-tai"))):
    with ThreadPoolExecutor(10) as pool:
        return [row for rows in pool.map(inject_one, names) for row in rows]


def waiting():
    names = [name for name in [*DOMAINS, *HOLDOUT] if not name.startswith("khong-ton-tai")]
    with ThreadPoolExecutor(len(names)) as pool:
        return [row for rows in pool.map(lambda name: inject_one(name, ["silent"], wait=True), names) for row in rows]


# ---------------------------------------------------------------- tên miền có sẵn đáp án


def labelled_one(case):
    group, label = case
    name = f"{label}.{LAB}"
    result = Resolver().resolve(name)
    found = culprit(result)
    text = subprocess.run(["dig", f"@{PUBLIC}", name, "+time=8", "+tries=2"],
                          capture_output=True, text=True, check=False).stdout
    status = re.search(r"status: (\w+)", text)
    expected = name if group == "server" else "not broken"
    mine = "not broken" if result.status == "NOERROR" else found[1] if found else "unknown"
    return {
        "group": group, "name": name, "resolver_status": result.status, "found": mine, "kind": found[0] if found else "",
        "public_status": status[1] if status else "NO REPLY", "public_ede": " | ".join(re.findall(r"EDE: (.*)", text)),
        # Với nhóm chữ ký sai, "đúng" nghĩa là nhận ra có lỗi.
        "correct": mine != "not broken" if group == "signature" else mine == expected,
    }


def labelled():
    cases = [("control", n) for n in CONTROL] + [("server", n) for n in LAME] + [("signature", n) for n in SIGNATURE]
    with ThreadPoolExecutor(3) as pool:
        return list(pool.map(labelled_one, cases))


def checkup_one(case):
    group, name = case
    finding, _ = checkup.check(name)
    kind, zone = finding.culprit or ("", "")
    if group == "healthy":
        correct = finding.tone == "good"
    elif group == "control":  # DNS đúng, nhưng web server ở đó thật sự đưa chứng chỉ của tên khác (đã xem bằng openssl)
        correct = finding.headline.startswith("DNS is fine")
    else:
        correct = zone == name and (kind == "signature") == (group == "signature")
    return {"group": group, "name": name, "tone": finding.tone, "kind": kind, "zone": zone,
            "headline": finding.headline, "correct": correct}


def checkups():
    cases = [("healthy", name) for name in [*DOMAINS, *HOLDOUT] if not name.startswith("khong-ton-tai")]
    cases += [("control", f"{n}.{LAB}") for n in CONTROL] + [("server", f"{n}.{LAB}") for n in LAME]
    cases += [("signature", f"{n}.{LAB}") for n in SIGNATURE]
    with ThreadPoolExecutor(6) as pool:
        return list(pool.map(checkup_one, cases))


# ---------------------------------------------------------------- chạy


def main():
    experiments = {"inject": inject, "holdout": lambda: inject(HOLDOUT), "waiting": waiting, "labelled": labelled, "checkup": checkups}
    chosen = sys.argv[1:] or list(experiments)
    if unknown := set(chosen) - set(experiments):
        sys.exit(f"no such measurement: {', '.join(unknown)}")
    for name in chosen:
        start = time.perf_counter()
        rows = experiments[name]()
        path = RESULTS / f"{STARTED:%Y-%m-%d}-diagnosis-{name}.csv"
        with open(path, "w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, rows[0])
            writer.writeheader()
            writer.writerows(rows)
        print(f"== {name} -> {path.name}, {time.perf_counter() - start:.0f} seconds")
        key = "group" if name in ("labelled", "checkup") else "fault"
        for group in dict.fromkeys(row[key] for row in rows):
            subset = [row for row in rows if row[key] == group]
            print(f"   {group}: correct {sum(row['correct'] for row in subset)}/{len(subset)}")
        for row in rows:
            if not row["correct"]:
                print("   WRONG", row)


if __name__ == "__main__":
    main()
