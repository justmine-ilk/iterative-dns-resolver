"""Phần tính toán của trang demo: hỏi thật trên Internet, và giả lập server hỏng.

Server giả lập hỏng thì trang không gửi gói tới nó mà coi như nó im lặng. Server thật không bị ảnh hưởng.
"""

import itertools
import random
import re
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import checkup
from resolver import transport
from resolver.cache import Cache
from resolver.diagnose import GOOD
from resolver.iterative import Resolver
from resolver.message import IN, NS, QUERY_TYPES, A, DNSFormatError, clean_name
from resolver.roots import ROOT_SERVERS

BROKEN_WAIT = 0.15  # giây chờ một server giả lập hỏng, ngắn hơn 2 giây thật để demo không bị chậm
pause = time.sleep  # app.py dừng giữa các bước bằng hàm này, để test thay được


@dataclass
class Check:
    """Một lần kiểm tra, đủ để vẽ hình và viết kết luận."""

    name: str
    qtype: str
    result: object  # resolver.iterative.Result
    elapsed_ms: float
    finding: checkup.Finding
    facts: checkup.Facts | None
    zones: dict  # zone -> {tên NS: [IP]}
    cache: Cache
    broken: set = field(default_factory=set)  # IP đang giả lập hỏng
    serial: int = field(default_factory=itertools.count().__next__)  # để mỗi lần kiểm tra có thanh chọn bước riêng

    @property
    def report(self):
        return checkup.report(self.name, self.result, self.finding, self.facts)


def check(text, qtype="A", *, edns=True, compare=False, broken=(), before=None, cache=None, exchange=transport.exchange):
    """Phân giải một tên rồi kết luận.

    compare: so với những gì máy này nhận được. broken: IP các server coi như hỏng.
    before: lần kiểm tra trước của cùng tên, để dùng lại các server đã trả lời. cache: để thử hỏi lại.
    """
    name = checkup.website_name(text) if compare else clean_name(text)
    if not re.fullmatch(r"[a-z0-9_.-]*", name):
        raise DNSFormatError("this is not a domain name, a correct one looks like hust.edu.vn")
    broken, waited = set(broken), [0.0]
    if cache is None:  # đồng hồ tính đủ 2 giây cho mỗi lần chờ server hỏng, nên resolver bỏ cuộc đúng lúc như thật
        cache = Cache(lambda: time.monotonic() + waited[0])
    answered = {step.server for step in before.result.steps if step.kind in GOOD} if before else set()

    def pretend(name, qtype, server, *, edns_size, timeout):
        if server in broken:
            time.sleep(BROKEN_WAIT)
            waited[0] += timeout - BROKEN_WAIT  # thời gian ngủ thật ở trên đã nằm trong đồng hồ
            raise transport.QueryTimeout(f"{server}: silent (simulated)")
        return exchange(name, qtype, server, edns_size=edns_size, timeout=timeout)

    def order(servers):
        """Hỏi ba server hỏng trước, để thấy resolver xử lý chúng. Sau đó tới server đã trả lời lần trước, rồi ngẫu nhiên."""
        random.shuffle(servers)
        if servers and isinstance(servers[0], tuple):  # (NS, IP). NS thiếu glue thì chỉ có tên, không cần xếp
            first = [server for server in servers if server[1] in broken][:3]
            servers.sort(key=lambda server: (server not in first, server[1] not in answered))

    resolver = Resolver(pretend, cache, shuffle=order, edns_size=1232 if edns else None)
    with ThreadPoolExecutor(1) as pool:
        machine = pool.submit(checkup.ask_machine, name) if compare else None
        start = time.perf_counter()
        result = resolver.resolve(name, QUERY_TYPES[qtype])
        elapsed_ms = (time.perf_counter() - start + waited[0]) * 1000
        facts = checkup.examine(name, result, machine.result()) if compare else None
    return Check(name, qtype, result, elapsed_ms, checkup.conclude(name, result, facts), facts,
                 servers_of(result, before and before.zones), cache, broken)


def check_with_broken_zone(text, zone, exchange=transport.exchange):
    """Làm hỏng mọi server của một zone. Phải hỏi trước một lần để biết zone đó có server nào."""
    first = check(text, exchange=exchange)
    if first.result.status == "SERVFAIL":
        return first  # đã hỏng thật rồi, không cần giả lập nữa
    return check(text, broken=ips_of(first.zones.get(zone, {})), before=first, exchange=exchange)


def ips_of(servers):
    return {ip for ips in servers.values() for ip in ips}


def servers_of(result, known=None):
    """Các server của từng zone, đọc từ referral. known: những gì đã biết từ lần kiểm tra trước."""
    known = known or {"": ROOT_SERVERS}
    zones = {zone: {ns: list(ips) for ns, ips in servers.items()} for zone, servers in known.items()}
    for step in result.steps:
        if step.kind == "REFERRAL" and step.replies:
            message = step.replies[-1].message
            for rr in message.authority:
                if rr.type == NS and rr.cls == IN:
                    glue = [g.data for g in message.additional if g.type == A and g.cls == IN and g.name == rr.data]
                    zones.setdefault(rr.name, {}).setdefault(rr.data, glue)
        if step.server:  # NS thiếu glue thì tới lúc hỏi mới biết IP
            ips = zones.setdefault(step.zone, {}).setdefault(step.ns, [])
            if step.server not in ips:
                ips.append(step.server)
    return zones


def dig(name, qtype):
    """(trạng thái, các bản ghi) của `dig @1.1.1.1`, để đặt cạnh kết quả của resolver. None nếu không chạy được dig."""
    name = name or "."  # zone gốc
    if not re.fullmatch(r"\.|[a-z0-9_][a-z0-9._-]*", name):
        return None
    command = ["dig"] if shutil.which("dig") else ["wsl", "-d", "Ubuntu", "--exec", "dig"]
    try:
        done = subprocess.run([*command, "@1.1.1.1", "-q", name, "-t", qtype, "+noall", "+comments", "+answer", "+time=3", "+tries=1"],
                              capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    status = re.search(r"status: (\w+)", done.stdout)
    # Mỗi bản ghi là một dòng: tên, TTL, lớp, loại, dữ liệu
    records = [line.split(None, 4)[4] for line in done.stdout.splitlines() if line and not line.startswith(";")]
    return (status[1], records) if status else None
