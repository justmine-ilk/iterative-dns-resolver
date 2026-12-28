"""Hỏi server DNS thật, lưu gói trả lời vào tests/golden/ kèm kết quả đọc bằng tshark.

expected.json do tshark sinh ra, không phải do resolver/message.py. Nhờ vậy test
đối chiếu parser của mình với một chương trình độc lập.

Chạy trên Windows, từ thư mục gốc của project:
    python -m tools.make_golden            # hỏi lại mạng rồi sinh expected.json
    python -m tools.make_golden --offline  # chỉ sinh lại expected.json từ các file .bin
"""

import json
import socket
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path

from resolver.message import A, AAAA, MX, build_query

GOLDEN = Path(__file__).parent.parent / "tests" / "golden"
WIRESHARK = Path(r"C:\Program Files\Wireshark")

# tên file: (server, tên hỏi, loại, cỡ EDNS)
CASES = {
    "root_truncated": ("193.0.14.129", "hust.edu.vn", A, None),
    "root_referral": ("193.0.14.129", "hust.edu.vn", A, 1232),
    "vn_referral": ("203.119.38.105", "hust.edu.vn", A, 1232),
    "hust_a": ("202.191.57.194", "hust.edu.vn", A, 1232),
    "hust_aaaa_nodata": ("202.191.57.194", "hust.edu.vn", AAAA, 1232),
    "hust_mx": ("202.191.57.194", "hust.edu.vn", MX, 1232),
    "net_glueless": ("192.55.83.30", "vnexpress.net", A, 1232),
    "wikipedia_cname": ("198.35.27.27", "www.wikipedia.org", A, 1232),
    "github_cname_a": ("205.251.193.165", "www.github.com", A, 1232),
    "com_nxdomain": ("192.55.83.30", "khong-ton-tai-xyz123.com", A, 1232),
}

FIELDS = """dns.id dns.flags dns.qry.name dns.qry.type
dns.count.answers dns.count.auth_rr dns.count.add_rr
dns.resp.name dns.resp.type dns.resp.ttl dns.a dns.aaaa dns.ns dns.cname
dns.mx.preference dns.mx.mail_exchange
dns.soa.mname dns.soa.rname dns.soa.serial_number dns.soa.refresh_interval
dns.soa.retry_interval dns.soa.expire_limit dns.soa.minimum_ttl""".split()


def capture():
    for i, (case, (server, name, qtype, edns_size)) in enumerate(CASES.items()):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(5)
            sock.connect((server, 53))
            sock.send(build_query(name, qtype, 0x1000 + i, edns_size))
            reply = sock.recv(4096)
        (GOLDEN / f"{case}.bin").write_bytes(reply)
        print(f"{case}: {len(reply)} bytes from {server}")


def read_with_tshark(packet):
    with tempfile.TemporaryDirectory() as tmp:
        hexdump, pcap = Path(tmp, "p.txt"), Path(tmp, "p.pcap")
        hexdump.write_text("0000 " + " ".join(f"{b:02x}" for b in packet) + "\n")
        subprocess.run(
            [WIRESHARK / "text2pcap.exe", "-q", "-u", "53,40000", hexdump, pcap],
            check=True, capture_output=True,
        )
        command = [WIRESHARK / "tshark.exe", "-r", pcap, "-T", "fields",
                   "-E", "separator=/t", "-E", "aggregator=|"]
        for name in FIELDS:
            command += ["-e", name]
        out = subprocess.run(command, check=True, capture_output=True, encoding="utf-8").stdout
    columns = out.rstrip("\r\n").split("\t")
    return {name: value.split("|") if value else [] for name, value in zip(FIELDS, columns, strict=True)}


def main():
    GOLDEN.mkdir(parents=True, exist_ok=True)
    offline = "--offline" in sys.argv
    if not offline:
        capture()

    path = GOLDEN / "expected.json"
    captured = json.loads(path.read_text("utf-8"))["captured"] if offline else str(date.today())
    packets = {}
    for case, (server, name, qtype, edns_size) in CASES.items():
        packets[case] = {
            "query": {"server": server, "name": name, "type": qtype, "edns_size": edns_size},
            "tshark": read_with_tshark((GOLDEN / f"{case}.bin").read_bytes()),
        }
    path.write_text(json.dumps({"captured": captured, "packets": packets}, indent=1), "utf-8")
    print(f"wrote {path}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
