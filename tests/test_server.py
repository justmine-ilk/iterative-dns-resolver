"""Test server.handle(): gói vào, gói ra, không cần mạng."""

import socket
import struct
import threading

import pytest

from resolver.iterative import Result
from resolver.message import (
    A, AAAA, CNAME, IN, MX, NS, OPT, SOA, MXData, RR, SOAData, build_query, parse,
)
from resolver.server import handle, serve

RECORDS = [
    RR("x.vn", CNAME, IN, 5, "y.vn"),
    RR("y.vn", A, IN, 6, "1.2.3.4"),
    RR("y.vn", AAAA, IN, 7, "2001:db8::1"),
    RR("y.vn", NS, IN, 8, "ns.vn"),
    RR("y.vn", MX, IN, 9, MXData(10, "mail.vn")),
    RR("y.vn", SOA, IN, 10, SOAData("m.vn", "r.vn", 1, 2, 3, 4, 5)),
]


class FakeResolver:
    def __init__(self, status="NOERROR", chain=(), answers=()):
        self.result = Result(status, list(answers), list(chain), [], 0)
        self.asked = []

    def resolve(self, name, qtype):
        self.asked.append((name, qtype))
        return self.result


def test_all_record_types_survive_the_round_trip():
    resolver = FakeResolver(chain=RECORDS[:1], answers=RECORDS[1:])
    reply = parse(handle(build_query("X.vn", A, 77), resolver))
    assert resolver.asked == [("x.vn", A)]
    assert (reply.id, reply.qr, reply.ra, reply.aa, reply.rcode) == (77, True, True, False, 0)
    assert reply.question == [("x.vn", A, IN)]
    assert reply.answer == RECORDS
    assert [rr.type for rr in reply.additional] == [OPT]


@pytest.mark.parametrize("status, rcode", [("NODATA", 0), ("NXDOMAIN", 3), ("SERVFAIL", 2)])
def test_rcodes(status, rcode):
    reply = parse(handle(build_query("x.vn", A, 1), FakeResolver(status)))
    assert (reply.rcode, reply.answer) == (rcode, [])


@pytest.mark.parametrize("edns_size, tc", [(None, True), (1232, False)])
def test_long_answer_is_truncated_without_edns(edns_size, tc):
    many = [RR("x.vn", A, IN, 1, f"10.0.0.{i}") for i in range(40)]
    packet = handle(build_query("x.vn", A, 1, edns_size), FakeResolver(answers=many))
    reply = parse(packet)
    assert (reply.tc, len(reply.answer)) == (tc, 0 if tc else 40)
    assert len(packet) <= (edns_size or 512)


@pytest.mark.parametrize("packet, rcode", [
    (build_query("x.vn", 16, 1), 4),                                   # loại không hỗ trợ
    (build_query("x.vn", A, 1, None)[:-1] + b"\x03", 4),               # class khác IN
    (struct.pack("!6H", 1, 0x2000, 0, 0, 0, 0), 4),                    # opcode NOTIFY
    (struct.pack("!6H", 1, 0, 0, 0, 0, 0), 1),                         # không có câu hỏi
])
def test_unsupported_queries(packet, rcode):
    resolver = FakeResolver()
    assert parse(handle(packet, resolver)).rcode == rcode
    assert resolver.asked == []


def test_unexpected_error_becomes_servfail(capsys):
    class Broken:
        def resolve(self, name, qtype):
            raise TypeError("lỗi lạ")

    assert parse(handle(build_query("x.vn", A, 1), Broken())).rcode == 2
    assert "lỗi lạ" in capsys.readouterr().err


def test_garbage_and_responses_are_ignored():
    assert handle(b"rac", FakeResolver()) is None
    assert handle(struct.pack("!6H", 1, 0x8000, 0, 0, 0, 0), FakeResolver()) is None


def test_server_survives_a_huge_packet():
    class Stoppable(FakeResolver):
        def resolve(self, name, qtype):
            if name == "stop":
                raise KeyboardInterrupt  # như khi nhấn Ctrl+C
            return super().resolve(name, qtype)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:  # tìm một cổng trống
        probe.bind(("127.0.0.1", 0))
        address = probe.getsockname()
    thread = threading.Thread(target=serve, args=(Stoppable(answers=RECORDS[1:2]), address[1]), daemon=True)
    thread.start()

    reply = None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(0.3)
        for _ in range(10):  # chờ tới khi server mở xong cổng
            client.sendto(b"x" * 9000, address)
            client.sendto(build_query("y.vn", A, 5), address)
            try:
                reply = parse(client.recv(4096))
                break
            except (TimeoutError, ConnectionResetError):
                continue
        client.sendto(build_query("stop", A, 6), address)
    thread.join(timeout=3)
    assert reply is not None and reply.answer == RECORDS[1:2]
    assert not thread.is_alive()


def with_opts(*ttls):
    """Truy vấn có một bản ghi OPT cho mỗi giá trị TTL (byte thứ hai của TTL là version của EDNS)."""
    query = bytearray(build_query("x.vn", A, 1, None))
    query[11] = len(ttls)
    return bytes(query) + b"".join(b"\0" + struct.pack("!HHIH", OPT, 1232, ttl, 0) for ttl in ttls)


def test_unknown_edns_version_gets_badvers():
    """RFC 6891 mục 6.1.3. BADVERS=16: 4 bit thấp nằm ở header, 8 bit cao nằm ở byte đầu TTL của OPT."""
    resolver = FakeResolver()
    reply = parse(handle(with_opts(1 << 16), resolver))
    assert (reply.rcode, [rr.ttl for rr in reply.additional], resolver.asked) == (0, [1 << 24], [])


def test_two_opt_records_are_a_format_error():
    """RFC 6891 mục 6.1.1."""
    assert parse(handle(with_opts(0, 0), FakeResolver())).rcode == 1
