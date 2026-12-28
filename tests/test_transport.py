"""Test transport với server giả chạy trên 127.0.0.1, không cần Internet."""

import socket
import struct
import threading
import time
from contextlib import contextmanager

import pytest

from resolver.message import A, AAAA, IN, OPT, DNSFormatError, encode_name, parse
from resolver.transport import QueryTimeout, ServerError, exchange

NAME = "hust.edu.vn"


def reply_to(query, *, qid=None, name=NAME, qtype=A, cls=IN, flags=0x8400, question=True, ip="1.2.3.4"):
    """Gói trả lời đúng cho query, trừ những phần bị cố tình sửa."""
    qid = parse(query).id if qid is None else qid
    question = encode_name(name) + struct.pack("!2H", qtype, cls) if question else b""
    record = encode_name(NAME) + struct.pack("!HHIH", A, IN, 60, 4) + socket.inet_aton(ip) if ip else b""
    return struct.pack("!6H", qid, flags, bool(question), bool(ip), 0, 0) + question + record


def framed(message):
    return struct.pack("!H", len(message)) + message


@contextmanager
def fake_server(udp=None, tcp=None):
    """udp(query) và tcp(query) trả về các gói/đoạn byte cần gửi. Trả về (cổng, các truy vấn đã nhận)."""
    received = []
    # UDP và TCP phải chung số cổng.
    while True:
        listener = socket.create_server(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        datagram = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            datagram.bind(("127.0.0.1", port))
            break
        except OSError:
            listener.close()
            datagram.close()

    def serve_udp():
        while True:
            try:
                query, client = datagram.recvfrom(4096)
                received.append(("udp", query))
                for packet in udp(query) if udp else ():
                    datagram.sendto(packet, client)
            except OSError:
                return

    def serve_tcp():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn, conn.makefile("rb") as stream:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                try:
                    query = stream.read(struct.unpack("!H", stream.read(2))[0])
                    received.append(("tcp", query))
                    for chunk in tcp(query) if tcp else ():
                        conn.sendall(chunk)
                except OSError:
                    pass

    for target in (serve_udp, serve_tcp):
        threading.Thread(target=target, daemon=True).start()
    try:
        yield port, received
    finally:
        datagram.close()
        listener.close()


def ask(port, **options):
    return exchange(NAME, A, "127.0.0.1", port=port, **{"timeout": 1.0, **options})


def ips(reply):
    return [rr.data for rr in reply.message.answer]


# ---------------------------------------------------------------- UDP


def test_udp_reply():
    with fake_server(udp=lambda q: [reply_to(q)]) as (port, received):
        reply = ask(port)
    assert (ips(reply), reply.proto, reply.server, reply.earlier) == (["1.2.3.4"], "udp", "127.0.0.1", [])
    assert reply.size == len(reply_to(received[0][1]))
    query = parse(received[0][1])
    assert not query.rd
    assert [(rr.type, rr.cls) for rr in query.additional] == [(OPT, 1232)]


def test_mismatched_packets_are_ignored():
    def udp(q):
        bad = {"ip": "6.6.6.6"}
        yield reply_to(q, qid=parse(q).id ^ 1, **bad)
        yield reply_to(q, name="evil.vn", **bad)
        yield reply_to(q, qtype=AAAA, **bad)
        yield reply_to(q, cls=3, **bad)
        yield reply_to(q, flags=0x0400, **bad)  # QR=0
        yield reply_to(q, question=False, **bad)
        yield b"rac"
        yield reply_to(q)

    with fake_server(udp=udp) as (port, received):
        assert ips(ask(port)) == ["1.2.3.4"]
    assert len(received) == 1


def test_name_case_does_not_matter():
    with fake_server(udp=lambda q: [reply_to(q, name="HUST.edu.VN")]) as (port, _):
        assert ips(exchange("Hust.Edu.vn.", A, "127.0.0.1", port=port, timeout=1)) == ["1.2.3.4"]


def test_junk_does_not_extend_the_deadline():
    def udp(q):
        for _ in range(30):
            yield reply_to(q, qid=parse(q).id ^ 1)
            time.sleep(0.05)

    with fake_server(udp=udp) as (port, _):
        start = time.perf_counter()
        with pytest.raises(QueryTimeout):
            ask(port, timeout=0.3)
        assert 0.25 < time.perf_counter() - start < 1


def test_query_ids_change():
    with fake_server(udp=lambda q: [reply_to(q)]) as (port, received):
        for _ in range(20):
            ask(port)
    assert len({parse(q).id for _, q in received}) > 15


def test_closed_port_is_a_server_error():
    with fake_server() as (port, _):
        pass
    with pytest.raises(ServerError):
        ask(port, timeout=0.5)


# ---------------------------------------------------------------- chuyển sang TCP


def truncated(q):
    return [reply_to(q, flags=0x8600, ip=None)]


def test_tc_switches_to_tcp_and_reads_byte_by_byte():
    def tcp(q):
        return (bytes([b]) for b in framed(reply_to(q)))

    with fake_server(udp=truncated, tcp=tcp) as (port, received):
        reply = ask(port)
    assert (ips(reply), reply.proto) == (["1.2.3.4"], "tcp")
    assert [proto for proto, _ in received] == ["udp", "tcp"]
    assert [(r.proto, r.message.tc) for r in reply.earlier] == [("udp", True)]


@pytest.mark.parametrize("tcp", [
    lambda q: [framed(reply_to(q))[:20]],                       # đóng kết nối giữa chừng
    lambda q: [],                                               # đóng ngay
    lambda q: [framed(b"rac")],                                 # gói hỏng
    lambda q: [framed(reply_to(q, qid=parse(q).id ^ 1))],       # sai ID
    lambda q: [framed(reply_to(q, flags=0x8600))],              # vẫn TC=1
])
def test_bad_tcp_reply_is_a_server_error(tcp):
    with fake_server(udp=truncated, tcp=tcp) as (port, _):
        with pytest.raises(ServerError) as info:
            ask(port)
    assert not isinstance(info.value, QueryTimeout)
    assert [r.proto for r in info.value.earlier] == ["udp"]


def test_slow_tcp_stops_at_the_deadline():
    def tcp(q):
        for byte in framed(reply_to(q)):
            yield bytes([byte])
            time.sleep(0.05)

    with fake_server(udp=truncated, tcp=tcp) as (port, _):
        start = time.perf_counter()
        with pytest.raises(QueryTimeout):
            ask(port, timeout=0.3)
        assert time.perf_counter() - start < 1


# ---------------------------------------------------------------- EDNS


@pytest.mark.parametrize("has_question", [True, False])
def test_formerr_retries_without_edns(has_question):
    def udp(q):
        if parse(q).additional:
            return [reply_to(q, flags=0x8001, question=has_question, ip=None)]
        return [reply_to(q)]

    with fake_server(udp=udp) as (port, received):
        reply = ask(port)
    assert ips(reply) == ["1.2.3.4"]
    assert [len(parse(q).additional) for _, q in received] == [1, 0]
    assert [r.message.rcode for r in reply.earlier] == [1]


def test_formerr_without_edns_is_returned():
    with fake_server(udp=lambda q: [reply_to(q, flags=0x8001, ip=None)]) as (port, received):
        assert ask(port, edns_size=None).message.rcode == 1
    assert len(received) == 1


# ---------------------------------------------------------------- đầu vào sai


@pytest.mark.parametrize("server", ["localhost", b"a.vn"])
def test_server_must_be_an_ip_address(server):
    with pytest.raises(ValueError):
        exchange(NAME, A, server)


def test_bad_name_is_not_a_server_error():
    with pytest.raises(DNSFormatError):
        exchange("a..b", A, "127.0.0.1")
