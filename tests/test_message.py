import json
import random
import struct
from pathlib import Path

import pytest

from resolver.message import (
    A, AAAA, CNAME, IN, MX, NS, OPT, SOA,
    DNSFormatError, build_query, decode_name, encode_name, is_subdomain, normalize, parse,
)

GOLDEN = Path(__file__).parent / "golden"
EXPECTED = json.loads((GOLDEN / "expected.json").read_text("utf-8"))["packets"]


def golden(case):
    return (GOLDEN / f"{case}.bin").read_bytes()


def response(*records, flags=0x8400, ancount=None):
    """Gói trả lời tự ghép, các bản ghi nằm trong section answer."""
    count = len(records) if ancount is None else ancount
    return struct.pack("!6H", 1, flags, 0, count, 0, 0) + b"".join(records)


def record(rtype, rdata, *, ttl=60, cls=IN, rdlength=None):
    length = len(rdata) if rdlength is None else rdlength
    return b"\x01x\x00" + struct.pack("!HHIH", rtype, cls, ttl, length) + rdata


# ---------------------------------------------------------------- tên miền


def test_encode_name():
    assert encode_name("hust.edu.vn") == b"\x04hust\x03edu\x02vn\x00"
    assert encode_name("hust.edu.vn.") == encode_name("hust.edu.vn")
    assert encode_name("") == encode_name(".") == b"\x00"


def test_length_limits():
    assert len(encode_name("a" * 63)) == 65
    with pytest.raises(DNSFormatError):
        encode_name("a" * 64)

    longest = ".".join(["a" * 63] * 3 + ["a" * 61])
    wire = encode_name(longest)
    assert len(wire) == 255
    assert decode_name(wire, 0) == (longest, 255)
    with pytest.raises(DNSFormatError):
        encode_name(longest + "a")
    too_long = (b"\x3f" + b"a" * 63) * 3 + b"\x3e" + b"a" * 62 + b"\x00"
    assert len(too_long) == 256
    with pytest.raises(DNSFormatError):
        decode_name(too_long, 0)


@pytest.mark.parametrize("name", ["a..b", ".a", "đhbk.vn", "a\\"])
def test_encode_rejects_bad_names(name):
    with pytest.raises(DNSFormatError):
        encode_name(name)


def test_decode_lowercases():
    assert decode_name(b"\x04HuSt\x02VN\x00", 0) == ("hust.vn", 9)


def test_special_bytes_round_trip():
    wire = b"\x05a.b\\c\x03\x00\xff \x00"
    name, _ = decode_name(wire, 0)
    assert name == "a\\.b\\\\c.\\000\\255\\032"
    assert encode_name(name) == wire


def test_long_pointer_chains_are_refused():
    chain = b"\x00\x00" + b"".join(bytes([0xC0 | i * 2 >> 8, i * 2 & 255]) for i in range(200))
    assert decode_name(chain, 2 * 127) == ("", 2 * 127 + 2)
    with pytest.raises(DNSFormatError, match="too many compression pointers"):
        decode_name(chain, 2 * 128)


def test_compression_pointer():
    buf = b"\x03edu\x02vn\x00" + b"\x04hust\xc0\x00" + b"\x03www\xc0\x08" + b"\xff"
    assert decode_name(buf, 8) == ("hust.edu.vn", 15)  # đọc tiếp ngay sau con trỏ
    assert decode_name(buf, 15) == ("www.hust.edu.vn", 21)  # con trỏ nối con trỏ


@pytest.mark.parametrize("buf, offset", [
    (b"\xc0\x00", 0),              # trỏ vào chính nó
    (b"\x01a\xc0\x00", 0),         # quay về đầu tên đang đọc
    (b"\xc0\x02\xc0\x00", 0),      # trỏ về phía sau
    (b"\xc0\x02\xc0\x00", 2),      # hai con trỏ trỏ vào nhau
    (b"\xc0\x00\xc0\x00", 2),      # con trỏ hợp lệ dẫn tới con trỏ tự trỏ
    (b"\x40a\x00", 0),             # 2 bit đầu là 01
    (b"\x80a\x00", 0),             # 2 bit đầu là 10
    (b"\x05ab", 0),                # label bị cụt
    (b"\x01a", 0),                 # thiếu byte 0 kết thúc
    (b"\xc0", 0),                  # con trỏ bị cụt
])
def test_decode_rejects_bad_names(buf, offset):
    with pytest.raises(DNSFormatError):
        decode_name(buf, offset)


def test_normalize():
    assert normalize("HUST.edu.VN.") == "hust.edu.vn"
    assert normalize(".") == ""


@pytest.mark.parametrize("name, zone, expected", [
    ("hust.edu.vn", "vn", True),
    ("hust.edu.vn", "hust.edu.vn", True),
    ("hust.edu.vn", "", True),
    ("", "", True),
    ("", "vn", False),
    ("vn", "edu.vn", False),
    ("evilvn", "vn", False),
    ("evil\\.vn", "vn", False),       # một label duy nhất có chứa dấu chấm
    ("a\\\\.vn", "vn", True),          # label kết thúc bằng dấu \\
])
def test_is_subdomain(name, zone, expected):
    assert is_subdomain(name, zone) is expected


# ---------------------------------------------------------------- truy vấn


def test_build_query_bytes():
    header = bytes.fromhex("1234 0000 0001 0000 0000")
    question = b"\x04hust\x03edu\x02vn\x00\x00\x01\x00\x01"
    opt = bytes.fromhex("00 0029 04d0 00000000 0000")
    assert build_query("hust.edu.vn", A, 0x1234, None) == header + b"\x00\x00" + question
    assert build_query("hust.edu.vn", A, 0x1234) == header + b"\x00\x01" + question + opt


def test_build_query_parses_back():
    msg = parse(build_query("hust.edu.vn", MX, 7))
    assert (msg.id, msg.qr, msg.rd) == (7, False, False)
    assert msg.question == [("hust.edu.vn", MX, IN)]
    assert (msg.additional[0].type, msg.additional[0].cls) == (OPT, 1232)


# ---------------------------------------------------------------- gói thật, đối chiếu với tshark


@pytest.mark.parametrize("case", EXPECTED)
def test_golden_matches_tshark(case):
    msg = parse(golden(case))
    want = EXPECTED[case]["tshark"]
    records = msg.answer + msg.authority + msg.additional

    def data(rtype):
        return [rr.data for rr in records if rr.type == rtype]

    assert [f"0x{msg.id:04x}"] == want["dns.id"]
    assert [f"0x{msg.flags:04x}"] == want["dns.flags"]
    assert [q.name for q in msg.question] == want["dns.qry.name"]
    assert [str(q.type) for q in msg.question] == want["dns.qry.type"]
    assert [str(len(msg.answer))] == want["dns.count.answers"]
    assert [str(len(msg.authority))] == want["dns.count.auth_rr"]
    assert [str(len(msg.additional))] == want["dns.count.add_rr"]

    assert [rr.name or "<Root>" for rr in records] == want["dns.resp.name"]
    assert [str(rr.type) for rr in records] == want["dns.resp.type"]
    # tshark không coi trường TTL của OPT là TTL
    assert [str(rr.ttl) for rr in records if rr.type != OPT] == want["dns.resp.ttl"]

    assert data(A) == want["dns.a"]
    assert data(AAAA) == want["dns.aaaa"]
    assert data(NS) == want["dns.ns"]
    assert data(CNAME) == want["dns.cname"]
    assert [str(mx.preference) for mx in data(MX)] == want["dns.mx.preference"]
    assert [mx.exchange for mx in data(MX)] == want["dns.mx.mail_exchange"]
    soa_fields = ["mname", "rname", "serial_number", "refresh_interval",
                  "retry_interval", "expire_limit", "minimum_ttl"]
    for i, name in enumerate(soa_fields):
        assert [str(soa[i]) for soa in data(SOA)] == want[f"dns.soa.{name}"]


def test_flags_of_real_packets():
    assert parse(golden("root_truncated")).tc
    assert not parse(golden("root_referral")).aa
    assert parse(golden("hust_a")).aa
    assert parse(golden("com_nxdomain")).rcode == 3
    nodata = parse(golden("hust_aaaa_nodata"))
    assert (nodata.rcode, nodata.answer) == (0, [])


# ---------------------------------------------------------------- gói bất thường


def test_unknown_type_keeps_raw_bytes_and_continues():
    msg = parse(response(record(999, b"\xc0\xff\x01"), record(A, b"\x01\x02\x03\x04")))
    assert [rr.data for rr in msg.answer] == [b"\xc0\xff\x01", "1.2.3.4"]


def test_ttl_with_high_bit_is_zero():
    assert parse(response(record(A, b"\0\0\0\0", ttl=0x80000001))).answer[0].ttl == 0


@pytest.mark.parametrize("rr", [
    record(A, b"\x01\x02\x03"),                    # A không đủ 4 byte
    record(AAAA, b"\x00" * 4),                     # AAAA không đủ 16 byte
    record(NS, b"\x01a\x00\x00"),                  # thừa byte sau tên
    record(MX, b"\x00"),                           # MX cụt
    record(SOA, b"\x00\x00" + b"\x00" * 19),       # SOA thiếu 1 byte
    record(A, b"\x01\x02\x03\x04", rdlength=40),   # RDLENGTH vượt message
])
def test_bad_rdata_is_rejected(rr):
    with pytest.raises(DNSFormatError):
        parse(response(rr))


def test_count_larger_than_content():
    rr = record(A, b"\x01\x02\x03\x04")
    with pytest.raises(DNSFormatError):
        parse(response(rr, ancount=2))
    # TC=1 thì giữ lại phần đọc được
    msg = parse(response(rr, ancount=2, flags=0x8600))
    assert [r.data for r in msg.answer] == ["1.2.3.4"]


@pytest.mark.parametrize("case", [c for c in EXPECTED if c != "root_truncated"])
def test_every_cut_packet_is_rejected(case):
    packet = golden(case)
    for size in range(len(packet)):
        with pytest.raises(DNSFormatError):
            parse(packet[:size])


def test_garbage_only_raises_format_error():
    """Byte ngẫu nhiên và gói thật bị sửa: chỉ được đọc xong hoặc ném DNSFormatError."""
    rng = random.Random(2026)
    packets = [golden(case) for case in EXPECTED]
    outcomes = {"ok": 0, "error": 0}
    for i in range(20_000):
        if i % 2:
            buf = rng.randbytes(rng.randrange(600))
        else:
            buf = bytearray(rng.choice(packets))
            for _ in range(rng.randint(1, 8)):
                buf[rng.randrange(len(buf))] = rng.randrange(256)
            buf = bytes(buf)
        try:
            parse(buf)
            outcomes["ok"] += 1
        except DNSFormatError:
            outcomes["error"] += 1
    assert min(outcomes.values()) > 0
