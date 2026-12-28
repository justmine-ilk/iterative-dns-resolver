"""Đóng gói và phân tích DNS message (RFC 1035 mục 4).

Tên miền trong chương trình là chuỗi chữ thường, không có dấu chấm cuối.
Root là chuỗi rỗng "".
"""

import ipaddress
import re
import struct
from dataclasses import dataclass, field
from typing import NamedTuple

A, NS, CNAME, SOA, MX, AAAA, OPT = 1, 2, 5, 6, 15, 28, 41
IN = 1
TYPE_NAMES = {A: "A", NS: "NS", CNAME: "CNAME", SOA: "SOA", MX: "MX", AAAA: "AAAA", OPT: "OPT"}

QUERY_TYPES = {TYPE_NAMES[t]: t for t in (A, AAAA, NS, CNAME, MX, SOA)}  # các loại hỏi được

NOERROR, FORMERR, SERVFAIL, NXDOMAIN, NOTIMP, BADVERS = 0, 1, 2, 3, 4, 16

MAX_LABEL = 63
MAX_NAME = 255  # tính cả byte độ dài và byte 0 kết thúc


class DNSFormatError(ValueError):
    """Message hoặc tên miền sai định dạng."""


class Question(NamedTuple):
    name: str
    type: int
    cls: int


class MXData(NamedTuple):
    preference: int
    exchange: str


class SOAData(NamedTuple):
    mname: str
    rname: str
    serial: int
    refresh: int
    retry: int
    expire: int
    minimum: int


@dataclass(frozen=True)
class RR:
    """Một resource record.

    Kiểu của data: A/AAAA là chuỗi IP, NS/CNAME là tên miền, MX là MXData,
    SOA là SOAData, loại khác là bytes thô.
    """

    name: str
    type: int
    cls: int
    ttl: int
    data: object


@dataclass
class Message:
    id: int
    flags: int
    question: list = field(default_factory=list)
    answer: list = field(default_factory=list)
    authority: list = field(default_factory=list)
    additional: list = field(default_factory=list)

    # Vị trí các cờ: QR(15) Opcode(14-11) AA(10) TC(9) RD(8) RA(7) Z(6-4) RCODE(3-0)
    @property
    def qr(self):
        return bool(self.flags & 0x8000)

    @property
    def aa(self):
        return bool(self.flags & 0x0400)

    @property
    def tc(self):
        return bool(self.flags & 0x0200)

    @property
    def rd(self):
        return bool(self.flags & 0x0100)

    @property
    def ra(self):
        return bool(self.flags & 0x0080)

    @property
    def rcode(self):
        return self.flags & 0x000F


# ---------------------------------------------------------------- tên miền

# Một ký tự trong tên: "\046" (mã thập phân), "\." (ký tự thoát) hoặc ký tự thường.
_CHAR = re.compile(r"\\(\d{3})|\\(\D)|([^\\])", re.DOTALL)
_LABEL = re.compile(r"(?:\\.|[^\\.])+", re.DOTALL)


def encode_name(name):
    """'hust.edu.vn' -> b'\\x04hust\\x03edu\\x02vn\\x00'"""
    if name in ("", "."):
        return b"\x00"

    labels = [bytearray()]
    pos = 0
    while pos < len(name):
        match = _CHAR.match(name, pos)
        if not match:
            raise DNSFormatError(f"invalid escape in name {name!r}")
        pos = match.end()
        decimal, escaped, plain = match.groups()
        if plain == ".":
            labels.append(bytearray())
            continue
        code = int(decimal) if decimal else ord(escaped or plain)
        if code > 255 or (not decimal and code > 127):
            raise DNSFormatError(f"name {name!r} has non-ASCII characters, use its xn-- form")
        labels[-1].append(code)

    if not labels[-1]:  # dấu chấm cuối, ví dụ "hust.edu.vn."
        labels.pop()

    wire = bytearray()
    for label in labels:
        if not label:
            raise DNSFormatError(f"name {name!r} has an empty label")
        if len(label) > MAX_LABEL:
            raise DNSFormatError(f"label is {len(label)} bytes long, the maximum is {MAX_LABEL}")
        wire.append(len(label))
        wire += label
    wire.append(0)
    if len(wire) > MAX_NAME:
        raise DNSFormatError(f"name is {len(wire)} bytes long, the maximum is {MAX_NAME}")
    return bytes(wire)


def normalize(name):
    """Đổi tên về dạng dùng trong chương trình: chữ thường, không có dấu chấm cuối."""
    return decode_name(encode_name(name), 0)[0]


def clean_name(text):
    """Lấy tên miền từ thứ người dùng gõ hoặc dán: 'https://Tiki.vn/abc?x=1' -> 'tiki.vn', 'bánhmì.vn' -> 'xn--...'."""
    name = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text.strip(), flags=re.IGNORECASE)
    name = re.split(r"[/?#]", name)[0].rpartition("@")[2]
    name = re.sub(r":\d*$", "", name)
    if "ß" in name or "ς" in name:  # Python đổi hai chữ này khác với trình duyệt, ra một tên miền khác
        raise DNSFormatError(f"'{name}' has a letter this tool does not support, type its xn-- form")
    if not name.isascii():
        try:
            name = name.encode("idna").decode()
        except UnicodeError:
            raise DNSFormatError(f"'{name}' is not a valid domain name") from None
    try:
        ipaddress.ip_address(name.strip("[]"))
    except ValueError:
        return normalize(name)
    raise DNSFormatError(f"{name} is an IP address, not a domain name, so DNS is not needed")


def is_subdomain(name, zone):
    """name có bằng zone hoặc nằm dưới zone không. Mọi tên đều nằm dưới root ("")."""
    # So từng label: "evilvn" không nằm dưới "vn". Dấu chấm bị thoát "\." không ngăn cách label.
    labels, zone_labels = _LABEL.findall(name), _LABEL.findall(zone)
    return not zone_labels or labels[-len(zone_labels):] == zone_labels


def parent(name):
    """'hust.edu.vn' -> 'edu.vn' -> 'vn' -> ''"""
    return ".".join(_LABEL.findall(name)[1:])


def _label_to_text(label):
    """Đổi label sang chữ thường, thoát dấu chấm, dấu \\ và byte không in được."""
    text = ""
    for byte in label.lower():
        if byte in b".\\":
            text += "\\" + chr(byte)
        elif 33 <= byte <= 126:
            text += chr(byte)
        else:
            text += f"\\{byte:03d}"
    return text


def decode_name(buf, offset):
    """Đọc tên tại offset. Trả về (tên, vị trí ngay sau tên trong message)."""
    labels = []
    wire_length = 1  # byte 0 kết thúc
    end = None  # vị trí đọc tiếp, chốt ở con trỏ đầu tiên
    limit = offset  # con trỏ phải trỏ về trước vị trí này
    jumps = 0

    while True:
        length = _byte(buf, offset)
        kind = length & 0xC0

        if kind == 0xC0:  # con trỏ nén: 2 bit 11 + 14 bit vị trí
            target = (length & 0x3F) << 8 | _byte(buf, offset + 1)
            if end is None:
                end = offset + 2
            # Mỗi lần nhảy phải lùi thêm nên không lặp vô hạn. Một tên có nhiều nhất 127 label,
            # nên nhảy nhiều hơn thế chỉ để làm tốn CPU.
            jumps += 1
            if jumps > 127:
                raise DNSFormatError("too many compression pointers in one name")
            if target >= limit:
                raise DNSFormatError(f"compression pointer at byte {offset} does not point backwards")
            offset = limit = target
        elif kind != 0:
            raise DNSFormatError(f"invalid length byte 0x{length:02x} at byte {offset}")
        elif length == 0:
            return ".".join(labels), end if end is not None else offset + 1
        else:
            wire_length += 1 + length
            if wire_length > MAX_NAME:
                raise DNSFormatError(f"name is longer than {MAX_NAME} bytes")
            labels.append(_label_to_text(_slice(buf, offset + 1, length)))
            offset += 1 + length


# ---------------------------------------------------------------- đọc có kiểm tra biên


def _byte(buf, offset):
    if offset >= len(buf):
        raise DNSFormatError(f"message ends early at byte {offset}")
    return buf[offset]


def _slice(buf, offset, length):
    if offset + length > len(buf):
        raise DNSFormatError(f"message ends early: {length} bytes needed from byte {offset}")
    return buf[offset : offset + length]


def _unpack(fmt, buf, offset):
    return struct.unpack(fmt, _slice(buf, offset, struct.calcsize(fmt)))


# ---------------------------------------------------------------- tạo truy vấn


def build_query(name, qtype, qid, edns_size=1232):
    """Tạo truy vấn iterative (RD=0). edns_size=None để không gửi EDNS."""
    flags = 0  # QR=0, opcode=0, RD=0
    arcount = 0 if edns_size is None else 1
    header = struct.pack("!6H", qid, flags, 1, 0, 0, arcount)
    question = encode_name(name) + struct.pack("!2H", qtype, IN)
    if edns_size is None:
        return header + question
    # OPT (RFC 6891): tên root, trường class là cỡ gói UDP nhận được, TTL là cờ, RDLENGTH=0
    opt = b"\x00" + struct.pack("!HHIH", OPT, edns_size, 0, 0)
    return header + question + opt


# ---------------------------------------------------------------- tạo gói trả lời (cho server.py)


def build_response(query, rcode, answers=(), max_size=512):
    """Gói trả lời cho query. Dài quá max_size thì bỏ answers và đặt TC=1."""
    # QR=1, chép lại opcode và RD của client, RA=1
    flags = 0x8000 | query.flags & 0x7900 | 0x0080 | rcode & 0xF
    question = b"".join(encode_name(q.name) + struct.pack("!2H", q.type, q.cls) for q in query.question)
    records = b"".join(map(_encode_rr, answers))
    # Client có gửi OPT thì gói trả lời cũng phải có OPT (RFC 6891 mục 6.1.1)
    has_edns = any(rr.type == OPT for rr in query.additional)
    # RCODE từ 16 trở lên không vừa 4 bit của header: 8 bit cao nằm ở byte đầu trường TTL của OPT.
    opt = b"\x00" + struct.pack("!HHIH", OPT, 1232, rcode >> 4 << 24, 0) if has_edns else b""

    def assemble(flags, count, records):
        header = struct.pack("!6H", query.id, flags, len(query.question), count, 0, has_edns)
        return header + question + records + opt

    packet = assemble(flags, len(answers), records)
    return packet if len(packet) <= max_size else assemble(flags | 0x0200, 0, b"")


def _encode_rr(rr):
    if rr.type in (A, AAAA):
        rdata = ipaddress.ip_address(rr.data).packed
    elif rr.type in (NS, CNAME):
        rdata = encode_name(rr.data)
    elif rr.type == MX:
        rdata = struct.pack("!H", rr.data.preference) + encode_name(rr.data.exchange)
    elif rr.type == SOA:
        rdata = encode_name(rr.data.mname) + encode_name(rr.data.rname) + struct.pack("!5I", *rr.data[2:])
    else:
        rdata = rr.data
    return encode_name(rr.name) + struct.pack("!HHIH", rr.type, rr.cls, rr.ttl, len(rdata)) + rdata


# ---------------------------------------------------------------- phân tích message


def parse(buf):
    """Phân tích message. Gói hỏng thì ném DNSFormatError, không ném lỗi khác."""
    qid, flags, qdcount, ancount, nscount, arcount = _unpack("!6H", buf, 0)
    msg = Message(qid, flags)
    offset = 12

    for _ in range(qdcount):
        name, offset = decode_name(buf, offset)
        qtype, qclass = _unpack("!2H", buf, offset)
        offset += 4
        msg.question.append(Question(name, qtype, qclass))

    sections = ((msg.answer, ancount), (msg.authority, nscount), (msg.additional, arcount))
    try:
        for section, count in sections:
            for _ in range(count):
                rr, offset = _parse_rr(buf, offset)
                section.append(rr)
    except DNSFormatError:
        # TC=1 thì gói có thể bị cắt giữa một bản ghi. Giữ phần đã đọc được,
        # vì transport sẽ bỏ gói này và hỏi lại qua TCP.
        if not msg.tc:
            raise
    return msg


def _parse_rr(buf, offset):
    name, offset = decode_name(buf, offset)
    rtype, cls, ttl, rdlength = _unpack("!HHIH", buf, offset)
    offset += 10
    _slice(buf, offset, rdlength)  # RDATA phải nằm trọn trong message
    if rtype != OPT and ttl & 0x80000000:
        ttl = 0  # RFC 2181 mục 8: bit cao nhất bằng 1 thì coi TTL là 0
    data = _parse_rdata(buf, offset, rdlength, rtype, cls)
    return RR(name, rtype, cls, ttl, data), offset + rdlength


def _parse_rdata(buf, offset, rdlength, rtype, cls):
    raw = buf[offset : offset + rdlength]
    if cls != IN:  # gồm cả OPT, vì trường class của nó là cỡ gói
        return bytes(raw)

    if rtype in (A, AAAA):
        expected = 4 if rtype == A else 16
        if rdlength != expected:
            raise DNSFormatError(f"{TYPE_NAMES[rtype]} is {rdlength} bytes long, expected {expected}")
        address = ipaddress.IPv4Address if rtype == A else ipaddress.IPv6Address
        return str(address(bytes(raw)))

    # Tên trong RDATA có thể nén, nên phải giải mã trên cả message thay vì chỉ raw.
    if rtype in (NS, CNAME):
        data, end = decode_name(buf, offset)
    elif rtype == MX:
        (preference,) = _unpack("!H", buf, offset)
        exchange, end = decode_name(buf, offset + 2)
        data = MXData(preference, exchange)
    elif rtype == SOA:
        mname, end = decode_name(buf, offset)
        rname, end = decode_name(buf, end)
        data = SOAData(mname, rname, *_unpack("!5I", buf, end))
        end += 20
    else:
        return bytes(raw)

    if end != offset + rdlength:
        raise DNSFormatError(f"RDATA of {TYPE_NAMES[rtype]} does not match RDLENGTH")
    return data
