"""Gửi một truy vấn tới một server và nhận gói trả lời, qua UDP hoặc TCP.

Module này chỉ thử một lượt với một server. Chọn server nào và có hỏi lại hay
không là việc của iterative.py.
"""

import ipaddress
import secrets
import socket
import struct
import time
from dataclasses import dataclass, field

from .message import FORMERR, DNSFormatError, Message, build_query, parse

PORT = 53


class ServerError(Exception):
    """Server này không trả lời được. Resolver nên thử server khác."""

    earlier = ()  # các Reply đã nhận trước khi lỗi


class QueryTimeout(ServerError):
    """Hết thời gian chờ."""


@dataclass
class Reply:
    message: Message
    server: str
    proto: str  # "udp" hoặc "tcp"
    size: int  # số byte của DNS message
    rtt_ms: float  # với TCP, gồm cả thời gian mở kết nối
    earlier: list = field(default_factory=list)  # các Reply bị bỏ vì TC=1 hoặc FORMERR


def exchange(name, qtype, server, *, edns_size=1232, timeout=2.0, port=PORT):
    """Hỏi server qua UDP, tự chuyển sang TCP nếu gói bị cắt.

    timeout tính bằng giây, áp dụng riêng cho từng lần hỏi.
    """
    # Bắt buộc là địa chỉ IP: nếu đưa tên miền vào connect(), hệ điều hành sẽ phân giải hộ.
    # Cần str() vì IPv4Address nhận cả 4 byte bất kỳ, ví dụ b"a.vn".
    ipaddress.IPv4Address(str(server))

    earlier = []
    try:
        reply = _ask("udp", name, qtype, server, port, edns_size, timeout)

        # Server cũ không hiểu EDNS sẽ báo FORMERR (RFC 6891 mục 7), hỏi lại không kèm EDNS.
        if reply.message.rcode == FORMERR and edns_size is not None:
            earlier.append(reply)
            edns_size = None
            reply = _ask("udp", name, qtype, server, port, edns_size, timeout)

        if reply.message.tc:
            earlier.append(reply)
            reply = _ask("tcp", name, qtype, server, port, edns_size, timeout)
            if reply.message.tc:
                raise ServerError(f"{server}: TCP reply still has TC=1")
    except ServerError as error:
        error.earlier = earlier
        raise
    reply.earlier = earlier
    return reply


def _ask(proto, name, qtype, server, port, edns_size, timeout):
    """Hỏi một lần qua proto với ID mới, đổi lỗi mạng thành ServerError."""
    send = _udp if proto == "udp" else _tcp
    qid = secrets.randbelow(65536)  # khó đoán, để chống giả mạo (RFC 5452 mục 9.2)
    query = build_query(name, qtype, qid, edns_size)
    sent = parse(query)

    def is_match(message):
        return _matches(message, sent)

    start = time.perf_counter()
    try:
        message, size = send(query, is_match, (server, port), start + timeout)
    except TimeoutError:
        raise QueryTimeout(f"{server}: no reply after {timeout:g} seconds") from None
    except OSError as error:
        # Ví dụ cổng đóng: Windows báo ConnectionResetError, Linux báo ConnectionRefusedError.
        raise ServerError(f"{server}: {error}") from error
    rtt_ms = (time.perf_counter() - start) * 1000
    return Reply(message, server, proto, size, rtt_ms)


def _matches(message, sent):
    """Gói trả lời có đúng là của truy vấn sent không (RFC 5452 mục 9.1).

    Địa chỉ và cổng đã được hệ điều hành lọc, vì socket đã connect().
    """
    if not message.qr or message.id != sent.id:
        return False
    # Vài server báo FORMERR chỉ gửi mỗi header, không chép lại câu hỏi.
    if message.rcode == FORMERR and not message.question:
        return True
    return message.question == sent.question  # parse() đã đổi tên sang chữ thường


def _udp(query, is_match, address, deadline):
    # Mỗi truy vấn một socket mới, nên cổng nguồn cũng thay đổi.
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
            # Gói lạ có thể là giả mạo hoặc đến muộn: bỏ qua và chờ tiếp, hạn chờ giữ nguyên.


def _tcp(query, is_match, address, deadline):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(_time_left(deadline))
        sock.connect(address)
        # TCP là dòng byte liên tục, nên mỗi message có 2 byte độ dài đứng trước.
        sock.sendall(struct.pack("!H", len(query)) + query)
        (length,) = struct.unpack("!H", _recv_exact(sock, 2, deadline))
        data = _recv_exact(sock, length, deadline)
    try:
        message = parse(data)
    except DNSFormatError as error:
        raise ServerError(f"{address[0]}: broken TCP reply ({error})") from error
    if not is_match(message):
        raise ServerError(f"{address[0]}: TCP reply does not match the query")
    return message, length


def _recv_exact(sock, count, deadline):
    """Đọc đúng count byte. Một lần recv() có thể trả về ít hơn số byte yêu cầu."""
    data = b""
    while len(data) < count:
        sock.settimeout(_time_left(deadline))
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("the server closed the connection before sending everything")
        data += chunk
    return data


def _time_left(deadline):
    left = deadline - time.perf_counter()
    if left <= 0:
        raise TimeoutError
    return left
