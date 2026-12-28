"""Chạy resolver như một DNS server nhỏ trên máy mình, để dig hỏi thẳng vào.

    python -m resolver --serve 5300
    dig @127.0.0.1 -p 5300 hust.edu.vn

Chỉ để demo: xử lý từng truy vấn một và chỉ có UDP. Client không dùng EDNS mà hỏi
tên có câu trả lời dài quá 512 byte sẽ nhận TC=1 nhưng không có TCP để hỏi lại.
"""

import socket
import traceback

from .message import (
    BADVERS, FORMERR, IN, NOERROR, NOTIMP, NXDOMAIN, OPT, QUERY_TYPES, SERVFAIL, TYPE_NAMES,
    DNSFormatError, build_response, parse,
)

RCODES = {"NOERROR": NOERROR, "NODATA": NOERROR, "NXDOMAIN": NXDOMAIN, "SERVFAIL": SERVFAIL}


def handle(packet, resolver):
    """Trả về gói trả lời cho packet, hoặc None nếu nên im lặng."""
    try:
        query = parse(packet)
    except DNSFormatError:
        return None
    if query.qr:
        return None  # đây là gói trả lời, đáp lại có thể thành vòng lặp giữa hai server

    if query.flags & 0x7800:  # opcode khác QUERY
        return build_response(query, NOTIMP)
    if len(query.question) != 1:
        return build_response(query, FORMERR)
    opts = [rr for rr in query.additional if rr.type == OPT]
    if len(opts) > 1:
        return build_response(query, FORMERR)  # RFC 6891 mục 6.1.1
    if opts and opts[0].ttl >> 16 & 0xFF:  # chỉ hiểu EDNS version 0 (RFC 6891 mục 6.1.3)
        return build_response(query, BADVERS)
    question = query.question[0]
    if question.cls != IN or question.type not in QUERY_TYPES.values():
        return build_response(query, NOTIMP)

    try:
        result = resolver.resolve(question.name, question.type)
    except Exception:  # một gói lạ từ Internet không được làm sập server
        traceback.print_exc()
        return build_response(query, SERVFAIL)
    print(f"{question.name}. {TYPE_NAMES[question.type]} => {result.status}, queries: {result.queries}", flush=True)

    edns_size = opts[0].cls if opts else 512  # OPT dùng trường class để ghi cỡ gói nhận được
    max_size = min(max(edns_size, 512), 1232)
    return build_response(query, RCODES[result.status], result.chain + result.answers, max_size)


def serve(resolver, port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        # Chỉ nghe trên máy mình. Resolver mở cho cả Internet sẽ bị lợi dụng để tấn công khuếch đại.
        sock.bind(("127.0.0.1", port))
        sock.settimeout(0.5)  # để Windows nhận được Ctrl+C
        print(f"Listening on 127.0.0.1:{port}, press Ctrl+C to stop", flush=True)
        while True:
            try:
                packet, client = sock.recvfrom(65535)
                response = handle(packet, resolver)
                if response:
                    sock.sendto(response, client)
            except OSError:
                continue  # hết 0,5 giây mà không có gói nào, hoặc client đã thoát trước khi nhận
            except KeyboardInterrupt:
                return
