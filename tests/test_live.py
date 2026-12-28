"""Hỏi server DNS thật. Chạy riêng: python -m pytest -m live"""

import socket

import pytest

from resolver.iterative import Resolver
from resolver.message import A, AAAA, MX, NS
from resolver.transport import QueryTimeout, exchange

pytestmark = pytest.mark.live
K_ROOT = "193.0.14.129"


def name_servers(reply):
    return [rr for rr in reply.message.authority if rr.type == NS and rr.name == "vn"]


def test_root_without_edns_switches_to_tcp():
    reply = exchange("hust.edu.vn", A, K_ROOT, edns_size=None)
    assert reply.proto == "tcp"
    assert [(r.proto, r.message.tc) for r in reply.earlier] == [("udp", True)]
    assert reply.earlier[0].size <= 512
    assert len(name_servers(reply)) == 8


def test_root_with_edns_stays_on_udp():
    reply = exchange("hust.edu.vn", A, K_ROOT)
    assert (reply.proto, reply.earlier) == ("udp", [])
    assert len(name_servers(reply)) == 8


def test_silent_server_times_out():
    with pytest.raises(QueryTimeout):
        exchange("hust.edu.vn", A, "192.0.2.1", timeout=1)  # dải địa chỉ dành cho tài liệu


# Chỉ kiểm tra trạng thái và số CNAME, vì IP thật thay đổi theo thời gian và vị trí.
@pytest.mark.parametrize("name, qtype, status, cnames", [
    ("hust.edu.vn", A, "NOERROR", 0),
    ("google.com", A, "NOERROR", 0),
    ("example.com", A, "NOERROR", 0),
    ("vnexpress.net", A, "NOERROR", 0),
    ("www.wikipedia.org", A, "NOERROR", 1),
    ("www.microsoft.com", A, "NOERROR", 2),
    ("www.bbc.co.uk", A, "NOERROR", 2),
    ("khong-ton-tai-xyz123.com", A, "NXDOMAIN", 0),
    ("hust.edu.vn", MX, "NOERROR", 0),
    ("hust.edu.vn", AAAA, "NODATA", 0),
])
def test_planned_domains(name, qtype, status, cnames):
    result = Resolver().resolve(name, qtype)
    assert (result.status, len(result.chain)) == (status, cnames), result.error


def test_glueless_domain_looks_up_its_name_server():
    result = Resolver().resolve("vnexpress.net")
    assert any(step.depth == 1 for step in result.steps)


def test_works_without_the_operating_system_name_lookup(monkeypatch):
    """Tắt mọi hàm tìm tên của hệ điều hành: resolver vẫn phải tự đi được từ root."""
    def forbidden(*args, **kwargs):
        raise AssertionError("resolver đã nhờ hệ điều hành tìm tên")
    for function in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr", "create_connection"):
        monkeypatch.setattr(socket, function, forbidden)
    result = Resolver().resolve("vnexpress.net", A)  # NS thiếu glue nên phải tìm thêm IP của server
    assert result.status == "NOERROR"
    assert result.answers
