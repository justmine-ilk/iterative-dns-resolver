"""Test thuật toán với mạng giả: mỗi server là một IP, câu trả lời khai báo sẵn."""

from collections import Counter

import pytest

from resolver import iterative
from resolver.cache import Cache
from resolver.iterative import Resolver
from resolver.message import (
    A, AAAA, CNAME, IN, NS, SOA, DNSFormatError, Message, Question, RR, SOAData, is_subdomain,
)
from resolver.transport import QueryTimeout, Reply, ServerError

ROOT, COM, NET, EXAMPLE, OTHER = "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"
TIMEOUT, BROKEN = "timeout", "broken"


def a(name, ip):
    return RR(name, A, IN, 60, ip)


def ns(zone, host):
    return RR(zone, NS, IN, 60, host)


def cname(name, target):
    return RR(name, CNAME, IN, 60, target)


def soa(zone):
    return RR(zone, SOA, IN, 60, SOAData("m", "r", 1, 2, 3, 4, 5))


def msg(answer=(), authority=(), additional=(), *, aa=True, ra=False, rcode=0):
    flags = 0x8000 | aa << 10 | ra << 7 | rcode
    return Message(0, flags, [], list(answer), list(authority), list(additional))


def referral(zone, **hosts):
    """referral("com", ns1="10.0.0.2"): giá trị None nghĩa là thiếu glue."""
    names = {host.replace("_", "."): ip for host, ip in hosts.items()}
    return msg(authority=[ns(zone, h) for h in names],
               additional=[a(h, ip) for h, ip in names.items() if ip], aa=False)


REFUSED = msg(aa=False, rcode=5)
NXDOMAIN = msg(authority=[soa("com")], rcode=3)

# Cây dùng chung: root -> com, net -> example.com
BASE = {
    (ROOT, "com"): referral("com", a_gtld_com=COM),
    (ROOT, "net"): referral("net", a_gtld_net=NET),
    (COM, "example.com"): referral("example.com", ns1_example_com=EXAMPLE),
}


class FakeNet:
    """Khóa là (IP, zone); câu trả lời của zone sâu nhất chứa tên được dùng.

    Giá trị là Message, TIMEOUT, BROKEN, hoặc danh sách để trả lời lần lượt.
    """

    def __init__(self, table):
        self.table = {key: list(v) if isinstance(v, list) else v for key, v in table.items()}
        self.asked = []

    def exchange(self, name, qtype, server, *, edns_size, timeout):
        self.asked.append((server, name, qtype))
        zones = [z for ip, z in self.table if ip == server and is_subdomain(name, z)]
        value = self.table[server, max(zones, key=len)] if zones else REFUSED
        if isinstance(value, list):
            value = value.pop(0)
        if value == TIMEOUT:
            raise QueryTimeout("hết giờ")
        if value == BROKEN:
            raise ServerError("hỏng")
        message = Message(1, value.flags, [Question(name, qtype, IN)],
                          value.answer, value.authority, value.additional)
        return Reply(message, server, "udp", 100, 1.0)


def resolve(table, name="www.example.com", qtype=A):
    net = FakeNet({**BASE, **table})
    resolver = Resolver(net.exchange, roots={"root": [ROOT]}, shuffle=lambda items: None)
    result = resolver.resolve(name, qtype)
    assert result.queries == len(net.asked) == len([s for s in result.steps if s.server])
    return result, net


def ips(result):
    return [rr.data for rr in result.answers]


def kinds(result):
    return [step.kind for step in result.steps]


# ---------------------------------------------------------------- đường đi cơ bản


def test_root_to_authoritative():
    result, net = resolve({(EXAMPLE, "example.com"): msg([a("www.example.com", "1.1.1.1"),
                                                          a("www.example.com", "2.2.2.2")])})
    assert (result.status, ips(result), result.chain) == ("NOERROR", ["1.1.1.1", "2.2.2.2"], [])
    assert [server for server, *_ in net.asked] == [ROOT, COM, EXAMPLE]
    assert kinds(result) == ["REFERRAL", "REFERRAL", "ANSWER"]
    assert [step.zone for step in result.steps] == ["", "com", "example.com"]


def test_name_is_normalized():
    result, net = resolve({(EXAMPLE, "example.com"): msg([a("www.example.com", "1.1.1.1")])},
                          "WWW.Example.com.")
    assert ips(result) == ["1.1.1.1"]
    assert net.asked[0][1] == "www.example.com"


def test_bad_name():
    with pytest.raises(DNSFormatError):
        resolve({}, "a..b")


def test_nxdomain():
    result, _ = resolve({(COM, "com"): NXDOMAIN}, "missing.com")
    assert (result.status, result.answers, result.error) == ("NXDOMAIN", [], "")


@pytest.mark.parametrize("reply", [msg(authority=[soa("example.com")], aa=False), msg()])
def test_nodata_is_not_nxdomain(reply):
    result, _ = resolve({(EXAMPLE, "example.com"): reply}, qtype=AAAA)
    assert (result.status, result.answers) == ("NODATA", [])


# ---------------------------------------------------------------- NS thiếu glue


def test_glueless_ns_is_resolved_first():
    result, net = resolve({
        (COM, "example.com"): referral("example.com", ns1_other_net=None),
        (NET, "other.net"): msg([a("ns1.other.net", OTHER)]),
        (OTHER, "example.com"): msg([a("www.example.com", "1.1.1.1")]),
    })
    assert ips(result) == ["1.1.1.1"]
    assert [server for server, *_ in net.asked] == [ROOT, COM, ROOT, NET, OTHER]
    assert [step.depth for step in result.steps] == [0, 0, 1, 1, 0]


def test_glued_servers_are_preferred():
    result, net = resolve({
        (COM, "example.com"): referral("example.com", ns1_other_net=None, ns1_example_com=EXAMPLE),
        (EXAMPLE, "example.com"): msg([a("www.example.com", "1.1.1.1")]),
    })
    assert ips(result) == ["1.1.1.1"]
    assert len(net.asked) == 3


def test_next_ns_is_used_when_one_cannot_be_resolved():
    result, _ = resolve({
        (COM, "example.com"): referral("example.com", ns_missing_net=None, ns1_other_net=None),
        (NET, "missing.net"): NXDOMAIN,
        (NET, "other.net"): msg([a("ns1.other.net", OTHER)]),
        (OTHER, "example.com"): msg([a("www.example.com", "1.1.1.1")]),
    })
    assert ips(result) == ["1.1.1.1"]


def test_circular_ns_dependency_ends():
    result, net = resolve({
        (COM, "example.com"): referral("example.com", ns_other_net=None),
        (NET, "other.net"): referral("other.net", ns_example_com=None),
    })
    assert result.status == "SERVFAIL"
    # www -> ns.other.net -> ns.example.com -> lại cần ns.other.net: phải dừng ở đây.
    assert max(step.depth for step in result.steps) == 2


def test_glueless_depth_is_limited():
    table = {(NET, f"d{i}.net"): msg(authority=[ns(f"d{i}.net", f"ns.d{i + 1}.net")], aa=False) for i in range(9)}
    result, _ = resolve(table, "www.d0.net")
    assert result.status == "SERVFAIL"
    assert max(step.depth for step in result.steps) == iterative.MAX_DEPTH


def test_no_extra_lookups_after_the_last_try():
    hosts = {f"ns{i}_example_com": f"10.1.0.{i}" for i in range(iterative.MAX_TRIES)}
    result, net = resolve({(COM, "example.com"): referral("example.com", **hosts, ns_other_net=None)})
    assert result.status == "SERVFAIL"
    assert not [name for _, name, _ in net.asked if name == "ns.other.net"]


# ---------------------------------------------------------------- CNAME


def test_cname_to_another_zone():
    result, _ = resolve({
        (EXAMPLE, "example.com"): msg([cname("www.example.com", "cdn.other.net")]),
        (NET, "other.net"): msg([a("cdn.other.net", "1.1.1.1")]),
    })
    assert ips(result) == ["1.1.1.1"]
    assert [rr.data for rr in result.chain] == ["cdn.other.net"]


def test_cname_answered_in_the_same_packet():
    result, net = resolve({(EXAMPLE, "example.com"): msg([
        a("example.com", "1.1.1.1"), cname("www.example.com", "example.com")])})
    assert (ips(result), len(result.chain)) == (["1.1.1.1"], 1)
    assert len(net.asked) == 3


def test_out_of_zone_address_after_cname_is_not_trusted():
    result, _ = resolve({
        (EXAMPLE, "example.com"): msg([cname("www.example.com", "bank.other.net"),
                                       a("bank.other.net", "6.6.6.6")]),
        (NET, "other.net"): msg([a("bank.other.net", "1.1.1.1")]),
    })
    assert ips(result) == ["1.1.1.1"]


def test_asking_for_cname_does_not_follow_it():
    record = cname("www.example.com", "cdn.other.net")
    result, _ = resolve({(EXAMPLE, "example.com"): msg([record])}, qtype=CNAME)
    assert (result.answers, result.chain) == ([record], [])


@pytest.mark.parametrize("records", [
    {"www.example.com": "www.example.com"},
    {"www.example.com": "b.example.com", "b.example.com": "www.example.com"},
])
@pytest.mark.parametrize("same_packet", [True, False])
def test_cname_loop(records, same_packet):
    rrs = [cname(k, v) for k, v in records.items()]
    table = ({(EXAMPLE, "example.com"): msg(rrs)} if same_packet
             else {(EXAMPLE, rr.name): msg([rr]) for rr in rrs})
    result, _ = resolve(table)
    assert result.status == "SERVFAIL"
    assert "loop" in result.error


def test_long_cname_chain_is_stopped():
    chain = [cname(f"c{i}.example.com", f"c{i + 1}.example.com") for i in range(20)]
    result, _ = resolve({(EXAMPLE, "example.com"): msg(chain)}, "c0.example.com")
    assert result.status == "SERVFAIL"


def test_nxdomain_at_the_end_of_a_cname():
    result, _ = resolve({(EXAMPLE, "example.com"): msg([cname("www.example.com", "x.example.com")], rcode=3)})
    assert (result.status, len(result.chain)) == ("NXDOMAIN", 1)


def test_nxdomain_about_an_out_of_zone_name_is_not_trusted():
    result, _ = resolve({
        (EXAMPLE, "example.com"): msg([cname("www.example.com", "cdn.other.net")], rcode=3),
        (NET, "other.net"): msg([a("cdn.other.net", "1.1.1.1")]),
    })
    assert ips(result) == ["1.1.1.1"]


# ---------------------------------------------------------------- server hỏng


@pytest.mark.parametrize("bad", [
    REFUSED,
    msg(aa=False, rcode=2),                                             # SERVFAIL
    msg(aa=False),                                                      # rỗng, không có thẩm quyền
    referral("", root=ROOT),                                            # chỉ ngược lên root
    referral("com", a_gtld_com=COM),                                    # chỉ ngược lên zone cha
    referral("other.net", ns1_other_net=OTHER),                         # chỉ sang zone không liên quan
    msg([a("www.example.com", "6.6.6.6")], aa=False, ra=True),          # recursive resolver
    BROKEN, TIMEOUT,
])
def test_next_server_is_used(bad):
    result, net = resolve({
        (COM, "example.com"): referral("example.com", ns1_example_com=EXAMPLE, ns2_example_com=OTHER),
        (EXAMPLE, "example.com"): bad,
        (OTHER, "example.com"): msg([a("www.example.com", "1.1.1.1")]),
    })
    assert ips(result) == ["1.1.1.1"]
    assert len(net.asked) == 4


def test_lost_packet_is_retried():
    result, _ = resolve({(EXAMPLE, "example.com"): [TIMEOUT, msg([a("www.example.com", "1.1.1.1")])]})
    assert (ips(result), kinds(result)[2:]) == (["1.1.1.1"], ["TIMEOUT", "ANSWER"])


def test_dead_servers_are_asked_at_most_twice():
    result, net = resolve({
        (COM, "example.com"): referral("example.com", ns1_example_com=EXAMPLE, ns2_example_com=OTHER,
                                       ns3_example_com=OTHER),
        (EXAMPLE, "example.com"): TIMEOUT,
        (OTHER, "example.com"): TIMEOUT,
    })
    assert result.status == "SERVFAIL"
    asked = Counter(server for server, *_ in net.asked)
    assert (asked[EXAMPLE], asked[OTHER]) == (2, 2)


def test_tries_per_zone_are_limited():
    many = {f"ns{i}_example_com": f"10.1.0.{i}" for i in range(20)}
    result, net = resolve({(COM, "example.com"): referral("example.com", **many)})
    assert result.status == "SERVFAIL"
    assert len(net.asked) == 2 + iterative.MAX_TRIES


# ---------------------------------------------------------------- glue không đáng tin


def test_out_of_zone_glue_is_ignored():
    result, net = resolve({
        (COM, "example.com"): referral("example.com", ns1_other_net="6.6.6.6"),
        (NET, "other.net"): msg([a("ns1.other.net", OTHER)]),
        (OTHER, "example.com"): msg([a("www.example.com", "1.1.1.1")]),
    })
    assert ips(result) == ["1.1.1.1"]
    assert "6.6.6.6" not in [server for server, *_ in net.asked]


def test_glue_for_unrelated_name_is_ignored():
    reply = referral("example.com", ns1_example_com=EXAMPLE)
    reply.additional.append(a("evil.com", "6.6.6.6"))
    # NS thật từ chối, để chắc chắn resolver không còn server nào khác để hỏi.
    result, net = resolve({(COM, "example.com"): reply, (EXAMPLE, "example.com"): REFUSED})
    assert result.status == "SERVFAIL"
    assert [server for server, *_ in net.asked] == [ROOT, COM, EXAMPLE]


@pytest.mark.parametrize("rtype, data, section", [
    (CNAME, b"abcd", "answer"), (A, b"a.vn", "answer"), (NS, b"abcd", "authority"),
    (SOA, b"abcd", "authority"), (A, b"a.vn", "additional"),
])
def test_records_of_other_classes_are_ignored(rtype, data, section):
    """Class khác IN có data là bytes. Trước đây các gói này làm resolver sập."""
    chaos = 3
    owner = "ns1.example.com" if section == "additional" else "www.example.com"
    bad = msg(aa=False)
    if section == "additional":
        bad = referral("example.com", ns1_example_com=None)
    getattr(bad, section).append(RR(owner, rtype, chaos, 60, data))
    result, net = resolve({(COM, "example.com"): bad})
    assert result.status == "SERVFAIL"
    assert all(isinstance(server, str) for server, *_ in net.asked)


def test_foreign_soa_does_not_mean_nodata():
    result, _ = resolve({
        (COM, "example.com"): referral("example.com", ns1_example_com=EXAMPLE, ns2_example_com=OTHER),
        (EXAMPLE, "example.com"): msg(authority=[soa("")], aa=False),
        (OTHER, "example.com"): msg([a("www.example.com", "1.1.1.1")]),
    })
    assert ips(result) == ["1.1.1.1"]


# ---------------------------------------------------------------- đếm truy vấn và giới hạn tổng


def test_dropped_packets_are_counted_and_kept():
    """Gói UDP có TC=1 rồi TCP: hai truy vấn, dù TCP thành công hay thất bại."""
    udp = Reply(Message(1, 0x8200), ROOT, "udp", 500, 1.0)
    answer = msg([a("x", "1.1.1.1")])

    def works(*args, **options):
        return Reply(answer, ROOT, "tcp", 600, 1.0, earlier=[udp])

    def fails(*args, **options):
        error = ServerError("hỏng")
        error.earlier = [udp]
        raise error

    for exchange, protos in ((works, ["udp", "tcp"]), (fails, ["udp"])):
        result = Resolver(exchange, roots={"root": [ROOT]}).resolve("x")
        assert result.queries == 2
        assert [reply.proto for reply in result.steps[0].replies] == protos


def test_total_time_is_limited(monkeypatch):
    monkeypatch.setattr(iterative, "MAX_SECONDS", 5)

    class Clock:
        now = 0.0

        def __call__(self):
            return self.now

    clock = Clock()

    def slow(*args, **options):
        clock.now += 2
        raise QueryTimeout("hết giờ")

    roots = {f"r{i}": [f"10.0.1.{i}"] for i in range(9)}
    result = Resolver(slow, Cache(clock), roots=roots).resolve("x")
    assert (result.status, result.queries) == ("SERVFAIL", 3)  # bắt đầu hỏi ở giây 0, 2 và 4


def test_query_budget_stops_amplification():
    """Kiểu NXNSAttack: mỗi referral trả về nhiều NS thiếu glue, mỗi NS lại dẫn tới referral như vậy."""

    class EvilNet(FakeNet):
        def exchange(self, name, qtype, server, **options):
            if server == COM:
                zone = ".".join(name.split(".")[-2:])
                hosts = [f"ns.{zone.split('.')[0]}{i}.com" for i in range(9)]
                self.table[COM, zone] = msg(authority=[ns(zone, h) for h in hosts], aa=False)
            return super().exchange(name, qtype, server, **options)

    net = EvilNet(BASE)
    result = Resolver(net.exchange, roots={"root": [ROOT]}).resolve("www.evil.com")
    assert result.status == "SERVFAIL"
    assert "queries" in result.error
    assert len(net.asked) == iterative.MAX_QUERIES


def test_names_to_look_up_are_limited_even_when_nothing_is_sent():
    """NS trỏ về 127.0.0.1 không tốn truy vấn nào, nên phải đếm cả số tên đi tìm."""
    table = {**BASE, (ROOT, "net"): REFUSED}
    for i in range(5):
        hosts = [ns(f"e{i}.com", f"n{j}.e{i + 1}.com") for j in range(30)]
        table[COM, f"e{i}.com"] = msg(authority=[ns(f"e{i}.com", f"local.e{i}.com"), *hosts],
                                      additional=[a(f"local.e{i}.com", "127.0.0.1")], aa=False)
    net = FakeNet(table)
    result = Resolver(net.exchange, roots={"root": [ROOT]}).resolve("www.e0.com")
    assert result.status == "SERVFAIL" and "names to look up" in result.error


@pytest.mark.parametrize("ip", ["127.0.0.1", "0.0.0.0"])
def test_name_server_pointing_at_this_machine_is_never_asked(ip):
    net = FakeNet({**BASE, (COM, "example.com"): referral("example.com", ns1_example_com=ip, ns2_example_com=EXAMPLE),
                   (EXAMPLE, "example.com"): msg([a("www.example.com", "1.2.3.4")])})
    result = Resolver(net.exchange, roots={"root": [ROOT]}, shuffle=lambda items: None).resolve("www.example.com")
    assert result.status == "NOERROR" and ip not in [server for server, *_ in net.asked]


def test_failed_zone_is_the_one_whose_servers_all_failed(monkeypatch):
    assert resolve({(EXAMPLE, "example.com"): REFUSED})[0].failed_zone == "example.com"
    monkeypatch.setattr(iterative, "MAX_QUERIES", 2)
    assert resolve({(EXAMPLE, "example.com"): REFUSED})[0].failed_zone == "example.com"  # hết lượt hỏi
    monkeypatch.undo()
    # example.com chỉ có một NS nằm trong chính nó mà lại thiếu glue: không có cách nào tìm ra IP
    assert resolve({(COM, "example.com"): referral("example.com", ns1_example_com=None)})[0].failed_zone == "example.com"
    assert resolve({(EXAMPLE, "example.com"): msg([a("www.example.com", "1.1.1.1")])})[0].failed_zone is None
