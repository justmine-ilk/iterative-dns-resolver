"""Test cache bằng đồng hồ giả, và resolver khi có cache."""

import pytest

from resolver.cache import ANSWER, FAILURE_TTL, REFERRAL, Cache
from resolver.iterative import Resolver
from resolver.message import A, AAAA, CNAME, MX, NS, RR, SOA, SOAData
from tests.test_iterative import (
    BASE, COM, EXAMPLE, NET, NXDOMAIN, OTHER, REFUSED, ROOT, TIMEOUT, FakeNet, a, cname, ips, msg, ns, referral, soa,
)


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def cache(clock):
    return Cache(clock)


def values(entry):
    return [rr.data for rr in entry.records] if entry else None


# ---------------------------------------------------------------- Cache


def test_ttl_counts_down_then_expires(cache, clock):
    cache.put([a("x.vn", "1.1.1.1")], ANSWER)  # TTL 60
    clock.now += 45
    assert cache.get("x.vn", A).records[0].ttl == 15
    clock.now += 15
    assert cache.get("x.vn", A) is None


def test_types_are_separate(cache):
    cache.put([a("x.vn", "1.1.1.1")], ANSWER)
    assert cache.get("x.vn", MX) is None


def test_ttl_zero_is_not_stored(cache):
    cache.put_negative("x.vn", A, "NODATA", 0)
    assert cache.get("x.vn", A) is None


def test_ttl_is_capped(cache, clock):
    cache.put_negative("x.vn", A, "NODATA", 10**6)
    cache.put([RR("y.vn", A, 1, 10**6, "1.1.1.1")], ANSWER)
    assert cache.get("y.vn", A).records[0].ttl == 86400
    clock.now += 3600
    assert cache.get("x.vn", A) is None


def test_rrset_uses_its_smallest_ttl(cache):
    cache.put([RR("x.vn", A, 1, 50, "1.1.1.1"), RR("x.vn", A, 1, 20, "2.2.2.2")], ANSWER)
    assert [rr.ttl for rr in cache.get("x.vn", A).records] == [20, 20]


def test_glue_is_not_an_answer(cache):
    cache.put([ns("vn", "ns.vn"), a("ns.vn", "1.1.1.1")], REFERRAL)
    assert cache.get("ns.vn", A) is None
    assert cache.get("vn", NS) is None
    assert cache.closest_zone("hust.edu.vn") == ("vn", {"ns.vn": ["1.1.1.1"]})


def test_glue_does_not_replace_authoritative_data(cache):
    cache.put([a("ns.vn", "1.1.1.1")], ANSWER)
    cache.put([a("ns.vn", "6.6.6.6")], REFERRAL)
    assert values(cache.get("ns.vn", A)) == ["1.1.1.1"]
    cache.put([a("ns.vn", "2.2.2.2")], ANSWER)
    assert values(cache.get("ns.vn", A)) == ["2.2.2.2"]


def test_nxdomain_covers_every_type_but_nodata_does_not(cache):
    cache.put_negative("no.vn", A, "NXDOMAIN", 60)
    cache.put_negative("x.vn", AAAA, "NODATA", 60)
    assert cache.get("no.vn", MX).kind == "NXDOMAIN"
    assert cache.get("x.vn", AAAA).kind == "NODATA"
    assert cache.get("x.vn", A) is None


def test_closest_zone_skips_zones_without_addresses(cache):
    assert cache.closest_zone("www.hust.edu.vn") is None
    cache.put([ns("vn", "ns.vn"), a("ns.vn", "1.1.1.1"), ns("hust.edu.vn", "ns.hust.edu.vn")], REFERRAL)
    assert cache.closest_zone("www.hust.edu.vn")[0] == "vn"
    cache.put([a("ns.hust.edu.vn", "2.2.2.2")], REFERRAL)
    assert cache.closest_zone("www.hust.edu.vn")[0] == "hust.edu.vn"


def test_size_is_limited(clock):
    cache = Cache(clock, max_entries=3)
    for i in range(5):
        cache.put([a(f"x{i}.vn", "1.1.1.1")], ANSWER)
    assert len(cache.entries) == 3
    assert cache.get("x0.vn", A) is None and cache.get("x4.vn", A)


# ---------------------------------------------------------------- Resolver dùng cache


@pytest.fixture
def make(clock):
    def make(table):
        net = FakeNet({**BASE, **table})
        return net, Resolver(net.exchange, Cache(clock), roots={"root": [ROOT]}, shuffle=lambda items: None)
    return make


def test_second_lookup_sends_nothing_until_expiry(make, clock):
    net, resolver = make({(EXAMPLE, "example.com"): msg([a("www.example.com", "1.1.1.1")])})
    assert resolver.resolve("www.example.com").queries == 3
    again = resolver.resolve("WWW.example.com.")
    assert (again.queries, ips(again), again.steps[0].ns) == (0, ["1.1.1.1"], "cache")
    clock.now += 60
    assert resolver.resolve("www.example.com").queries == 3


def test_known_zones_are_skipped(make):
    net, resolver = make({(EXAMPLE, "example.com"): msg([a("www.example.com", "1.1.1.1")]),
                          (COM, "com"): NXDOMAIN})
    resolver.resolve("www.example.com")
    net.asked.clear()
    assert resolver.resolve("other.example.com").status == "NODATA"
    assert resolver.resolve("missing.com").status == "NXDOMAIN"
    assert [server for server, *_ in net.asked] == [EXAMPLE, COM]


def test_cname_is_cached(make):
    net, resolver = make({
        (EXAMPLE, "example.com"): msg([cname("www.example.com", "cdn.other.net")]),
        (NET, "other.net"): msg([a("cdn.other.net", "1.1.1.1")]),
    })
    first, second = resolver.resolve("www.example.com"), resolver.resolve("www.example.com")
    assert second.queries == 0
    assert (ips(second), second.chain) == (ips(first), first.chain)
    assert resolver.resolve("www.example.com", CNAME).queries == 0


@pytest.mark.parametrize("reply, status", [
    (NXDOMAIN, "NXDOMAIN"),
    (msg(authority=[soa("com")]), "NODATA"),
])
def test_negative_answers_are_cached_for_the_soa_minimum(make, clock, reply, status):
    _, resolver = make({(COM, "com"): reply})  # SOA có TTL 60, MINIMUM 5
    assert resolver.resolve("missing.com").status == status
    again = resolver.resolve("missing.com")
    assert (again.status, again.queries) == (status, 0)
    clock.now += 5
    assert resolver.resolve("missing.com").queries == 1


def test_negative_ttl_can_come_from_the_soa_record_itself(make, clock):
    record = RR("com", SOA, 1, 3, SOAData("m", "r", 1, 2, 3, 4, 300))
    _, resolver = make({(COM, "com"): msg(authority=[record], rcode=3)})
    resolver.resolve("missing.com")
    clock.now += 3
    assert resolver.resolve("missing.com").queries == 1


def test_soa_of_an_unrelated_zone_does_not_set_the_negative_ttl(make):
    _, resolver = make({(COM, "com"): msg(authority=[soa("other.net")], rcode=3)})
    resolver.resolve("missing.com")
    assert resolver.resolve("missing.com").queries == 1


def test_domain_that_changed_its_name_servers(make, clock):
    """NS cũ còn trong cache nhưng đã ngừng phục vụ: phải quay lại hỏi từ root."""
    net, resolver = make({(EXAMPLE, "example.com"): msg([a("www.example.com", "1.1.1.1")])})
    resolver.resolve("www.example.com")
    net.table[EXAMPLE, "example.com"] = REFUSED
    net.table[COM, "example.com"] = referral("example.com", ns9_example_com=OTHER)
    net.table[OTHER, "example.com"] = msg([a("new.example.com", "2.2.2.2")])
    result = resolver.resolve("new.example.com")
    assert (result.status, ips(result)) == ("NOERROR", ["2.2.2.2"])
    assert result.chain == []


def test_silent_server_is_asked_twice_even_when_starting_over(make):
    """Zone trong cache hỏng thì đi lại từ root, nhưng không hỏi thêm server đã im lặng hai lần."""
    net, resolver = make({(EXAMPLE, "example.com"): msg([a("www.example.com", "1.1.1.1")])})
    resolver.resolve("www.example.com")
    net.table[EXAMPLE, "example.com"] = TIMEOUT
    net.asked.clear()
    assert resolver.resolve("new.example.com").status == "SERVFAIL"
    assert [server for server, *_ in net.asked] == [EXAMPLE, EXAMPLE, ROOT, COM]


def test_negative_answer_without_soa_is_not_cached(make):
    _, resolver = make({(COM, "com"): msg(rcode=3)})
    resolver.resolve("missing.com")
    assert resolver.resolve("missing.com").queries == 1


def test_failure_is_cached_briefly_and_not_extended(make, clock):
    net, resolver = make({(EXAMPLE, "example.com"): REFUSED})
    assert resolver.resolve("www.example.com").status == "SERVFAIL"
    clock.now += FAILURE_TTL - 1
    again = resolver.resolve("www.example.com")
    assert (again.status, again.queries) == ("SERVFAIL", 0)
    assert again.error
    clock.now += 1
    assert resolver.resolve("www.example.com").queries > 0


def test_expired_glue_goes_back_to_the_parent(make, clock):
    """NS còn hạn nhưng glue đã hết: phải hỏi lại zone cha để lấy glue, không được bế tắc."""
    reply = referral("example.com", ns1_example_com=EXAMPLE)
    reply.authority = [RR("example.com", NS, 1, 3600, "ns1.example.com")]
    _, resolver = make({(COM, "example.com"): reply,
                        (EXAMPLE, "example.com"): msg([a("www.example.com", "1.1.1.1")])})
    resolver.resolve("www.example.com")
    clock.now += 61
    assert ips(resolver.resolve("www.example.com")) == ["1.1.1.1"]


def test_glueless_ns_address_is_reused(make):
    net, resolver = make({
        (COM, "example.com"): referral("example.com", ns1_other_net=None),
        (NET, "other.net"): msg([a("ns1.other.net", OTHER)]),
        (OTHER, "example.com"): msg([a("www.example.com", "1.1.1.1")]),
    })
    resolver.resolve("www.example.com")
    net.asked.clear()
    resolver.resolve("other.example.com")
    assert [server for server, *_ in net.asked] == [OTHER]


def test_nothing_exists_below_a_missing_name(cache):
    """RFC 8020: a.com không tồn tại thì x.y.a.com cũng không, nhưng ba.com không liên quan."""
    cache.put_negative("a.com", A, "NXDOMAIN", 60)
    cache.put_negative("b.com", A, "NODATA", 60)
    assert cache.get("x.y.a.com", AAAA).kind == "NXDOMAIN"
    assert cache.get("ba.com", A) is None
    assert cache.get("x.b.com", A) is None
