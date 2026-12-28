"""Test phần đọc output của dig và phần kết luận, không cần mạng."""

import pytest

from tools.compare import judge, parse_dig, split

OUTPUT = """;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1

;; ANSWER SECTION:
www.x.vn.\t\t30\tIN\tCNAME\tCDN.x.vn.
cdn.x.vn.\t\t20\tIN\tA\t1.1.1.1

;; Query time: 12 msec
"""


def test_parse_dig():
    parsed = parse_dig(OUTPUT)
    assert (parsed["status"], parsed["ttls"], parsed["ms"]) == ("NOERROR", [30, 20], 12)
    assert split(parsed["records"], "A") == (["cdn.x.vn."], {"1.1.1.1"})
    assert split(parsed["records"], "CNAME") == ([], {"cdn.x.vn."})  # hỏi CNAME thì nó là câu trả lời


def test_parse_dig_without_reply():
    parsed = parse_dig(";; communications error to 1.1.1.1#53: timed out\n;; no servers could be reached\n")
    assert (parsed["records"], parsed["ms"], parsed["timeouts"]) == ([], None, 1)
    assert parsed["status"] != "NOERROR"


def test_dig_time_includes_lost_packets():
    assert parse_dig(";; communications error to 1.1.1.1#53: timed out\n" + OUTPUT)["ms"] == 2012


ONE, TWO = ("NOERROR", ["cdn."], {"1.1.1.1"}), ("NOERROR", ["cdn."], {"2.2.2.2"})


@pytest.mark.parametrize("mine, public, direct, verdict", [
    (ONE, ONE, TWO, "MATCH"),
    (("SERVFAIL", [], set()), ("SERVFAIL", [], set()), ("SERVFAIL", [], set()), "MISMATCH"),
    (ONE, TWO, ("NOERROR", [], {"1.1.1.1"}), "MATCH-CDN"),
    (ONE, TWO, ("NOERROR", [], {"3.3.3.3"}), "MISMATCH"),                      # authoritative không xác nhận
    (ONE, ("NOERROR", ["khac."], {"2.2.2.2"}), ("NOERROR", [], {"1.1.1.1"}), "MISMATCH"),  # khác CNAME
    (("NXDOMAIN", [], set()), ("NOERROR", [], {"1.1.1.1"}), ("NXDOMAIN", [], set()), "MISMATCH"),
    (("NOERROR", [], set()), ("NOERROR", [], {"1.1.1.1"}), ("NOERROR", [], set()), "MISMATCH"),
])
def test_judge(mine, public, direct, verdict):
    assert judge(mine, public, direct) == verdict
