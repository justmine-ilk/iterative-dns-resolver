"""Test phần khám trang web, không cần mạng: mọi phép đo đều được thay bằng số liệu dựng sẵn."""

import re
import socket
from pathlib import Path

import pytest

import checkup
from checkup import Facts, conclude, website_name
from resolver.message import A, CNAME, IN, RR, DNSFormatError, clean_name
from tests.test_diagnose import COM, ROOT, result

REAL = "57.144.64.1"


def answered(ip=REAL):
    found = result("NOERROR", ROOT, COM, ("x.com", "3.3.3.1", "ANSWER"))
    found.answers = [RR("x.com", A, IN, 60, ip)]
    return found


NO_ROOT = result("SERVFAIL", ("", "1.1.1.1", "TIMEOUT"))
DEAD_ZONE = result("SERVFAIL", ROOT, COM, ("x.com", "3.3.3.1", "TIMEOUT"))
MISSING = result("NXDOMAIN", ROOT, ("com", "2.2.2.2", "NXDOMAIN"))


@pytest.mark.parametrize("text, name", [
    ("https://www.Facebook.com/groups/1?x=1", "www.facebook.com"),
    ("  tiki.vn ", "tiki.vn"),
    ("vnexpress.net:443", "vnexpress.net"),
    ("http://user:pass@x.vn:8080/a@b", "x.vn"),
    ("x.vn.", "x.vn"),
    ("bánhmì.vn", "xn--bnhm-5na3e.vn"),
    ("_dmarc.x.vn", "_dmarc.x.vn"),
])
def test_links_people_paste_are_understood(text, name):
    assert clean_name(text) == name


@pytest.mark.parametrize("text, reason", [
    ("8.8.8.8", "is an IP address"), ("http://[::1]/", "is an IP address"), ("facebook", "for example facebook.com"),
    ("straße.de", "xn--"), ("", "type the name"), ("https://", "type the name"), ("asd qwe !!", "not the name of a website"), ("a..vn", "empty label"), ("é..vn", "not a valid domain"),
])
def test_what_is_not_a_website_name_is_explained(text, reason):
    with pytest.raises(DNSFormatError, match=reason):
        website_name(text)


@pytest.mark.parametrize("dns, facts, tone, headline, call", [
    # DNS của tên miền ổn
    (answered(), Facts([REAL], "open"), "good", "DNS is fine and your computer can reach", ""),
    (answered(), Facts(["57.144.9.9"], "open"), "good", "DNS is fine and your computer can reach", ""),  # CDN trả IP khác
    (answered(), Facts([REAL], "unverified", "closed"), "", "could not be verified", ""),
    (answered(), Facts([REAL], "cut", "cut"), "bad", "gets cut", "network administrator"),
    (answered(), Facts([REAL], "closed", "closed"), "bad", "does not accept connections", "the owner of x.com"),
    (answered(), Facts([REAL], "expired", "closed"), "bad", "has expired", "the owner of x.com"),
    (answered(), Facts([REAL], "stranger", "closed"), "bad", "certificate for another name", "the owner of x.com"),
    # DNS của máy trả lời khác server thật
    (answered(), Facts(["127.0.0.1"], "open"), "bad", "Your computer's DNS gives a wrong address", "Internet provider"),
    (answered(), Facts(["0.0.0.0"], "closed", "open"), "bad", "Your computer's DNS gives a wrong address", "Internet provider"),
    (answered(), Facts(["9.9.9.9"], "closed", "open"), "bad", "Your computer's DNS gives a wrong address", "Internet provider"),
    (answered(), Facts(["9.9.9.9"], "unverified", "open"), "bad", "Your computer's DNS gives a wrong address", "Internet provider"),
    (answered(), Facts(["9.9.9.9"], "stranger", "open"), "bad", "Your computer's DNS gives a wrong address", "Internet provider"),
    (answered(), Facts(["10.10.34.35"], "closed", "expired"), "bad", "Your computer's DNS gives a wrong address", "Internet provider"),
    (answered(), Facts(["9.9.9.9"], "closed", "closed"), "bad", "The website does not accept connections", "the owner of x.com"),
    (answered(), Facts([REAL], "unverified", "closed", (2, {7})), "bad", "Broken at x.com: bad DNSSEC signature", "the operator of x.com"),
    (answered("127.0.0.1"), Facts(["::1", "127.0.0.1"], "closed", "closed"), "", "points to your own computer", ""),  # localtest.me
    # máy không tìm ra, ý kiến thứ hai cho biết lỗi ở máy hay ở tên miền
    (answered(), Facts(public=(0, set())), "bad", "Broken at the DNS server your computer uses", "Internet provider"),
    (answered(), Facts(public=(2, {7})), "bad", "Broken at x.com: bad DNSSEC signature", "the operator of x.com"),
    (answered(), Facts(["2404::1"], "stranger", "stranger", (2, {7})), "bad", "Broken at x.com: bad DNSSEC signature", "the operator of x.com"),
    (answered(), Facts(public=(2, {22})), "bad", "only some of the time", "the operator of x.com"),
    (answered(), Facts(public=None), "bad", "Your computer finds no address", "Internet provider"),
    # không đi qua được từng cấp
    (NO_ROOT, Facts([REAL], "open"), "good", "The site still opens", ""),
    (NO_ROOT, Facts(online=True), "bad", "Broken at the first step", "network administrator"),
    (NO_ROOT, Facts(online=False), "bad", "has no Internet", "Internet provider"),
    (DEAD_ZONE, Facts([REAL], "open"), "good", "Your computer still reaches the site", "the operator of x.com"),
    (DEAD_ZONE, Facts([REAL], "closed", "closed"), "bad", "Broken at x.com", "the operator of x.com"),  # máy còn nhớ địa chỉ cũ
    (NO_ROOT, Facts([REAL], "closed", "closed", online=False), "bad", "has no Internet", "Internet provider"),
    (NO_ROOT, Facts([REAL], "closed", "closed", online=True), "bad", "DNS could not be checked, and the website does not", "network administrator"),
    (NO_ROOT, Facts([REAL], "stranger", "closed", online=True), "bad", "DNS could not be checked, and", "network administrator"),
    (DEAD_ZONE, Facts(), "bad", "Broken at x.com", "the operator of x.com"),
    (DEAD_ZONE, None, "bad", "Broken at x.com", "the operator of x.com"),  # đang giả lập
    # tên không tồn tại, hoặc chỉ có trong mạng nội bộ
    (MISSING, Facts(), "", "does not exist", ""),
    (MISSING, Facts(["10.0.0.5"], "open"), "good", "exists only on your computer or network", ""),
    (result("NODATA", ROOT, COM), Facts(["2404::1"], "closed", "closed"), "bad", "only has IPv6", ""),
    (result("NODATA", ROOT, COM), Facts(["10.0.0.5"], "closed", "closed"), "bad", "has this address only on your computer or network", "network administrator"),
    (result("NODATA", ROOT, COM), Facts(["fd00::5"], "open", real_v6=[]), "good", "has this address only on your computer or network", ""),
    (result("NODATA", ROOT, COM), Facts(real_v6=["2404::1"]), "bad", "only has IPv6, and your computer finds no address", ""),
    (NO_ROOT, Facts([REAL], "expired", "closed", online=False), "bad", "Broken at the first step", "network administrator"),
    (result("NXDOMAIN", ROOT, ("com", "2.2.2.2", "NXDOMAIN"), chain=[RR("www.x.com", CNAME, IN, 60, "gone.net")]), Facts(),
     "bad", "points to gone.net, which does not exist", "the owner of www.x.com"),
    (result("NODATA", ROOT, COM), Facts(), "", "no website is attached", ""),
])
def test_conclusion(dns, facts, tone, headline, call):
    finding = conclude("x.com", dns, facts)
    assert finding.tone == tone
    assert headline in finding.headline
    assert call in finding.call and bool(call) == bool(finding.call)
    if tone != "good":
        assert finding.advice  # có chuyện thì phải nói được nên làm gì


def test_signature_note_on_a_normal_answer_is_not_a_failure():
    assert "signature" not in conclude("x.com", answered(), Facts(public=(0, {10}))).headline


def test_bad_signature_behind_a_cname_does_not_blame_one_zone():
    """1.1.1.1 không nói chữ ký nào sai trên đường CNAME, nên không được đổ lỗi cho riêng ai."""
    found = answered()
    found.chain = [RR("x.com", CNAME, IN, 60, "cdn.other.net")]
    finding = conclude("x.com", found, Facts(public=(2, {6})))
    assert "on this name or on the name it points to" in finding.headline and finding.culprit is None


def test_names_with_accents_are_shown_as_typed():
    finding = conclude("xn--bnhm-5na3e.vn", result("NODATA", ROOT), Facts())
    assert "bánhmì.vn" in finding.headline


def test_report_has_what_the_person_fixing_it_needs():
    facts = Facts()
    text = checkup.report("x.com", DEAD_ZONE, conclude("x.com", DEAD_ZONE, facts), facts)
    for part in ("Site: x.com", "Time: ", "root: answered", "x.com: silent 3.3.3.1", "This computer gets: no address"):
        assert part in text


@pytest.mark.parametrize("dns, machine, asked", [
    (answered(), [REAL], ["visit"]),
    (answered(), [], ["public"]),
    (DEAD_ZONE, [], []),
    (NO_ROOT, [], ["online"]),
])
def test_only_needed_measurements_are_made(monkeypatch, dns, machine, asked):
    """1.1.1.1 chỉ được biết tên trang khi thật cần ý kiến thứ hai."""
    made = []
    monkeypatch.setattr(checkup, "visit", lambda name, ips: made.append("visit") or "open")
    monkeypatch.setattr(checkup, "ask_public", lambda name: made.append("public"))
    monkeypatch.setattr(checkup, "_connects", lambda ip, port: made.append("online") or True)
    checkup.examine("x.com", dns, machine)
    assert made == asked


def test_broken_ipv6_does_not_hide_a_working_ipv4(monkeypatch):
    monkeypatch.setattr(checkup, "_handshake", lambda name, ip: "closed" if ":" in ip else "open")
    monkeypatch.setattr(checkup, "_connects", lambda ip, port: False)
    assert checkup.visit("x.com", [f"2404::{i}" for i in range(8)] + [REAL]) == "open"


def test_a_missing_ipv4_address_needs_a_second_opinion(monkeypatch):
    """Tên có IPv4 mà máy chỉ nhận được IPv6: có thể bản ghi IPv4 bị loại vì chữ ký sai."""
    monkeypatch.setattr(checkup, "visit", lambda name, ips: "stranger")
    monkeypatch.setattr(checkup, "ask_public", lambda name: (2, {7}))
    assert checkup.examine("x.com", answered(), ["2404::1"]).public == (2, {7})
    assert checkup.examine("x.com", answered(), [REAL]).public == (2, {7})  # DNS của máy có thể không kiểm tra chữ ký


def test_a_name_with_only_ipv6_is_shown_with_its_real_address(monkeypatch):
    monkeypatch.setattr(checkup, "visit", lambda name, ips: "open")
    monkeypatch.setattr(checkup, "ask_v6", lambda name: ["2404::1"])
    dns = result("NODATA", ROOT, COM)
    facts = checkup.examine("x.com", dns, ["2404::1"])
    assert "The real servers return: 2404::1" in checkup.report("x.com", dns, conclude("x.com", dns, facts), facts)


def test_stale_address_is_compared_with_the_real_one(monkeypatch):
    monkeypatch.setattr(checkup, "visit", lambda name, ips: "open" if ips == [REAL] else "closed")
    facts = checkup.examine("x.com", answered(), ["9.9.9.9"])
    assert (facts.site, facts.real_site) == ("closed", "open")


def test_one_of_several_real_addresses_is_not_a_wrong_address():
    """Tên có hai IP, máy chỉ nhận một và IP đó đang hỏng: DNS của máy không sai."""
    dns = answered()
    dns.answers.append(RR("x.com", A, IN, 60, "57.144.64.2"))
    assert "does not accept connections" in conclude("x.com", dns, Facts([REAL], "closed", "open")).headline


def test_a_lost_packet_is_not_blamed_on_the_computers_dns(monkeypatch):
    seen = iter(["unverified", "open", "open"])  # máy hỏng lần đầu, IP thật mở được, thử lại máy thì cũng mở được
    monkeypatch.setattr(checkup, "visit", lambda name, ips: next(seen))
    facts = checkup.examine("x.com", answered(), ["9.9.9.9"])
    assert conclude("x.com", answered(), facts).tone == "good" and facts.public is None


def test_ede_codes():
    assert checkup._ede_codes(b"\x00\x0a\x00\x02ab" + b"\x00\x0f\x00\x05\x00\x07abc" + b"\x00\x0f\x00\x02\x00\x16") == [7, 22]
    for broken in (b"\x00\x0f", b"\x00\x0f\x00\x02\x00", b"\x00\x0f\x00\x00", b"\x00\x0f\xff\xff"):
        assert checkup._ede_codes(broken) == []


def test_visit_sees_whether_someone_answers():
    with socket.create_server(("127.0.0.1", 0)) as listening:
        port = listening.getsockname()[1]
        assert checkup._connects("127.0.0.1", port)
    assert not checkup._connects("127.0.0.1", port)
    assert checkup.visit("x.com", []) == "closed"


def test_plain_http_does_not_prove_who_answers(monkeypatch):
    """Cổng 443 không nối được mà cổng 80 được: có thể máy bị dẫn sang server khác, nên phải so với IP thật."""
    def refuse(*args):
        raise ConnectionRefusedError
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(checkup, "_connects", lambda ip, port: port == 80)
    assert checkup.visit("x.com", ["9.9.9.9"]) == "unverified"


@pytest.mark.parametrize("tries, seen", [
    (["closed", "open"], "open"), (["unverified", "expired"], "expired"), (["closed", "cut"], "cut"),
    (["unverified", "closed"], "unverified"), (["closed", "closed"], "closed"),
])
def test_one_lost_packet_does_not_decide(monkeypatch, tries, seen):
    left = list(tries)
    monkeypatch.setattr(checkup, "_handshake", lambda name, ip: left.pop())
    monkeypatch.setattr(checkup, "_connects", lambda ip, port: False)
    assert checkup.visit("x.com", [REAL]) == seen


def test_machine_that_cannot_find_the_name(monkeypatch):
    def fail(*args, **kwargs):
        raise socket.gaierror(11001, "không tìm ra")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    assert checkup.ask_machine("x.com") == []


def test_resolver_never_asks_the_operating_system():
    """Yêu cầu của đề bài: việc nhờ hệ điều hành chỉ được nằm ở checkup.py."""
    for path in Path(checkup.__file__).with_name("resolver").glob("*.py"):
        assert not re.search(r"getaddrinfo\(|gethostby|create_connection\(|import checkup", path.read_text("utf-8")), path


@pytest.mark.live
@pytest.mark.parametrize("site, code, headline", [
    ("https://vnexpress.net/thoi-su", 0, "DNS is fine"),
    ("rrsig-exp-all.extended-dns-errors.com", 1, "bad DNSSEC signature"),
])
def test_real_sites(capsys, site, code, headline):
    assert checkup.main([site]) == code
    assert headline in capsys.readouterr().out
