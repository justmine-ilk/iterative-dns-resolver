"""Khám một trang web không mở được: lỗi ở đâu, nên làm gì, báo cho ai.

    python -m checkup tiki.vn
    python -m checkup https://www.facebook.com/groups

Resolver trong resolver/ chỉ biết các server DNS thật nói gì. Người dùng còn cần biết máy của họ nhận được
gì, nên file này so ba thứ:
    1. câu trả lời của các server thật (resolver tự viết)
    2. câu trả lời mà trình duyệt trên máy này nhận được (hỏi hệ điều hành, chỉ để so sánh)
    3. có mở được kết nối tới trang web không
Kết quả của bước 2 và 3 không bao giờ được đưa ngược vào resolver.
"""

import argparse
import ipaddress
import re
import secrets
import socket
import ssl
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as LateError  # trước Python 3.11 nó khác TimeoutError thường
from dataclasses import dataclass, field

from resolver.diagnose import culprit, diagnose, levels
from resolver.iterative import Resolver
from resolver.message import AAAA, NOERROR, OPT, SERVFAIL, A, DNSFormatError, build_query, clean_name, parse

PUBLIC = "1.1.1.1"
ONLINE_TEST = ("1.1.1.1", "8.8.8.8")
SIGNATURE_ERRORS = range(5, 13)  # các mã EDE nói về chữ ký DNSSEC (RFC 8914 mục 4)
MACHINE_WAIT = 8  # giây
CONNECT_WAIT = 5


@dataclass
class Facts:
    """Những gì đo được từ máy này, ngoài resolver."""

    machine: list = field(default_factory=list)  # IP mà hệ điều hành trả về, rỗng nếu nó không tìm ra
    site: str = ""  # kết quả nối tới các IP đó, xem visit()
    real_site: str = ""  # như trên, với IP do resolver tìm ra, chỉ thử khi site khác "open"
    public: tuple | None = None  # (RCODE, {mã EDE}) của 1.1.1.1, chỉ hỏi khi máy không tìm ra hoặc không mở được trang
    real_v6: list | None = None  # IPv6 do resolver tìm ra, chỉ hỏi khi tên không có IPv4. None: chưa biết
    online: bool | None = None  # còn ra được Internet không, chỉ thử khi không tới được root


# ---------------------------------------------------------------- đo


def ask_machine(name):
    """IP mà trình duyệt trên máy này sẽ nhận được."""
    pool = ThreadPoolExecutor(1)
    try:
        found = pool.submit(socket.getaddrinfo, name, None, type=socket.SOCK_STREAM).result(MACHINE_WAIT)
    except (OSError, LateError, UnicodeError):
        return []
    finally:
        pool.shutdown(wait=False)
    return sorted(dict.fromkeys(item[4][0] for item in found), key=lambda ip: ":" in ip)  # IPv4 trước


def ask_v6(name):
    """IPv6 của tên, theo các server thật. None nếu không hỏi được."""
    result = Resolver().resolve(name, AAAA)
    return None if result.status == "SERVFAIL" else [rr.data for rr in result.answers]


def ask_public(name):
    """Hỏi ý kiến thứ hai: 1.1.1.1 có kiểm tra DNSSEC và nói rõ lý do lỗi (EDE)."""
    query = bytearray(build_query(name, A, secrets.randbelow(65536)))
    query[2] |= 1  # RD=1: nhờ nó tìm hộ
    for _ in range(2):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(4)
                sock.connect((PUBLIC, 53))
                sock.send(query)
                reply = parse(sock.recv(65535))
        except (OSError, DNSFormatError):
            continue
        if reply.id == struct.unpack_from("!H", query)[0]:
            return reply.rcode, {code for rr in reply.additional if rr.type == OPT for code in _ede_codes(rr.data)}
    return None


def _ede_codes(options):
    """Đọc các option EDE (mã 15) trong bản ghi OPT. Mỗi option: mã, độ dài, dữ liệu."""
    codes, offset = [], 0
    while offset + 4 <= len(options):
        code, length = struct.unpack_from("!2H", options, offset)
        if code == 15 and length >= 2 and offset + 6 <= len(options):
            codes.append(struct.unpack_from("!H", options, offset + 4)[0])
        offset += 4 + length
    return codes


def visit(name, ips):
    """Thử mở kết nối tới trang web, không tải nội dung.

    "open": đúng là trang này. "unverified": có server trả lời nhưng chưa xác minh được nó là ai.
    "expired": chứng chỉ hết hạn. "stranger": chứng chỉ của tên khác. "cut": kết nối bị ngắt khi đang bắt tay TLS.
    "closed": không server nào nhận kết nối.
    """
    if not ips:
        return "closed"
    v4, v6 = [ip for ip in ips if ":" not in ip], [ip for ip in ips if ":" in ip]
    ips = [*v4[:2], *v6[:2], *v4[2:], *v6[2:]][:4]  # luôn thử cả hai loại, vì nhiều mạng hỏng IPv6
    pool = ThreadPoolExecutor(9)
    try:
        # Mỗi IP thử hai lần cùng lúc, vì mất vài gói tin cũng đủ làm hỏng một lần.
        tries = [pool.submit(_handshake, name, ip) for ip in ips * 2]
        plain = pool.submit(_connects, ips[0], 80)
        found = set()
        for one in as_completed(tries):
            if one.result() == "open":
                return "open"
            found.add(one.result())
        if found == {"closed"} and plain.result():
            return "unverified"  # chỉ có HTTP thường, không chứng minh được server là ai
        return next(kind for kind in ("expired", "stranger", "cut", "unverified", "closed") if kind in found)
    finally:
        pool.shutdown(wait=False)


def _handshake(name, ip):
    try:
        sock = socket.create_connection((ip, 443), CONNECT_WAIT)
    except OSError:
        return "closed"
    with sock:
        try:
            ssl.create_default_context().wrap_socket(sock, server_hostname=name).close()
        except ssl.SSLCertVerificationError as error:
            return {10: "expired", 62: "stranger"}.get(error.verify_code, "unverified")  # mã của OpenSSL
        except TimeoutError:
            return "unverified"
        except OSError:
            return "cut"
    return "open"


def _connects(ip, port):
    try:
        socket.create_connection((ip, port), CONNECT_WAIT).close()
    except OSError:
        return False
    return True


def examine(name, result, machine):
    """Đo thêm những gì cần để kết luận. machine là kết quả của ask_machine()."""
    facts = Facts(machine)
    real = [rr.data for rr in result.answers if rr.type == A]
    if machine:
        facts.site = visit(name, machine)
        if facts.site != "open":
            facts.real_site = visit(name, [ip for ip in real if ip not in machine])
        if facts.real_site == "open":  # sắp kết luận DNS của máy sai, nên thử lại một lần phòng khi chỉ mất gói
            facts.site = visit(name, machine)
    if real and facts.site != "open":  # DNS của máy có thể không kiểm tra chữ ký DNSSEC, 1.1.1.1 thì có
        facts.public = ask_public(name)
    if result.status == "NODATA":
        facts.real_v6 = ask_v6(name)
    if culprit(result) == ("network", "") and facts.site != "open":
        facts.online = any(_connects(ip, 443) for ip in ONLINE_TEST)
    return facts


# ---------------------------------------------------------------- kết luận


@dataclass
class Finding:
    tone: str  # "good": trang dùng được, "bad": có chỗ hỏng, "": tên không tồn tại
    headline: str
    reason: str = ""
    advice: str = ""
    call: str = ""  # cần báo cho ai
    culprit: tuple | None = None  # (kiểu lỗi, zone), như diagnose.culprit(), thêm "machine", "site" và "signature"


NO_FIX = "Nothing to fix on your computer. Wait, or reach them another way."
CHANGE_DNS = "Change this computer's DNS to 1.1.1.1 or 8.8.8.8. On Windows, also run ipconfig /flushdns."


def conclude(name, result, facts=None):
    """Kết luận từ câu trả lời của server thật và từ facts. facts=None khi chỉ xét DNS, ví dụ lúc giả lập."""
    bad_signature = facts and _bad_signature(facts.public)
    if facts and facts.machine and not bad_signature:
        finding = _machine_found(name, result, facts)
        if culprit(result) == ("network", "") and finding.headline.startswith("DNS is fine"):  # chưa hỏi được ai thì chưa thể nói vậy
            finding.headline = finding.headline.replace("DNS is fine, but", "DNS could not be checked, and")
            finding.reason += " This network blocks direct DNS questions, so the address your computer gets may be wrong."
            finding.call, finding.culprit = "your network administrator", culprit(result)
        real = {rr.data for rr in result.answers if rr.type == A}
        if real and not real & set(facts.machine) and finding.headline.startswith("DNS is fine, but the "):
            finding.headline = finding.headline.replace("DNS is fine, but the ", "The ")
            finding.reason += " Your computer gets a different address from the real servers. Large sites do this normally, so it may not be the cause."
    elif facts and result.status == "NOERROR":
        finding = _machine_did_not_find(name, result, facts)
    elif facts and result.status == "NODATA" and facts.real_v6:
        finding = Finding("bad", f"{name} only has IPv6, and your computer finds no address for it.",
                          f"Its DNS servers answer normally with {facts.real_v6[0]}.",
                          "Try again on mobile data. Your network may not support IPv6.")
    elif facts and result.status == "NODATA":
        finding = Finding("", f"{name} exists, but no website is attached to it.",
                          "Its DNS servers answer normally, there is just no address." if facts.real_v6 == [] else
                          "Its DNS servers answer normally, there is just no IPv4 address.", "Try adding or removing www.")
    else:
        finding = _dns_only(result, facts)
    for part in ("headline", "reason", "call"):
        setattr(finding, part, getattr(finding, part).replace(name, readable(name)))
    return finding


def _bad_signature(public):
    """1.1.1.1 có từ chối vì chữ ký DNSSEC không. Mã EDE đi kèm một câu trả lời bình thường chỉ là ghi chú."""
    return bool(public) and public[0] == SERVFAIL and bool(public[1] & set(SIGNATURE_ERRORS))


def readable(name):
    """'xn--bnhm-5na3e.vn' -> 'bánhmì.vn', vì không ai nhận ra dạng xn--."""
    try:
        return name.encode("ascii").decode("idna")
    except UnicodeError:
        return name


def _machine_found(name, result, facts):
    real = [rr.data for rr in result.answers if rr.type == A]
    shown = facts.machine[0]
    # Server thật nói tên này không có loại địa chỉ mà máy nhận được.
    only_here = result.status == "NODATA" and (":" not in shown or facts.real_v6 == [])
    if result.status == "NXDOMAIN" or only_here:
        return Finding("good" if facts.site == "open" else "bad", f"{name} {'has this address' if only_here else 'exists'} only on your computer or network.",
                       f"Internet DNS {'does not know' if not only_here else 'has no IPv4 address for' if facts.real_v6 != [] else 'has no address for'} this name, but your computer gets {shown}.",
                       "If this is not an internal site, check the hosts file and this computer's DNS.",
                       "" if facts.site == "open" else "your network administrator", None if facts.site == "open" else ("machine", ""))

    if real and _is_local(real[0]):
        return Finding("", f"{name} points to your own computer.", f"The real servers also return {real[0]}, so DNS is fine.",
                       "This name is meant for testing software locally, it is not a website.")
    dead_address = facts.site == "closed" and facts.real_site not in ("", "closed")  # ở địa chỉ thật có server trả lời
    other = not set(real) & set(facts.machine)
    if real and other and (_is_local(shown) or (facts.site != "open" and facts.real_site == "open") or dead_address):
        return Finding("bad", "Your computer's DNS gives a wrong address.",
                       f"The real servers say {real[0]}, but your computer gets {shown}. The cause may be the hosts file, an old cache, "
                       "or a provider that blocks this site.", f"Look for {name} in the hosts file. If it is not there: {CHANGE_DNS[0].lower()}{CHANGE_DNS[1:]}", "your Internet provider or network administrator", ("machine", ""))
    found = culprit(result)
    if result.status == "SERVFAIL" and facts.site != "open" and not (found == ("network", "") and facts.online):
        return _dns_only(result, facts)  # máy chỉ còn nhớ địa chỉ cũ, chỗ hỏng vẫn là DNS hoặc mạng
    if facts.site == "closed" and result.status == "NODATA":
        return Finding("bad", "This site only has IPv6, and your computer cannot reach it.", f"DNS is fine: the address is {shown}.",
                       "Try again on mobile data. Your network may not support IPv6.", culprit=("site", ""))
    if facts.site == "cut":
        return Finding("bad", "DNS is fine, but the secure connection gets cut.",
                       f"{shown} accepts the connection, then drops it. The site may be failing, or this network blocks it.",
                       "Try again on mobile data. If that works, this network blocks the site.",
                       f"your network administrator, or the owner of {name}", ("site", ""))
    if facts.site == "closed":
        return Finding("bad", "DNS is fine, but the website does not accept connections.",
                       f"Tried ports 443 and 80 of {shown}.",
                       "Try again on mobile data. If it still fails, the site is down and you can only wait.",
                       f"the owner of {name}", ("site", ""))
    if facts.site == "expired":
        return Finding("bad", "DNS is fine, but the site's security certificate has expired.",
                       "Browsers block sites with an expired certificate.",
                       "Check your computer's clock first. If it is right, the site is at fault: do not type a password.",
                       f"the owner of {name}", ("site", ""))
    if facts.site == "stranger":
        return Finding("bad", "DNS is fine, but the web server shows a certificate for another name.",
                       f"The server at {shown} cannot prove it is {name}, so browsers show a warning.",
                       "Do not type a password on this site. Try again on mobile data.", f"the owner of {name}", ("site", ""))

    if facts.site == "unverified":
        return Finding("", "DNS is fine, but the website could not be verified.",
                       f"A server answers at {shown}, but too slowly, or without a certificate this computer accepts.",
                       "Try again in a few minutes, or compare with mobile data.")

    if found == ("network", ""):
        return Finding("good", "The site still opens.",
                       "This network blocks direct questions to the root servers, so the levels cannot be shown. Your computer's own DNS works.")
    if result.status == "SERVFAIL":
        return Finding("good", "Your computer still reaches the site, but the site's DNS is broken.",
                       f"{diagnose(result)[0]} Your computer's DNS may still remember the old address, so the site may disappear soon.",
                       call=_owner(found), culprit=found)
    return Finding("good", "DNS is fine and your computer can reach the website.",
                   "Your computer and the real servers both find an address, and the web server answers.",
                   "If the page still does not show: reload, try a private window, turn off any VPN. If it still fails, the website is at fault.")


def _machine_did_not_find(name, result, facts):
    rcode, bad_signature = facts.public and facts.public[0], _bad_signature(facts.public)
    zone = result.steps[-1].zone
    if bad_signature and result.chain:
        # Tên đi qua CNAME nên chữ ký sai có thể nằm ở bất kỳ zone nào trên đường đi.
        return Finding("bad", "Bad DNSSEC signature, on this name or on the name it points to.",
                       f"{name} is an alias of {result.chain[-1].data}. The servers answer, but {PUBLIC} checks the signature and refuses.",
                       NO_FIX, f"the owner of {name}")
    if bad_signature:
        return Finding("bad", f"Broken at {zone}: bad DNSSEC signature.",
                       f"The servers answer, but {PUBLIC} checks the signature and refuses."
                       + ("" if any(":" not in ip for ip in facts.machine) else " Your computer's DNS does not accept it either."),
                       NO_FIX, f"the operator of {zone}", ("signature", zone))
    if rcode == NOERROR:
        return Finding("bad", "Broken at the DNS server your computer uses.",
                       f"The real servers and {PUBLIC} all find {name}. Only your computer's DNS does not.",
                       CHANGE_DNS, "your Internet provider or network administrator", ("machine", ""))
    if rcode is not None:
        return Finding("bad", f"DNS for {name} works only some of the time.",
                       f"This tool found an address, but your computer and {PUBLIC} did not.", NO_FIX, f"the operator of {zone}")
    return Finding("bad", "Your computer finds no address, although the real servers answer.",
                   f"Your computer's DNS is probably at fault. {PUBLIC} could not be asked to double-check.",
                   CHANGE_DNS, "your Internet provider or network administrator", ("machine", ""))


def _dns_only(result, facts):
    headline, reason = diagnose(result)
    found = culprit(result)
    if result.status == "NOERROR":
        return Finding("good", headline, reason)
    if result.status == "NXDOMAIN":
        last = result.steps[-1]
        if result.chain:
            return Finding("bad", headline, reason, NO_FIX, f"the owner of {result.steps[0].name}", found)
        return Finding("", headline, reason, "If it used to work, the domain may have expired." if last.server and "." not in last.zone else "", culprit=found)
    if result.status == "NODATA":
        return Finding("", headline, reason)
    if found is None:
        return Finding("bad", headline, reason, "Try again in a few minutes.")
    if found[0] != "network":
        return Finding("bad", headline, reason, NO_FIX, _owner(found), found)
    if facts and facts.online is False and facts.site in ("", "closed"):
        return Finding("bad", "Your computer has no Internet.", "Neither the root DNS servers nor 1.1.1.1 and 8.8.8.8 can be reached.",
                       "Check the Wi-Fi or the cable, then restart the router.", "your Internet provider", found)
    if facts and facts.online:
        reason = "The Internet works, but this network does not let DNS through."
        if not facts.machine:
            reason += " Your computer cannot find this name either, so also check the spelling."
    return Finding("bad", headline, reason, "Try another network, such as mobile data. If that works, this network is the cause.",
                   "your network administrator", found)


def _owner(found):
    return f"the operator of {found[1]}" if found and found[1] else ""


def _is_local(ip):
    address = ipaddress.ip_address(ip.split("%")[0])
    return address.is_loopback or address.is_unspecified


# ---------------------------------------------------------------- báo cáo


def report(name, result, finding, facts=None):
    """Bản tóm tắt để chép gửi cho người sửa: có giờ, có IP của từng server."""
    lines = [f"Site: {readable(name)}", f"Time: {time.strftime('%H:%M %d/%m/%Y (UTC%z)')}", f"Conclusion: {finding.headline}"]
    if finding.reason:
        lines.append(f"Reason: {finding.reason}")
    if finding.advice:
        lines.append(f"What to do: {finding.advice}")
    if finding.call:
        lines.append(f"Contact: {finding.call}")
    lines.append("Asked:")
    for level in levels(result.steps):
        states = (("answered", level.good), ("silent", level.silent), ("refused or failed", level.refused))
        lines.append(f"  {level.zone or 'root'}: " + "; ".join(f"{what} {', '.join(sorted(ips))}" for what, ips in states if ips))
    real = [rr.data for rr in result.answers if rr.type == A] or (facts and facts.real_v6) or []
    lines.append(f"The real servers return: {', '.join(real) or result.status}")
    if facts:
        lines.append(f"This computer gets: {', '.join(facts.machine) or 'no address found'}")
    return "\n".join(lines)


def website_name(text):
    """Tên miền trong thứ người dùng gõ hoặc dán, có thể là cả đường link."""
    name = clean_name(text)
    if not re.fullmatch(r"[a-z0-9_.-]*", name):  # có dấu cách hoặc ký tự lạ
        raise DNSFormatError("this is not the name of a website, a correct one looks like tiki.vn")
    if "." not in name:
        raise DNSFormatError(f"'{name}' has no ending, for example {name}.com" if name else "type the name of a website")
    return name


def check(text):
    name = website_name(text)
    with ThreadPoolExecutor(1) as pool:
        machine = pool.submit(ask_machine, name)
        result = Resolver().resolve(name)
        facts = examine(name, result, machine.result())
    finding = conclude(name, result, facts)
    return finding, report(name, result, finding, facts)


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(prog="python -m checkup", description="Find out why a website does not open")
    parser.add_argument("site", help="name or link of the site, for example tiki.vn")
    try:
        finding, text = check(parser.parse_args(argv).site)
    except DNSFormatError as error:
        parser.error(str(error))
    print(text)
    return 0 if finding.tone == "good" else 1


if __name__ == "__main__":
    sys.exit(main())
