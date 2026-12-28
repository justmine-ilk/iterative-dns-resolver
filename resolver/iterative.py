"""Phân giải tên miền kiểu iterative: tự đi từ root xuống TLD rồi tới authoritative server."""

import random
from collections import Counter
from dataclasses import dataclass, field, replace

from . import cache as caching
from . import transport
from .message import A, CNAME, IN, NOERROR, NS, NXDOMAIN, SOA, is_subdomain, normalize
from .roots import ROOT_SERVERS

# Hai giới hạn dưới tính cho một lần resolve, gồm cả các lần tìm IP của NS. Chạm giới hạn thì
# không hỏi thêm server nào, nhưng lần hỏi đang dở vẫn chạy nốt (tối đa 3 truy vấn).
MAX_QUERIES = 64
MAX_SECONDS = 15
MAX_TRIES = 13  # số lần thử cho mỗi zone, đủ để hỏi mỗi root server một lần
MAX_CNAMES = 10
MAX_DEPTH = 4  # số tầng "muốn hỏi NS này thì phải tìm IP của nó trước"


class ResolutionError(Exception):
    """Không tìm được câu trả lời."""


class ZoneFailed(ResolutionError):
    """Không server nào của một zone trả lời được."""

    def __init__(self, message, zone):
        super().__init__(message)
        self.zone = zone


class BudgetExceeded(ResolutionError):
    """Đã dùng hết MAX_QUERIES truy vấn hoặc MAX_SECONDS giây."""


class CachedFailure(ResolutionError):
    """Vừa thất bại cách đây vài giây, chưa hỏi lại."""


@dataclass
class Outcome:
    """Ý nghĩa của một gói trả lời."""

    kind: str  # ANSWER, CNAME, REFERRAL, NXDOMAIN, NODATA hoặc LAME
    name: str  # tên đang nói tới, sau khi đi theo các CNAME có trong gói
    cnames: list = field(default_factory=list)  # các CNAME đã đi qua
    answers: list = field(default_factory=list)  # bản ghi cần tìm, nếu là ANSWER
    zone: str = ""  # zone con được chỉ tới, nếu là REFERRAL
    servers: dict = field(default_factory=dict)  # REFERRAL: {tên NS: [IP lấy từ glue]}
    delegation: list = field(default_factory=list)  # REFERRAL: các bản ghi NS và glue, để lưu cache
    negative_ttl: int = 0  # NXDOMAIN, NODATA: thời gian được lưu cache


@dataclass
class Step:
    """Một lần hỏi server hoặc đọc cache (ns là "cache"), để in trace và làm thống kê."""

    depth: int  # 0 là tên người dùng hỏi, từ 1 trở lên là đi tìm IP của NS
    zone: str
    ns: str
    server: str
    name: str
    type: int
    kind: str  # như Outcome.kind, hoặc TIMEOUT, ERROR
    replies: list = field(default_factory=list)  # mọi Reply đã nhận, kể cả gói bị bỏ vì TC=1, FORMERR
    detail: str = ""


@dataclass
class Result:
    status: str  # NOERROR, NXDOMAIN, NODATA hoặc SERVFAIL
    answers: list
    chain: list  # các bản ghi CNAME đã đi qua, theo thứ tự
    steps: list
    queries: int  # số truy vấn đã gửi, tính cả lần hỏi lại qua TCP
    error: str = ""
    failed_zone: str | None = None  # zone đang kẹt, nếu SERVFAIL vì không lấy được câu trả lời từ server của nó


def classify(message, name, qtype, zone):
    """Gói trả lời của một server thuộc zone có ý nghĩa gì. Thứ tự kiểm tra: PLAN.md mục 6.3."""
    # Chỉ xét class IN. Bản ghi thuộc class khác không có ý nghĩa ở đây, và data của nó là bytes thô.
    message = replace(
        message,
        answer=[rr for rr in message.answer if rr.cls == IN],
        authority=[rr for rr in message.authority if rr.cls == IN],
        additional=[rr for rr in message.additional if rr.cls == IN],
    )
    outcome = _classify(message, name, qtype, zone)
    # AA=0 và RA=1: đây là lời đáp của một recursive resolver, không phải authoritative server.
    if outcome.kind != "REFERRAL" and message.ra and not message.aa:
        return Outcome("LAME", name)
    return outcome


def _classify(message, name, qtype, zone):
    if message.rcode not in (NOERROR, NXDOMAIN):
        return Outcome("LAME", name)

    # Đi theo CNAME ngay trong gói. Ra khỏi zone thì dừng, vì server này
    # không có thẩm quyền nói về tên nằm ngoài zone của nó.
    cnames = []
    while is_subdomain(name, zone):
        records = [rr for rr in message.answer if rr.name == name]
        answers = [rr for rr in records if rr.type == qtype]
        if answers:
            return Outcome("ANSWER", name, cnames, answers)
        alias = next((rr for rr in records if rr.type == CNAME), None)
        if alias is None or alias in cnames:
            break
        cnames.append(alias)
        name = alias.data

    if message.rcode == NXDOMAIN and is_subdomain(name, zone):
        return Outcome("NXDOMAIN", name, cnames, negative_ttl=_negative_ttl(message, name, zone))
    if cnames:
        return Outcome("CNAME", name, cnames)

    # Chỉ nhận referral đi xuống sâu hơn, nhờ vậy việc đi từ root luôn kết thúc.
    child = next(
        (rr.name for rr in message.authority
         if rr.type == NS and rr.name != zone
         and is_subdomain(rr.name, zone) and is_subdomain(name, rr.name)),
        None,
    )
    if child is not None:
        return _referral(message, name, child, zone)

    if message.aa or _soa(message, name, zone):
        return Outcome("NODATA", name, negative_ttl=_negative_ttl(message, name, zone))
    return Outcome("LAME", name)


def _soa(message, name, zone):
    """Bản ghi SOA mà server của zone được phép dùng để nói về name, hoặc None."""
    return next(
        (rr for rr in message.authority
         if rr.type == SOA and is_subdomain(name, rr.name) and is_subdomain(rr.name, zone)),
        None,
    )


def _negative_ttl(message, name, zone):
    """RFC 2308 mục 5: nhỏ hơn trong TTL của SOA và trường MINIMUM. Không có SOA thì không lưu."""
    soa = _soa(message, name, zone)
    return min(soa.ttl, soa.data.minimum) if soa else 0


def _referral(message, name, child, zone):
    """Các NS của child kèm IP lấy từ glue. NS thiếu glue thì có danh sách rỗng."""
    delegation = [rr for rr in message.authority if rr.type == NS and rr.name == child]
    servers = {rr.data: [] for rr in delegation}
    for rr in message.additional:
        # Chỉ tin glue của đúng các NS trên, và nằm trong zone của server vừa trả lời.
        # Nếu không, một server xấu có thể gán IP tùy ý cho tên của người khác.
        if rr.type == A and rr.name in servers and is_subdomain(rr.name, zone):
            servers[rr.name].append(rr.data)
            delegation.append(rr)
    return Outcome("REFERRAL", name, zone=child, servers=servers, delegation=delegation)


class Resolver:
    """exchange và shuffle nhận từ ngoài để test không cần mạng và không ngẫu nhiên."""

    def __init__(self, exchange=transport.exchange, cache=None, *, roots=ROOT_SERVERS,
                 shuffle=random.shuffle, edns_size=1232, timeout=2.0):
        self.exchange = exchange
        self.cache = caching.Cache() if cache is None else cache  # dùng chung cho mọi lần resolve
        self.roots = roots
        self.shuffle = shuffle
        self.edns_size = edns_size
        self.timeout = timeout

    def resolve(self, name, qtype=A):
        """Trả về Result. Tên viết sai định dạng thì ném DNSFormatError."""
        name = normalize(name)
        lookup = _Lookup(self)
        chain, failed_zone, first_failure = [], None, None
        try:
            try:
                status, answers = lookup.run(name, qtype, 0, chain)
            except (BudgetExceeded, CachedFailure):
                raise
            except ResolutionError as exc:
                if not lookup.used_cached_zone:
                    raise
                first_failure = getattr(exc, "zone", None)
                # NS trong cache có thể đã cũ, ví dụ tên miền vừa đổi nhà cung cấp DNS.
                # Thử lại đúng một lần, đi từ root.
                lookup.skip_cached_zones = True
                chain.clear()
                status, answers = lookup.run(name, qtype, 0, chain)
            error = ""
        except ResolutionError as exc:
            status, answers, error = "SERVFAIL", [], str(exc)
            # Hết lượt giữa chừng khi thử lại thì chỗ hỏng vẫn là zone đã hỏng ở lần đầu.
            failed_zone = first_failure or lookup.zone if isinstance(exc, BudgetExceeded) else getattr(exc, "zone", None)
            if not isinstance(exc, CachedFailure):  # đừng gia hạn mãi một lỗi cũ
                self.cache.put_failure(name, qtype, error)
        return Result(status, answers, chain, lookup.steps, lookup.queries, error, failed_zone)


class _Lookup:
    """Trạng thái của một lần resolve, dùng chung cho cả các lần tìm IP của NS."""

    def __init__(self, resolver):
        self.resolver = resolver
        self.cache = resolver.cache
        self.steps = []
        self.queries = 0
        self.names = 0  # số tên đã đi tìm, kể cả tên của NS
        self.active = set()  # các (tên, loại) đang tìm dở, để phát hiện NS phụ thuộc vòng
        self.timeouts = Counter()  # IP -> số lần timeout
        self.deadline = self.cache.clock() + MAX_SECONDS
        self.zone = None  # zone đang hỏi cho chính tên người dùng cần, không phải cho tên của NS
        self.learned = set()  # các zone vừa học được trong lần này, chắc chắn chưa cũ
        self.used_cached_zone = False
        self.skip_cached_zones = False

    def run(self, name, qtype, depth, chain):
        """Tìm một tên, đi theo CNAME nếu có. Ghi các CNAME vào chain, trả về (status, answers)."""
        # Đếm cả số tên, vì một server xấu có thể bắt ta đi tìm rất nhiều NS mà không tốn truy vấn nào.
        self.names += 1
        if self.names > MAX_QUERIES:
            raise BudgetExceeded(f"more than {MAX_QUERIES} names to look up")
        key = (name, qtype)
        if key in self.active:
            raise ResolutionError(f"the name servers depend on each other in a loop around {name}")
        self.active.add(key)
        try:
            seen = {name}
            while True:
                outcome = self.from_cache(name, qtype, depth) or self.walk_down(name, qtype, depth)
                for rr in outcome.cnames:
                    chain.append(rr)
                    if rr.data in seen:
                        raise ResolutionError(f"CNAME loop at {rr.data}")
                    if len(chain) > MAX_CNAMES:
                        raise ResolutionError(f"more than {MAX_CNAMES} CNAMEs")
                    seen.add(rr.data)
                if outcome.kind != "CNAME":
                    status = "NOERROR" if outcome.kind == "ANSWER" else outcome.kind
                    return status, outcome.answers
                name = outcome.name  # tìm lại từ đầu với tên mới
        finally:
            self.active.discard(key)

    def from_cache(self, name, qtype, depth):
        """Outcome lấy từ cache, hoặc None nếu phải đi hỏi."""
        entry = self.cache.get(name, qtype)
        if entry is None and qtype != CNAME:
            entry = self.cache.get(name, CNAME)
            if entry and entry.kind == "ANSWER":
                alias = entry.records[0]
                outcome = Outcome("CNAME", alias.data, [alias])
            else:
                entry = None
        elif entry:
            outcome = Outcome(entry.kind, name, answers=list(entry.records))
        if entry is None:
            return None

        detail = entry.detail or _describe(outcome)
        self.steps.append(Step(depth, "", "cache", "", name, qtype, outcome.kind, detail=detail))
        if entry.kind == "SERVFAIL":
            raise CachedFailure(entry.detail)
        return outcome

    def walk_down(self, name, qtype, depth):
        """Đi theo các referral tới khi có kết quả khác REFERRAL, rồi lưu cache.

        Bắt đầu từ zone sâu nhất đã có trong cache, chưa có gì thì từ root.
        """
        zone, servers = "", self.resolver.roots
        cached = None if self.skip_cached_zones else self.cache.closest_zone(name)
        if cached:
            zone, servers = cached
            self.used_cached_zone |= zone not in self.learned
        while True:
            outcome = self.ask_zone(name, qtype, zone, servers, depth)
            if outcome.kind == "REFERRAL":
                self.cache.put(outcome.delegation, caching.REFERRAL)
                zone, servers = outcome.zone, outcome.servers
                self.learned.add(zone)
                continue
            self.cache.put(outcome.cnames + outcome.answers, caching.ANSWER)
            if outcome.kind in ("NXDOMAIN", "NODATA"):
                self.cache.put_negative(outcome.name, qtype, outcome.kind, outcome.negative_ttl)
            return outcome

    def ask_zone(self, name, qtype, zone, servers, depth):
        """Hỏi lần lượt các server của zone tới khi có một server trả lời dùng được."""
        if depth == 0:
            self.zone = zone
        tries = 0
        asked = set()  # hai tên NS có thể chung một IP
        timed_out = []
        # Lượt 1: mỗi server một lần. Lượt 2: hỏi lại các server bị timeout, vì UDP có thể mất gói.
        for retry in (False, True):
            for ns, ip in timed_out if retry else self.addresses(servers, depth):
                if ip in asked and not retry:
                    continue
                if ip.startswith(("127.", "0.")):
                    continue  # chính máy này: một zone cấu hình bậy hoặc cố ý trỏ NS về đây
                if self.timeouts[ip] == 2:
                    continue  # đã im lặng hai lần, đừng tốn thêm 2 giây mỗi khi gặp lại nó ở câu hỏi khác
                asked.add(ip)
                tries += 1
                outcome = self.ask_server(name, qtype, zone, ns, ip, depth)
                if outcome is None:
                    if not retry:
                        timed_out.append((ns, ip))
                elif outcome.kind != "LAME":
                    return outcome
                if tries == MAX_TRIES:
                    raise ZoneFailed(f"gave up on zone {zone or '.'} after {tries} tries", zone)
        raise ZoneFailed(f"no server of zone {zone or '.'} could answer for {name or '.'}", zone)

    def addresses(self, servers, depth):
        """Sinh dần (tên NS, IP): NS có glue trước, NS thiếu glue thì đi tìm IP khi cần tới."""
        glued = [(ns, ip) for ns, ips in servers.items() for ip in ips]
        self.resolver.shuffle(glued)  # chia đều tải cho các server
        yield from glued

        if depth == MAX_DEPTH:
            return
        glueless = [ns for ns, ips in servers.items() if not ips]
        self.resolver.shuffle(glueless)
        for ns in glueless:
            try:
                _, answers = self.run(ns, A, depth + 1, [])
            except BudgetExceeded:
                raise
            except ResolutionError:
                continue  # không tìm được IP của NS này, thử NS khác
            for rr in answers:
                yield ns, rr.data

    def ask_server(self, name, qtype, zone, ns, ip, depth):
        """Hỏi một server và ghi lại một Step. Trả về Outcome, hoặc None nếu bị timeout."""
        if self.queries >= MAX_QUERIES:
            raise BudgetExceeded(f"more than {MAX_QUERIES} queries")
        if self.cache.clock() >= self.deadline:
            raise BudgetExceeded(f"more than {MAX_SECONDS} seconds")
        step = Step(depth, zone, ns, ip, name, qtype, "ERROR")
        self.steps.append(step)
        try:
            reply = self.resolver.exchange(
                name, qtype, ip, edns_size=self.resolver.edns_size, timeout=self.resolver.timeout)
        except transport.ServerError as error:
            self.queries += 1 + len(error.earlier)
            step.replies = list(error.earlier)
            step.detail = str(error)
            if isinstance(error, transport.QueryTimeout):
                step.kind = "TIMEOUT"
                self.timeouts[ip] += 1
                return None
            return Outcome("LAME", name)

        step.replies = [*reply.earlier, reply]
        self.queries += len(step.replies)
        outcome = classify(reply.message, name, qtype, zone)
        step.kind = outcome.kind
        step.detail = _describe(outcome)
        if outcome.kind == "LAME":
            m = reply.message
            step.detail = f"unusable, RCODE={m.rcode} AA={int(m.aa)} RA={int(m.ra)}"
        return outcome


def _describe(outcome):
    """Một dòng giải thích kết quả, để in trace."""
    aliases = "".join(f"{rr.name} is an alias of {rr.data}; " for rr in outcome.cnames)
    if outcome.kind == "ANSWER":
        return f"{aliases}{len(outcome.answers)} record{'s' if len(outcome.answers) > 1 else ''} for {outcome.name}"
    if outcome.kind == "CNAME":
        return f"{aliases}now look up the new name"
    if outcome.kind == "REFERRAL":
        with_glue = sum(bool(ips) for ips in outcome.servers.values())
        return f"next zone {outcome.zone}: {len(outcome.servers)} NS, {with_glue} with usable glue"
    if outcome.kind == "NXDOMAIN":
        return f"{aliases}{outcome.name} does not exist"
    if outcome.kind == "NODATA":
        return f"{outcome.name or '.'} exists but has no record of this type"
    return ""
