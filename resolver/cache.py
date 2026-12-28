"""Cache theo TTL: bản ghi, câu trả lời phủ định, và lỗi phân giải."""

import time
from dataclasses import dataclass, replace

from .message import A, NS, parent

# Độ tin cậy (RFC 2181 mục 5.4.1). REFERRAL là NS và glue do zone cha đưa: chỉ dùng
# để biết hỏi server nào tiếp theo, không được trả về như câu trả lời.
REFERRAL, ANSWER = 1, 2

MAX_TTL = 86400  # 1 ngày
MAX_NEGATIVE_TTL = 3600
FAILURE_TTL = 5  # RFC 9520 cho phép từ 1 giây tới 5 phút
MAX_ENTRIES = 10_000


@dataclass
class Entry:
    kind: str  # ANSWER, NXDOMAIN, NODATA hoặc SERVFAIL
    expires: float
    rank: int = ANSWER
    records: tuple = ()
    detail: str = ""  # lý do, nếu là SERVFAIL


class Cache:
    """clock nhận từ ngoài để test được việc hết hạn mà không cần chờ."""

    def __init__(self, clock=time.monotonic, max_entries=MAX_ENTRIES):
        self.clock = clock
        self.max_entries = max_entries
        self.entries = {}  # (tên, loại) -> Entry; NXDOMAIN dùng loại None vì đúng với mọi loại

    def get(self, name, qtype):
        """Entry trả lời được cho (name, qtype), hoặc None. TTL trong đó đã được đếm lùi."""
        entry = self._missing(name) or self._live((name, qtype))
        if entry is None or entry.rank < ANSWER:
            return None
        return replace(entry, records=self._aged(entry))

    def put(self, records, rank):
        """Lưu các bản ghi, gom theo (tên, loại)."""
        rrsets = {}
        for rr in records:
            rrsets.setdefault((rr.name, rr.type), []).append(rr)
        for key, rrset in rrsets.items():
            old = self._live(key)
            if old and old.rank > rank:
                continue  # glue không được ghi đè dữ liệu từ authoritative server
            ttl = min(MAX_TTL, *(rr.ttl for rr in rrset))
            self._store(key, Entry("ANSWER", self.clock() + ttl, rank, tuple(rrset)), ttl)

    def put_negative(self, name, qtype, kind, ttl):
        """Lưu kết quả NXDOMAIN hoặc NODATA (RFC 2308)."""
        ttl = min(ttl, MAX_NEGATIVE_TTL)
        key = (name, None if kind == "NXDOMAIN" else qtype)
        self._store(key, Entry(kind, self.clock() + ttl), ttl)

    def put_failure(self, name, qtype, detail):
        """Nhớ rằng vừa phân giải thất bại, để không dồn dập hỏi lại (RFC 9520)."""
        self._store((name, qtype), Entry("SERVFAIL", self.clock() + FAILURE_TTL, detail=detail), FAILURE_TTL)

    def closest_zone(self, name):
        """(zone, {tên NS: [IP]}) của zone sâu nhất chứa name đã biết NS và IP, hoặc None.

        Bỏ qua zone không còn IP nào. Nếu không, muốn hỏi zone đó phải tìm IP của NS,
        mà NS thường nằm ngay trong zone đó, thành ra phụ thuộc vòng.
        """
        zone = name
        while zone:
            entry = self._live((zone, NS))
            if entry and entry.records:
                servers = {rr.data: self._ips(rr.data) for rr in entry.records}
                if any(servers.values()):
                    return zone, servers
            zone = parent(zone)
        return None

    def _missing(self, name):
        """Entry NXDOMAIN của name hoặc của một tên phía trên nó: dưới tên không tồn tại thì không có gì (RFC 8020)."""
        while name:
            entry = self._live((name, None))
            if entry:
                return entry
            name = parent(name)
        return None

    def _ips(self, name):
        entry = self._live((name, A))
        return [rr.data for rr in entry.records] if entry else []

    def _live(self, key):
        entry = self.entries.get(key)
        return entry if entry and entry.expires > self.clock() else None

    def _aged(self, entry):
        """Bản ghi với TTL bằng thời gian còn lại."""
        left = int(entry.expires - self.clock())
        return tuple(replace(rr, ttl=left) for rr in entry.records)

    def _store(self, key, entry, ttl):
        if ttl <= 0:
            return  # TTL 0: chỉ dùng cho lần hỏi hiện tại
        self.entries.pop(key, None)  # để mục mới nằm cuối dict
        if len(self.entries) >= self.max_entries:
            now = self.clock()
            self.entries = {k: e for k, e in self.entries.items() if e.expires > now}
            while len(self.entries) >= self.max_entries:
                del self.entries[next(iter(self.entries))]  # bỏ mục lưu lâu nhất
        self.entries[key] = entry
