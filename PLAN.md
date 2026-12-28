# Kế hoạch project: DNS và iterative DNS resolver

Số liệu ghi "đã đo" lấy từ máy này ngày 22/12/2026. DNS thay đổi theo thời gian, nên khi viết báo cáo phải đo lại.

## 1. Mục tiêu

Đề bài yêu cầu ba việc:

1. Chạy `dig +trace` trên một tên miền, bắt gói và chú thích từng bước.
2. Viết resolver bằng UDP socket, không dùng thư viện DNS, tự hỏi root → TLD → authoritative đến khi có IP.
3. So sánh kết quả với `dig` trên ít nhất 5 tên miền.

### Phạm vi theo tầng

Làm xong hẳn một tầng rồi mới lên tầng sau.

| Tầng | Nội dung | Lý do |
|---|---|---|
| **1. Bắt buộc** | A, AAAA, NS, CNAME, MX; referral và glue; NS thiếu glue; CNAME; NXDOMAIN/NODATA; timeout và thử lại; chuyển TCP khi TC=1; cache theo TTL; `--trace` | Phủ hết đề bài và phần lý thuyết |
| **2. Làm tốt** | EDNS(0) 1232 byte; kiểm tra gói trả lời theo RFC 5452; lọc glue ngoài zone; giới hạn tổng số truy vấn; negative cache; cache lỗi | Cách các resolver thật đang làm |
| **3. Chọn một** | Chọn server theo RTT, **hoặc** QNAME minimisation, **hoặc** chạy như DNS server ở cổng 5300 để `dig` hỏi thẳng vào | Điểm nhấn khi trình bày |

**Không làm:** kiểm tra DNSSEC, DoT/DoH, IPv6 transport, xử lý song song. Ghi các mục này vào phần hạn chế của báo cáo.

## 2. Các resolver tốt đang làm gì

| Kỹ thuật | Nguồn | Áp dụng vào project |
|---|---|---|
| EDNS buffer 1232 byte | Mặc định của BIND, Knot và Unbound. RFC 9715 khuyến nghị tối đa 1400 và cho phép nhỏ hơn | Mặc định 1232; có `--no-edns` để demo chuyển TCP |
| Đối chiếu gói trả lời | RFC 5452 mục 9.1: địa chỉ, cổng, ID, tên, class và type đều phải khớp | Gói không khớp thì bỏ qua và **chờ tiếp** đến hết timeout |
| ID và cổng nguồn khó đoán | RFC 5452 mục 9.2 | `secrets.randbelow(65536)`, mỗi truy vấn một socket mới |
| Giới hạn thử lại | RFC 9520 mục 3.1: tối đa 3 truy vấn cho mỗi địa chỉ trên mỗi giao thức | `exchange()` chỉ thử một lượt. `iterative.py` thử lần lượt các server, rồi hỏi lại một lần các server bị timeout. Tối đa 13 lần thử cho mỗi zone, đủ một lượt 13 root server |
| Cache lỗi | RFC 9520 mục 3.2: từ 1 giây đến 5 phút | 5 giây |
| Negative cache | RFC 2308: TTL là min(TTL của SOA, trường MINIMUM) | Giới hạn 3600 giây như Unbound |
| Độ tin cậy dữ liệu | RFC 2181 mục 5.4.1: glue không được trả về như câu trả lời | Lưu `rank` cùng mỗi mục cache |
| Chỉ tin glue trong zone | `harden-glue` của Unbound, mặc định bật | Hàm `in_bailiwick()` |
| Giới hạn khuếch đại | Bài học từ NXNSAttack. Unbound: tối đa 200 truy vấn mỗi yêu cầu, 11 lần đổi CNAME | 64 truy vấn, 15 giây, 10 CNAME, 4 tầng thiếu glue |
| Chọn server theo RTT | Unbound chọn ngẫu nhiên trong nhóm chênh dưới 400 ms, timeout đầu 376 ms, gấp đôi sau mỗi lần lỗi | Tầng 3 |
| QNAME minimisation | RFC 9156: chỉ gửi phần tên server cần biết, khuyến nghị tối đa 10 bước | Tầng 3 |

Các mức 64 truy vấn, 15 giây, 13 lần thử, 4 tầng và 5 giây là lựa chọn của project này, không phải con số trong chuẩn.

**So với bài mẫu:** "Implement DNS in a weekend" dài khoảng 200 dòng Python. Tác giả để CNAME, chống lặp con trỏ nén, cache, EDNS và TCP làm bài tập mở rộng. Các phần đó đều nằm trong tầng 1 và 2 ở đây. Nên đọc để hiểu ý tưởng, rồi tự viết.

## 3. Những gì đã đo được

Đây là các hiện tượng có thật, dùng được ngay trong báo cáo.

**a) Root cắt gói khi không có EDNS (hỏi k-root)**

| Tên hỏi | Không EDNS | EDNS 1232 |
|---|---|---|
| `hust.edu.vn` | 493 byte, **TC=1** | 532 byte, TC=0 |
| `vnexpress.net` | 504 byte, **TC=1** | 835 byte, TC=0 |
| `www.bbc.co.uk` | 507 byte, **TC=1** | 546 byte, TC=0 |
| `example.com` | 505 byte, TC=0, thiếu bớt glue | 836 byte, TC=0 |
| `www.wikipedia.org` | 420 byte, TC=0 | 431 byte, TC=0 |

Điều này minh họa trọn vẹn câu hỏi "khi nào DNS chuyển sang TCP".

**b) `edu.vn` là zone riêng nhưng không hiện trong trace.** Server của `.vn` trả lời AA=1 kèm SOA riêng cho `edu.vn`, tức là nó phục vụ cả hai zone. Vì vậy nó chỉ thẳng tới `hust.edu.vn`. Giám khảo rất dễ hỏi chỗ này.

**c) Cùng bản ghi NS nhưng TTL khác nhau.** Server `.vn` ghi 43200 giây, server của HUST ghi 3600 giây. Theo RFC 2181, bản từ zone con đáng tin hơn.

**d) `vnexpress.net` không có glue.** NS của nó là `ns1.fptonline.vn`, nên phải phân giải tên này trước.

**e) `www.microsoft.com` đi qua 2 CNAME** (edgekey.net rồi akamaiedge.net), bản ghi A cuối có TTL 20 giây.

## 4. Môi trường

Chạy `dig`, `tcpdump` và resolver trong **Ubuntu WSL** để thời gian đo so sánh được với nhau. Đã kiểm tra: WSL hỏi được cả 13 root server và có sẵn Python 3.12.3.

```powershell
wsl -u root -e sh -c "apt update && apt install -y bind9-dnsutils tcpdump python3-pytest"
```

```powershell
git init
```

Wireshark và tshark 5.0.0 đã có tại `C:\Program Files\Wireshark`.

## 5. Kiến thức cần có

Chỉ sang phần sau khi tự làm được cột "Kiểm tra".

| Kỹ năng | Học ở đâu | Kiểm tra |
|---|---|---|
| Phân cấp DNS, recursive và iterative | Kurose 2.4; RFC 1034 mục 4.3, 5.3.3 | Vẽ lại đường đi của `hust.edu.vn` không nhìn tài liệu |
| Cấu trúc message | RFC 1035 mục 4.1 | Giải mã tay một header 12 byte từ Wireshark |
| Nén tên | RFC 1035 mục 4.1.4 | Giải thích `C0 0C` trỏ đi đâu |
| `struct`, big-endian | Tài liệu Python `struct` | Đóng gói header bằng `!6H` |
| UDP và TCP socket | Tài liệu Python `socket` | Giải thích vì sao TCP phải đọc lặp cho đủ byte |
| Wireshark, tcpdump | Wireshark Lab: DNS v8.1 | Lọc được đúng các gói có TC=1 |
| `dig` | `man dig` | Tự đi từ root bằng `dig +norecurse @server` |
| Cache và TTL | RFC 1034, RFC 2308 | Phân biệt NXDOMAIN với NODATA |
| Test bằng pytest | Tài liệu pytest | Viết test với transport giả, không cần mạng |

## 6. Thiết kế

```
comnet/
├── resolver/
│   ├── message.py      # đóng gói, phân tích message
│   ├── transport.py    # UDP, TCP, chuyển TCP khi TC=1
│   ├── cache.py        # TTL, negative cache, rank
│   ├── iterative.py    # thuật toán
│   ├── roots.py        # 13 địa chỉ từ IANA named.root
│   ├── server.py       # chế độ --serve
│   ├── diagnose.py     # kết luận hỏng ở đâu, vì sao
│   └── __main__.py     # dòng lệnh
├── tests/
│   ├── golden/         # gói thật lưu dạng .bin
│   ├── test_message.py  test_transport.py  test_cache.py
│   ├── test_iterative.py   # dùng transport giả
│   ├── test_server.py  test_cli.py  test_compare.py  test_demo.py  test_diagnose.py
│   └── test_live.py        # cần mạng, chạy riêng
├── tools/
│   ├── make_golden.py  # lưu gói thật và kết quả đọc bằng tshark
│   └── compare.py      # so sánh với dig
├── demo/               # trang web minh họa: python -m demo
├── captures/  results/  report/
└── PLAN.md
```

**Ràng buộc:** trong `resolver/` chỉ dùng thư viện chuẩn. Không dùng `dnspython`, và không dùng `socket.getaddrinfo` hay `gethostbyname`, vì các hàm này nhờ hệ điều hành phân giải hộ.

### 6.1 Giao diện giữa các module

Chốt phần này trước để mỗi người làm song song được.

```python
# message.py
@dataclass(frozen=True)
class RR: name: str; type: int; cls: int; ttl: int; data: object
@dataclass
class Message: id: int; flags: int; question: list; answer: list; authority: list; additional: list
class DNSFormatError(Exception): ...
def build_query(name, qtype, qid, edns_size=1232) -> bytes      # RD=0
def parse(buf: bytes) -> Message                                # chỉ ném DNSFormatError

# transport.py
@dataclass
class Reply: message: Message; server: str; proto: str; size: int; rtt_ms: float; earlier: list
class ServerError(Exception): earlier: list   # server này không dùng được, thử server khác
class QueryTimeout(ServerError): ...
def exchange(name, qtype, server, *, edns_size=1232, timeout=2.0) -> Reply
    # tự chuyển TCP khi TC=1, tự bỏ EDNS khi gặp FORMERR
    # earlier: các gói trả lời trước đó bị bỏ (TC=1, FORMERR), để in trace và đếm truy vấn

# cache.py
class Cache:                       # nhận clock từ ngoài để test không cần sleep
    def get(name, qtype); def put(records, rank); def put_negative(name, qtype, kind, ttl)
    def put_failure(name, qtype, detail)   # nhớ lỗi trong 5 giây
    def closest_zone(name)         # zone sâu nhất đã biết NS và IP

# iterative.py
@dataclass
class Step: depth, zone, ns, server, name, type, kind, replies, detail   # một lần hỏi, để in trace
class Result: status: str; answers: list; chain: list; steps: list; queries: int; error: str
    # status: NOERROR, NXDOMAIN, NODATA, SERVFAIL. chain: các bản ghi CNAME đã đi qua
class Resolver:                    # nhận exchange (và cache, từ WP5) từ ngoài
    def resolve(name, qtype) -> Result
```

`steps` là danh sách dữ liệu, không in trực tiếp. Nhờ vậy `--trace`, `--json` và `compare.py` dùng chung một nguồn.

### 6.2 Dòng lệnh

```
python -m resolver NAME [TYPE] [--trace] [--json] [--no-edns] [--repeat N] [--timeout S]
python -m resolver --serve PORT
```

`--repeat N` hỏi lại N lần trong cùng tiến trình, để thấy cache hoạt động. Mã thoát: 0 là có kết quả, 1 là NXDOMAIN/NODATA, 2 là lỗi.

### 6.3 Thuật toán

```
resolve(name, qtype):
  budget = 64                                   # dùng chung cho mọi truy vấn con
  lặp tối đa 10 lần (CNAME):
    có trong cache -> dùng luôn
    zone, servers = cache.closest_zone(name) hoặc root
    lặp:
      reply = hỏi lần lượt các server của zone  # hết server -> SERVFAIL
      phân loại reply:
        ANSWER   -> lưu cache, trả về
        CNAME    -> thêm vào chain, đổi name; đã gặp -> lỗi vòng lặp
        NXDOMAIN -> negative cache, trả về
        NODATA   -> negative cache, trả về
        REFERRAL -> zone = zone con; lấy glue hợp lệ
                    không có glue -> resolve(tên NS, A) với tầng + 1
        LAME     -> thử server kế tiếp
```

**Phân loại, kiểm tra đúng theo thứ tự này:**

1. RCODE khác 0 và khác 3 → LAME.
2. Đi theo CNAME trong answer, chừng nào tên còn nằm trong zone đang hỏi (ví dụ `www.github.com`). Gặp bản ghi đúng tên và đúng loại → ANSWER.
3. RCODE là 3 và tên cuối chuỗi còn trong zone → NXDOMAIN của **tên cuối đó**. Negative cache cũng lưu theo tên cuối.
4. Có CNAME nhưng chưa có kết quả → CNAME, tìm tiếp tên mới, bắt đầu từ zone sâu nhất đã có trong cache.
5. Authority có NS của zone **sâu hơn zone hiện tại** và là hậu tố của tên đang hỏi → REFERRAL.
6. AA=1, hoặc có SOA của một zone nằm trong zone đang hỏi → NODATA.
7. Còn lại → LAME.

Ngoài ra, kết quả không phải REFERRAL mà có AA=0 và RA=1 cũng là LAME: đó là lời đáp của một recursive resolver, không phải của server authoritative. Đây cũng là dấu hiệu mạng chuyển hướng cổng 53.

Chỉ xét bản ghi class IN. Nếu thất bại khi dùng NS lấy từ cache (có thể đã cũ), resolver thử lại đúng một lần từ root.

Điều kiện "sâu hơn zone hiện tại" ở bước 5 bảo đảm vòng lặp luôn dừng.

### 6.4 Lỗi dễ gặp

| Lỗi | Cách phòng |
|---|---|
| Con trỏ nén tạo vòng lặp | Con trỏ chỉ được trỏ về vị trí nhỏ hơn vị trí hiện tại |
| Đọc tên trong RDATA sai | NS, CNAME, MX có thể chứa con trỏ, nên phải truyền cả message |
| Hỏng khi gặp loại bản ghi lạ | Giữ RDATA thô và nhảy theo RDLENGTH |
| Tên hoa/thường | So sánh và lưu cache bằng chữ thường |
| `recv` trên TCP trả thiếu byte | Hàm `recv_exact(n)` |
| Windows ném `ConnectionResetError` trên UDP | Coi như server lỗi, thử server khác |
| Server không hiểu EDNS (FORMERR) | Hỏi lại một lần không có EDNS |
| Hai NS phụ thuộc lẫn nhau | Giữ tập các tên đang phân giải, gặp lại thì bỏ |
| NODATA bị báo thành NXDOMAIN | `hust.edu.vn AAAA` là NODATA (đã đo) |

## 7. Các bước thực hiện

### WP1. Bắt gói và chú thích

1. Tự đi từng bước bằng tay để thấy glue:
   ```
   dig +norecurse @198.41.0.4 hust.edu.vn
   dig +norecurse @<IP server .vn> hust.edu.vn
   dig +norecurse @<IP server HUST> hust.edu.vn
   ```
2. Bắt gói trong WSL (với quyền root): `tcpdump -i any -w captures/trace.pcap port 53`
3. Ở cửa sổ khác: `dig @1.1.1.1 +trace +additional hust.edu.vn | tee captures/trace.txt`. Cần `@1.1.1.1` vì resolver có sẵn của WSL (10.255.255.254) không trả lời câu hỏi `. NS`
4. Lập bảng: số gói, server, vai trò, câu hỏi, số bản ghi mỗi section, AA, TC, RD, TTL, RTT, ý nghĩa.
5. Chụp Wireshark ba gói: referral từ root, referral từ `.vn`, câu trả lời AA=1.

**Bẫy:** theo ISC, `dig +trace` hỏi resolver trong `resolv.conf` để lấy IP của name server, chứ không dùng glue, và không in bước đó ra. Vì vậy pcap có thể nhiều gói hơn output. Hãy tách "gói đi tới resolver cục bộ" khỏi "gói đi theo phân cấp". Resolver của mình dùng glue, và đó là một khác biệt đáng nêu.

**Xong khi:** mọi gói DNS trong pcap đều có lời giải thích.

### WP2. `message.py`

Làm `encode_name`, `decode_name`, `build_query`, `parse`, rồi RDATA cho A, AAAA, NS, CNAME, SOA, MX, OPT.

**Xong khi:** đọc đúng các gói trong `tests/golden/`, và 10.000 chuỗi byte ngẫu nhiên chỉ gây ra `DNSFormatError`, không treo.

### WP3. `transport.py`

UDP có đối chiếu gói, rồi TCP với tiền tố độ dài 2 byte, rồi tự chuyển khi TC=1.

**Xong khi:** `--no-edns` hỏi root về `hust.edu.vn` tự chuyển sang TCP và nhận đủ 8 NS; gói sai ID bị bỏ qua mà truy vấn vẫn thành công.

### WP4. `iterative.py`

Theo thứ tự: referral có glue → CNAME → thiếu glue → NXDOMAIN/NODATA → giới hạn. Viết test với transport giả trước, chạy mạng thật sau.

**Xong khi:** 8 tên miền ở mục 8 đều cho trạng thái đúng.

### WP5. `cache.py`

**Xong khi:** hỏi lại lần hai gửi 0 truy vấn; hỏi tên `.vn` khác thì bỏ qua root; hết TTL thì hỏi lại (test bằng đồng hồ giả).

### WP6. So sánh, thí nghiệm

Xem mục 8.

### WP7. Tầng 3, báo cáo, demo

Chỉ làm tầng 3 khi WP1 đến WP6 đã xong.

### Thứ tự phụ thuộc

```
WP1 (độc lập)
WP2 -> WP3 -> WP4 -> WP6 -> WP7
WP2 -> WP5 -> WP4 (ghép cache)
```

### Lịch mẫu cho 3 tuần

Đây là giả định, chỉnh lại theo hạn nộp thật.

| Tuần | Việc | Cột mốc |
|---|---|---|
| 1 | Mục 5, WP1, WP2, WP3 | Hỏi được root, có pcap chú thích |
| 2 | WP4, WP5 | Tầng 1 và 2 hoàn chỉnh |
| 3 | WP6, WP7 | Báo cáo, slide, tập demo hai lần |

**Nhóm 3 người:** A làm WP2 và WP3; B làm WP4 và WP5; C làm WP1, WP6 và bộ test. Cuối mỗi tuần từng người giải thích phần mình cho cả nhóm.

**Nếu bị trễ:** bỏ tầng 3 trước, rồi đến cache lỗi. Không bỏ TCP, NS thiếu glue hay CNAME.

## 8. So sánh với `dig`

| Tên miền | Tình huống |
|---|---|
| `hust.edu.vn` | Cơ bản, có glue |
| `google.com` | Cơ bản, TLD `.com` |
| `example.com` | Nhiều bản ghi A |
| `vnexpress.net` | NS thiếu glue |
| `www.wikipedia.org` | 1 CNAME sang tên miền khác |
| `www.microsoft.com` | 2 CNAME qua CDN |
| `www.bbc.co.uk` | TLD `.uk`, 2 CNAME |
| `khong-ton-tai-xyz123.com` | NXDOMAIN |

Thêm hai truy vấn khác loại: `hust.edu.vn MX` và `hust.edu.vn AAAA` (NODATA).

**Cách kết luận:**

| Kết luận | Điều kiện |
|---|---|
| MATCH | Cùng RCODE và cùng tập IP, không xét thứ tự |
| MATCH-CDN | IP khác, cùng chuỗi CNAME, và `dig +norecurse @<server cuối resolver đã hỏi>` cho đúng tập IP của resolver |
| MISMATCH | Còn lại; phải tìm ra nguyên nhân |

So với `dig @1.1.1.1` và với `dig` hỏi thẳng server authoritative. TTL từ resolver công cộng thường nhỏ hơn vì đã đếm lùi trong cache, đó không phải lỗi. `dig +trace` không đi theo CNAME sang zone khác, nên chỉ so được phần đầu.

**Bốn thí nghiệm:**

1. **EDNS:** chạy 8 tên miền với và không có EDNS. Đếm số lần chuyển TCP, số byte, thời gian.
2. **Cache:** lần đầu so với lần hai, và trường hợp cache đã có `.com`. Đếm số truy vấn.
3. **Thời gian:** 10 lần mỗi tên miền, báo cáo trung vị và khoảng min–max. Nêu rõ `dig @1.1.1.1` nhanh hơn vì resolver đó đã có cache.
4. **Mất gói:** hỏi 13 root server và 13 server của `.com`, mỗi server 12 lần. Đếm số lần không có trả lời.

Để lần chạy cách nhau ít nhất 1 giây, tránh làm phiền server thật.

## 9. Kiểm thử

| Nhóm | Các trường hợp |
|---|---|
| Message | Gói thật; tên dài 63/255 byte; con trỏ lặp; gói bị cắt giữa chừng; loại lạ; byte ngẫu nhiên |
| Transport | Sai ID; sai câu hỏi; timeout; TC=1; TCP trả từng byte một |
| Resolver | Referral; thiếu glue; hai NS vòng nhau; CNAME vòng; server lame; glue ngoài zone; hết budget |
| Cache | Hết TTL; hoa/thường; negative; bản authoritative thay glue |
| Mạng thật | 8 tên miền, chỉ kiểm tra trạng thái và chuỗi CNAME, không cố định IP |

## 10. Báo cáo

1. Giới thiệu và mục tiêu
2. Lý thuyết: phân cấp, message, bản ghi, cache, UDP/TCP
3. Phân tích `dig +trace` (bảng WP1 và ảnh Wireshark)
4. Thiết kế: sơ đồ module, bảng phân loại, các giới hạn an toàn
5. Kết quả: bảng so sánh, bốn thí nghiệm
6. Hạn chế và hướng phát triển
7. Kết luận, tài liệu tham khảo, phân công

**Demo chính, khoảng 4 phút:** trang web `python -m demo`, kịch bản nằm trong `README.md`.

**Demo phụ bằng dòng lệnh, khi được hỏi sâu hơn:**

1. `hust.edu.vn --trace`, chỉ từng bước.
2. `hust.edu.vn --repeat 2`, lần hai gửi 0 truy vấn.
3. `www.microsoft.com --trace --no-edns`, thấy chuyển sang TCP.
4. `vnexpress.net --trace`, thấy bước tìm IP cho NS.
5. `khong-ton-tai-xyz123.com`, thấy NXDOMAIN.
6. Chạy `compare.py`, chiếu bảng kết quả.

**Dự phòng:** thử cổng 53 trên mạng trường trước. Mang theo 4G, video demo và pcap.

### Câu hỏi hay gặp khi bảo vệ

- Vì sao trace không có bước `edu.vn`? (mục 3b)
- Resolver của em là recursive hay iterative? (Nó gửi truy vấn iterative, RD=0, và làm thay phần việc của một recursive resolver.)
- Không có glue thì sao, và khi nào glue là bắt buộc?
- Làm sao biết gói trả lời không phải giả mạo? Kiểm tra như vậy đã đủ chưa?
- Vì sao IP khác `dig` mà vẫn đúng?
- Vì sao dùng UDP? Nếu gói UDP mất thì sao?
- NXDOMAIN khác NODATA thế nào?

## 11. Rủi ro

| Rủi ro | Xử lý |
|---|---|
| Mạng chặn hoặc chuyển hướng cổng 53 | Hỏi root và xem cờ: đúng thì AA=0, answer rỗng và authority có NS. Nếu có ngay answer với RA=1 thì cổng 53 đã bị chuyển hướng. (Một số server `.vn` cũng đặt RA=1 trong referral, nên không xét riêng cờ RA.) Khi đó đổi mạng |
| Kết quả thay đổi giữa các lần chạy | Lưu ngày giờ và kết quả thô vào `results/` |
| Làm quá rộng | Theo đúng thứ tự các tầng |
| Không giải thích được code | Mỗi người tự viết lại phần mình bằng lời. Kiểm tra quy định của môn về dùng AI |

## 12. Kiểm tra trước khi nộp

- [x] Pcap mở được, mọi gói DNS được chú thích
- [x] `resolver/` không import thư viện DNS, không gọi `getaddrinfo`
- [x] Test ngoại tuyến qua hết
- [x] Ít nhất 5 tên miền MATCH hoặc MATCH-CDN, không còn MISMATCH chưa giải thích
- [x] Demo được TCP, cache, NS thiếu glue và NXDOMAIN
- [ ] README có lệnh chạy, đã thử trên máy khác
- [x] Số liệu trong báo cáo khớp file trong `results/`, trừ các phép đo được ghi rõ ở đầu báo cáo

## 13. Tài liệu

**Đề bài yêu cầu:** Kurose & Ross 8th ed., mục 2.4 · [RFC 1034](https://www.rfc-editor.org/rfc/rfc1034.html) · [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html) · [Wireshark Labs](https://gaia.cs.umass.edu/kurose_ross/wireshark.php) · `man dig`

**Chuẩn bổ sung:**
- [RFC 2181](https://www.rfc-editor.org/rfc/rfc2181.html): độ tin cậy của dữ liệu
- [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308.html): negative cache
- [RFC 5452](https://www.rfc-editor.org/rfc/rfc5452.html): chống giả mạo
- [RFC 7766](https://www.rfc-editor.org/rfc/rfc7766.html): DNS trên TCP
- [RFC 9156](https://www.rfc-editor.org/rfc/rfc9156.html): QNAME minimisation
- [RFC 9471](https://www.rfc-editor.org/rfc/rfc9471.html): glue và TC=1
- [RFC 9520](https://www.rfc-editor.org/rfc/rfc9520.html): cache lỗi
- [RFC 9609](https://www.rfc-editor.org/rfc/rfc9609.html): khởi tạo từ root
- [RFC 9715](https://www.rfc-editor.org/rfc/rfc9715.html): tránh phân mảnh IP

**Thực hành:**
- [Implement DNS in a weekend](https://implement-dns.wizardzines.com)
- [Lessons learned when building my DNS resolver](https://blog.apnic.net/2024/06/12/lessons-learned-when-building-my-dns-resolver/)
- [Unbound: cấu hình mặc định](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html)
- [Unbound: timeout và chọn server](https://unbound.docs.nlnetlabs.nl/en/latest/reference/history/info-timeout-server-selection.html)
- [NXNSAttack (APNIC)](https://blog.apnic.net/2020/05/21/nxnsattack-upgrade-resolvers-to-stop-new-kind-of-random-subdomain-attack/)
- [ISC: dig +trace hoạt động thế nào](https://lists.isc.org/pipermail/bind-users/2011-September/085012.html)
- [Swarthmore CS 43, Lab 3](https://www.cs.swarthmore.edu/~kwebb/cs43/s22/labs/lab3.html): đề bài tương tự
- [IANA root hints](https://www.internic.net/domain/named.root)
