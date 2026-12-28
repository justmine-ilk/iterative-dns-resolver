# DNS hỏng ở đâu?

Khi một trang web không mở được vì DNS, bạn không biết ai hỏng và phải báo cho ai.
Công cụ này là một iterative DNS resolver tự viết: nó tự hỏi từng cấp, từ root server xuống TLD rồi tới server của tên miền, rồi nói ra cấp nào hỏng và vì sao.

Resolver chỉ dùng thư viện chuẩn của Python (`socket`, `struct`), không dùng thư viện DNS và không nhờ hệ điều hành phân giải hộ. Chỉ trang demo cần cài thêm Streamlit.

Cần Python 3.10 trở lên. Chạy mọi lệnh từ thư mục gốc của project. Trên Ubuntu dùng `python3` thay cho `python`.

## Trang web không mở được?

Dán tên hoặc cả đường link:

```
python -m checkup https://tiki.vn/abc
```

Chương trình so ba thứ: các server DNS thật nói gì, máy bạn nhận được gì, và có nối được tới trang web không. Kết quả gồm kết luận, việc nên làm và người cần báo. Có thể chép nguyên phần in ra để gửi cho người sửa.

| Lỗi ở đâu | Dấu hiệu |
|---|---|
| Mạng của bạn | Không tới được cả server gốc |
| DNS mà máy đang dùng | Server thật trả lời, còn máy bạn không tìm ra hoặc nhận địa chỉ sai |
| Tên miền | Server của tên miền im lặng, từ chối, hoặc sai chữ ký DNSSEC |
| Trang web | DNS đúng, nhưng web server không nhận kết nối hoặc chứng chỉ hết hạn |

Chương trình chỉ mở kết nối tới trang chứ không tải nội dung. Nếu máy bạn không tìm ra tên hoặc không mở được trang mà server thật có trả lời, nó hỏi thêm `1.1.1.1` để biết ai đúng; khi đó Cloudflare thấy tên trang bạn đang kiểm tra.

Muốn xem bằng hình thì chạy `python -m demo` rồi mở màn **Check a website**. Trang demo, slide và báo cáo viết bằng tiếng Anh.

## Dùng resolver

```
python -m resolver hust.edu.vn                  # tìm bản ghi A
python -m resolver hust.edu.vn MX               # A, AAAA, NS, CNAME, MX, SOA
python -m resolver hust.edu.vn --trace          # in từng bước
python -m resolver hust.edu.vn --repeat 2       # lần hai lấy từ cache
python -m resolver hust.edu.vn --json
```

| Tùy chọn | Ý nghĩa |
|---|---|
| `--no-edns` | Không gửi EDNS, UDP tối đa 512 byte, để thấy việc chuyển sang TCP |
| `--timeout S` | Số giây chờ mỗi lần hỏi, mặc định 2 |
| `--serve PORT` | Chạy như DNS server trên 127.0.0.1 |

Mã thoát: 0 là có kết quả, 1 là NXDOMAIN hoặc NODATA, 2 là lỗi.

## Demo trên trình duyệt

```
pip install -r requirements.txt     # chỉ cần một lần
python -m demo
```

Trang Streamlit tự mở ở `http://127.0.0.1:8501`. Nhấn Ctrl+C ở cửa sổ dòng lệnh để dừng.

Trước giờ nói: bấm F11 để trang đầy màn hình, rồi bấm thử nút **Normal** một lần, vì lần chạy đầu mất khoảng 5 giây.

| Phút | Màn và nút | Điều cần nói |
|---|---|---|
| 0:00 | **Walk from root**, bấm **Normal** | Resolver tự viết đi qua ba cấp: root, `.vn`, rồi server của HUST. Không nhờ DNS của máy, không nhờ 8.8.8.8. Nếu có chấm đỏ thì nói: server đó im lặng, resolver chờ 2 giây rồi hỏi server khác |
| 0:40 | Cuộn xuống, hai khung **Our resolver** và **dig @1.1.1.1** | Hai bên cùng ra một địa chỉ |
| 0:55 | **Ask again, with cache** | Lần hai gửi 0 truy vấn |
| 1:10 | **Who broke it?** | Ba trang cùng hỏng, resolver nhận cùng một lỗi SERVFAIL. Bạn sẽ gọi cho ai để sửa? |
| 1:30 | **Find the fault** ở facebook.com | Mỗi ô là một cấp DNS, mỗi chấm là một server. Root và `.com` vẫn trả lời, cả bốn server của facebook.com im lặng: giống sự cố ngày 4/10/2021 |
| 2:00 | Hàng nút **Try it**, bật lại một server | Chỉ cần một server sống là trang mở được. Đó là lý do phải có nhiều name server |
| 2:30 | **Next site** | Tên miền thử nghiệm, đang hỏng thật trên Internet, không giả lập. Server vẫn sống nhưng từ chối trả lời |
| 3:00 | **Next site** (hust.edu.vn), rồi **Back to the three sites** | Ngay root cũng im lặng, nên lỗi nhiều khả năng ở mạng của mình. Cùng một lỗi, ba chỗ hỏng khác nhau |
| 3:30 | **Check a website**, mời người xem đưa một link | Không chuẩn bị trước. Chương trình so server thật với những gì máy này nhận được |
| 4:15 | **Measurements** | Kết luận đúng tới đâu, và sai ở đâu |

Ở hai màn đầu, sơ đồ tự chạy từng bước khi có kết quả mới; riêng ví dụ **Truncated UDP** dừng ngay ở bước có gói bị cắt. Muốn dừng ở một bước thì kéo thanh **Go through the steps**; ở màn đầu tiên, mục **See the packets decoded by our resolver** hiện nội dung gói của bước đó. Bốn nút ví dụ còn lại minh họa CNAME, NS thiếu glue, chuyển từ UDP sang TCP và tên không tồn tại.

Dữ liệu là thật, hỏi trực tiếp trên Internet. Riêng server được đánh dấu hỏng là giả lập: chương trình không gửi gói tới chúng và coi như chúng im lặng, server thật không bị ảnh hưởng. Trang luôn ghi rõ khi nào đang giả lập. Khung `dig` cần có `dig` trên máy, hoặc trong Ubuntu (WSL).

### Câu có thể bị hỏi

| Câu hỏi | Trả lời |
|---|---|
| Đã có `dig`, DNSViz rồi, làm cái này để làm gì? | Các công cụ đó mạnh hơn nhưng dành cho người biết DNS. `dig @1.1.1.1` cũng nêu được lý do và zone hỏng. Công cụ này nói bằng một câu dễ hiểu, chạy từ chính máy người dùng nên thấy được cả lỗi mạng của họ. Mục đích chính của đề tài vẫn là tự viết resolver |
| Sao biết kết luận đúng? | Làm hỏng từng zone của 17 tên miền thật rồi so với đáp án: đúng 258/258 khi mọi server của zone hỏng, có tính 2 giây chờ mỗi server im lặng. Trong đó 220 lần chỉ đúng zone bị làm hỏng, 30 lần chỉ zone khác cũng mất hết server, 8 lần tên vẫn tìm được và chương trình nói đúng như vậy. Khi còn một server sống thì tên vẫn tìm được ở 125/172 lần |
| Có phát hiện được lỗi DNSSEC không? | Resolver tự viết thì không. `checkup` thì có, 17/17, vì nó hỏi thêm `1.1.1.1` khi máy không tìm ra hoặc không mở được trang. Nếu DNS của máy không kiểm tra chữ ký và trang vẫn mở được thì nó không nhận ra |
| `checkup` có gọi `getaddrinfo`, vậy có vi phạm đề bài không? | Không. Nó chỉ dùng để xem máy nhận được gì mà so sánh, nằm ngoài `resolver/`. Có một test tắt các hàm này đi rồi vẫn phân giải được tên thật |
| Khi nào thì sai? | Khi gần hết server của một zone cùng hỏng, ví dụ 12 trong 13: mỗi server im lặng tốn 2 giây, resolver dừng sau 15 giây nên chỉ hỏi được khoảng 8 server, có thể chưa tới server còn sống. 46 trong 47 lần trượt là do hết giờ |

Chi tiết ở mục 6.6 của báo cáo.

## Demo bằng dòng lệnh

| Lệnh | Điều cần chỉ ra |
|---|---|
| `python -m resolver hust.edu.vn --trace` | Ba cấp root → `.vn` → HUST; AA chỉ bằng 1 ở cấp cuối |
| `python -m resolver hust.edu.vn --repeat 2` | Lần hai gửi 0 truy vấn |
| `python -m resolver www.microsoft.com --trace --no-edns` | Có gói UDP với TC=1, hỏi lại qua TCP. Dùng tên này vì với `hust.edu.vn` chỉ một số root server cắt gói |
| `python -m resolver vnexpress.net --trace` | NS thiếu glue, phải tìm IP của NS trước (phần thụt vào) |
| `python -m resolver www.microsoft.com --trace` | Đi qua 2 CNAME |
| `python -m resolver khong-ton-tai-xyz123.com` | NXDOMAIN, dòng chẩn đoán nói DNS không hỏng |
| `python -m resolver allow-query-none.extended-dns-errors.com` | SERVFAIL, dòng chẩn đoán chỉ ra zone bị cấu hình sai |

Cho `dig` hỏi thẳng vào resolver, dùng hai cửa sổ:

```
python3 -m resolver --serve 5300
dig @127.0.0.1 -p 5300 hust.edu.vn
```

Mạng ở trường có thể chặn cổng 53, nên hãy thử trước và chuẩn bị 4G.

## Test

Cần cài pytest: `pip install -r requirements.txt`, hoặc `sudo apt install python3-pytest` trên Ubuntu (khi đó các test của trang Streamlit được bỏ qua).

```
python -m pytest -q             # không cần mạng
python -m pytest -q -m live     # hỏi server DNS thật
```

## So sánh với dig

Chạy trong Ubuntu (WSL), cần `sudo apt install bind9-dnsutils`:

```
python3 -m tools.compare            # tất cả, khoảng 3 phút
python3 -m tools.compare timing     # hoặc: compare, edns, cache, loss
```

Đo xem phần chẩn đoán có chỉ đúng chỗ hỏng không:

```
python3 -m tools.diagnosis          # giả lập server hỏng và khám trang
python3 -m tools.diagnosis waiting  # như trên nhưng chờ thật 2 giây mỗi server, lâu hơn
sudo python3 -m tools.machine_faults  # năm lỗi ở phía máy, chỉ chạy trên Linux
```

Kết quả nằm trong `results/`.

## Cấu trúc

| File | Việc |
|---|---|
| `resolver/message.py` | Đóng gói và phân tích DNS message |
| `resolver/transport.py` | Gửi một truy vấn qua UDP, chuyển TCP khi TC=1 |
| `resolver/roots.py` | Địa chỉ IPv4 của 13 root server |
| `resolver/iterative.py` | Thuật toán đi từ root tới authoritative server |
| `resolver/cache.py` | Cache theo TTL |
| `resolver/diagnose.py` | Kết luận hỏng ở đâu, vì sao |
| `resolver/server.py` | Chế độ `--serve` |
| `checkup.py` | Khám một trang web không mở được: so resolver với máy đang dùng |
| `demo/app.py` | Trang Streamlit: bốn màn |
| `demo/lab.py` | Phần tính của trang demo: hỏi thật, giả lập server hỏng |
| `demo/draw.py` | Vẽ hình SVG |
| `tools/compare.py` | So sánh với `dig` và chạy thí nghiệm |
| `tools/diagnosis.py` | Đo độ chính xác của phần chẩn đoán |
| `tools/machine_faults.py` | Tạo lỗi thật ở phía máy rồi xem `checkup.py` có nhận ra không |
| `tools/make_figures.py` | Vẽ các hình trong báo cáo |
| `tools/make_golden.py` | Lưu gói thật làm mẫu cho test |
| `captures/` | Gói bắt được từ `dig +trace` |
| `report/dns-resolver-report.docx`, `.pdf` | Báo cáo để nộp, tiếng Anh |
| `report/dns-resolver-slides.pptx` | Slide bảo vệ, tiếng Anh, lời nói nằm trong phần ghi chú |
| `report/report.md` | Bản chữ gốc của báo cáo |
| `report/review.md` | Tự đánh giá: bài toán, hội đồng chấm chéo, phần mềm (ISO/IEC 25010) |
| `PLAN.md` | Kế hoạch và lý do các lựa chọn thiết kế |
