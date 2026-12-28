# Tự đánh giá dự án

Lượt đầu ngày 23/12/2026, ba lượt hội đồng ngày 27/12/2026. Dự án được xét theo bốn cách:

1. Bài toán: Heilmeier Catechism, bộ câu hỏi của một cựu giám đốc DARPA để xét một đề tài có đáng làm không.
2. Hội đồng chấm chéo: bốn vai độc lập, xem cả code, báo cáo và trang demo.
3. Dùng thử: đóng vai người không mở được một trang web.
4. Phần mềm: ISO/IEC 25010 cùng các RFC.

Việc chấm dùng công cụ AI đóng vai người chấm. Đây là tự đánh giá, không phải chứng nhận.

## 1. Bài toán, theo Heilmeier Catechism

| Câu hỏi | Trả lời ngắn | Trước khi sửa | Sau khi sửa |
|---|---|---|---|
| Muốn làm gì, nói không dùng thuật ngữ? | Trang web không mở được: chỉ ra ai hỏng và nên báo cho ai | Đạt | Đạt |
| Hiện nay làm thế nào, giới hạn ở đâu? | `dig +trace`, Extended DNS Errors, DNSViz, Zonemaster; đều cần biết DNS | **Thiếu**: báo cáo viết như chưa ai làm được | Đạt, có bảng so sánh ở báo cáo mục 1 |
| Có gì mới, vì sao sẽ thành công? | Không có thuật toán mới. Gộp việc đi từng cấp, kết luận và minh họa cho người không rành DNS | **Thiếu** | Đạt, nói đúng mức |
| Ai quan tâm? | Người dùng gặp lỗi, người trực hỗ trợ, sinh viên học DNS | Đạt một phần | Đạt một phần: chưa thử với người dùng thật |
| Rủi ro là gì? | Kết luận sai làm người dùng báo nhầm chỗ | **Thiếu**: tên sai chữ ký DNSSEC từng được báo là "DNS hoạt động tốt" | Đạt: đã đổi câu kết luận và ghi giới hạn |
| Tốn bao nhiêu, bao lâu? | Không cần thiết bị hay thư viện trả phí; thời gian theo `PLAN.md` | Đạt | Đạt |
| Kiểm tra thành công bằng cách nào? | Giữa kỳ: khớp với `dig`. Cuối kỳ: chỉ đúng zone hỏng | **Thiếu**: phần chẩn đoán chỉ có 2 ví dụ | Đạt: 258/258 khi mọi server của zone hỏng, 17/17 với DNSSEC sau khi thêm phần khám trang web (báo cáo mục 6.6) |

Phép đo mới phát hiện hai lỗi trong phần chẩn đoán, đều đã sửa và có test:

- Khi hai zone dùng chung server và trỏ chéo nhau (`bbc.co.uk` và `bbc.com`), chương trình đổ lỗi cho nhầm zone.
- Khi zone không có server nào có IPv4, chương trình chỉ nói "không phân giải được" mà không nêu zone.

## 2. Hội đồng chấm chéo

Bốn vai chấm riêng, không biết ý kiến của nhau: giảng viên môn mạng, kỹ sư giao thức DNS, kỹ sư Python/Streamlit và khán giả xem demo. Mỗi lỗi phải kèm cách tái hiện.

| # | Vai | Lỗi | Đã sửa |
|---|---|---|---|
| 1 | Giảng viên | Phép đo "264/264" không tính 2 giây chờ mỗi server im lặng. Tính đủ thì 11/84 trường hợp hết giờ và không nêu được zone nào | Không hỏi lại server đã im lặng hai lần, không đi lại từ root khi dữ liệu còn mới; đo lại có tính giờ và đo thêm một lần chờ thật |
| 2 | Kỹ sư DNS | Tên miền xấu bắt resolver tìm hàng nghìn NS mà không tốn truy vấn, chạy quá 30 giây | Đếm cả số tên phải tìm, tối đa 64 |
| 3 | Kỹ sư DNS | DNS của trang đã hỏng nhưng máy còn nhớ địa chỉ cũ: chương trình nói "DNS không có lỗi" | Báo đúng zone hỏng |
| 4 | Kỹ sư DNS | CNAME trỏ tới tên không tồn tại: nêu nhầm zone xác nhận | Lấy zone của bước cuối cùng |
| 5 | Kỹ sư DNS | Tên trỏ về 127.0.0.1 một cách hợp lệ (`localtest.me`) bị báo là DNS của máy sai | Có kết luận riêng |
| 6 | Kỹ sư DNS | Chữ ký DNSSEC sai phía sau CNAME: đổ lỗi cho riêng zone đích | Nói rõ là chưa biết zone nào trong hai |
| 7 | Đo lại | Tên chỉ sai chữ ký ở bản ghi IPv4: máy vẫn nhận IPv6 nên bị bỏ sót | Hỏi thêm 1.1.1.1 khi máy chỉ có IPv6 |
| 8 | Kỹ sư DNS | Trang chỉ có IPv6, chuỗi con trỏ nén dài, server chỉ trả lời UDP, tên có chữ `ß` | Mỗi trường hợp có kết luận hoặc giới hạn riêng |
| 9 | Kỹ sư Streamlit | Mạng chặn cổng 53: màn "Ai làm hỏng?" vẫn nói là giả lập, và không thử lại được | Báo đúng là lỗi thật, có nút "Thử lại" |
| 10 | Kỹ sư Streamlit, khán giả | Đổi màn rồi quay lại: ô nhập và kết quả nói về hai tên khác nhau | Giữ ô nhập, luôn ghi tên trong kết luận |
| 11 | Kỹ sư Streamlit, khán giả | Nhãn "giả lập" biến mất ở từng bước và ở màn tổng kết | Luôn hiện |
| 12 | Kỹ sư Streamlit | Cổng đang bận thì mở nhầm trang của chương trình khác; Ctrl+C không dừng được | Báo cổng bận, tự dừng Streamlit |
| 13 | Khán giả | Khung kết quả không có địa chỉ IP, chữ quan trọng nằm dưới màn hình | IP là dòng chữ lớn nhất; nút bật tắt server đặt ngay trên kết luận |
| 14 | Khán giả | Ví dụ "UDP bị cắt" không cho thấy gói nào bị cắt | Dừng ngay ở bước đó và ghi rõ TC=1 |
| 15 | Khán giả | Chứng chỉ hết hạn mà hình vẫn cho thấy mọi thứ ổn | Vẽ thêm ô web server |
| 16 | Giảng viên | Báo cáo thiếu root hints, cách tạo gói, bản ghi SOA, output của chính resolver | Đã thêm |

Từ số 1 tới số 14, trừ số 13, đều có test tự động hoặc phép đo kiểm tra lại. Hình minh họa kiểu hoạt hình của bản trước đã được thay bằng sơ đồ đơn giản.

### Lượt hai

Ba vai (giảng viên, kỹ sư phần mềm, khán giả) chấm lại sau khi đã sửa lượt một.

| # | Vai | Lỗi | Đã sửa |
|---|---|---|---|
| 17 | Giảng viên | Giới hạn 8 lần thử mỗi zone gây ra 21 trong 26 lần trượt khi còn một server sống, không phải do hết giờ | Tăng lên 13, đủ hỏi mọi root server; đo lại toàn bộ |
| 18 | Giảng viên | Kết luận lấy cả zone hỏng của tên trước CNAME, nên có thể nêu nhầm zone | Chỉ xét zone được hỏi sau bước chính cuối cùng |
| 19 | Giảng viên | Phép đo chỉ có hai kiểu hỏng | Đo năm kiểu, 86 zone, tổng 430 lần; ghi thời gian chờ thật |
| 20 | Kỹ sư | Trang demo sập với tên đi qua từ tám zone trở lên, như `www.apple.com` | Đã sửa cách tính độ rộng hình, có test |
| 21 | Kỹ sư | Thời gian hiện ra không tính phần chờ giả lập | Cộng cả 2 giây cho mỗi server im lặng |
| 22 | Kỹ sư | Chỉ dựa vào lời giải thích của 1.1.1.1 để nói sai chữ ký | Phải có thêm mã SERVFAIL |
| 23 | Kỹ sư | Mạng chặn root và trang cũng không mở được: kết luận quá chắc chắn | Nói rõ là chưa kiểm tra được DNS |
| 24 | Khán giả | Khi mạng của người xem hỏng, hình vẫn tô màu bình thường | Thanh "Your network" chuyển đỏ, ghi "broken here" |
| 25 | Khán giả | Chữ trong ảnh chụp trên slide quá nhỏ, slide chưa nói DNS là gì | Cắt và phóng to ảnh, thêm định nghĩa ở slide 2 và 3 |

### Lượt ba

Hai người chấm mới (giảng viên, kỹ sư kiêm khán giả) xem bản tiếng Anh. Giảng viên tính lại mọi con số từ `results/` và gói bắt được, đều khớp.

| # | Vai | Lỗi | Đã sửa |
|---|---|---|---|
| 26 | Giảng viên | Slide nói có test tắt hàm tìm tên của hệ điều hành, thật ra test chỉ dò chữ trong code | Viết test đó thật, chạy với server thật |
| 27 | Giảng viên | Ghi "tối đa 15 giây" nhưng có lần chạy tới 17 giây | Nói rõ: sau 15 giây không hỏi server mới, câu đang hỏi được chờ nốt |
| 28 | Giảng viên | Tài liệu tham khảo không được dẫn trong bài; kết quả 17/17 về DNSSEC thiếu điều kiện | Thêm số [n], nêu rõ điều kiện |
| 29 | Kỹ sư | Server mất một gói rồi từ chối ở lần hỏi lại thì bị gọi là im lặng | Có phản hồi thì không tính là im lặng |
| 30 | Kỹ sư | Tên sai chữ ký DNSSEC: hai màn của trang demo nói ngược nhau | Ghi rõ resolver không kiểm tra chữ ký; hiện lỗi SERVFAIL của `dig` |
| 31 | Kỹ sư | Địa chỉ máy nhận được khác server thật mà vẫn nói "DNS is fine" | Báo sai địa chỉ, hoặc nói rõ hai địa chỉ khác nhau |
| 32 | Kỹ sư | DNS của máy không kiểm tra chữ ký thì bỏ sót lỗi DNSSEC | Hỏi thêm 1.1.1.1 mỗi khi trang không mở được |
| 33 | Kỹ sư | Tên chỉ có IPv6 nhận câu giải thích sai | Hỏi thêm bản ghi AAAA |
| 34 | Khán giả | Hình của `www.apple.com` tràn chữ; bấm nhanh thì mất màn tổng kết | Chữ tự co, bấm đi tiếp vẫn tính là đã xem |

| 35 | Người chấm lại | Hai kết quả chỉ khác chữ hoa, chữ thường bị ghi "Different." | So không phân biệt hoa thường |
| 36 | Người chấm lại | Tên có hai IP, máy nhận một IP đang hỏng thì bị nói là DNS của máy sai | Chỉ báo sai khi không có IP nào trùng; thử lại một lần trước khi kết luận |
| 37 | Người chấm lại | CNAME trỏ tới tên không tồn tại thì khuyên người dùng xem lại chính tả | Nói rõ bí danh hỏng và ai phải sửa |

Đo lại cách 1 sau khi sửa: 264/264 khi mọi server của zone hỏng, 129/176 khi còn một server sống, cùng tỉ lệ với bản đã công bố.

## 3. Dùng thử như người dùng thật

Câu hỏi: người không mở được một trang web có được giúp gì không? Nhóm (dùng công cụ AI) gõ những thứ người dùng hay gõ, và tạo hỏng hóc thật ở phía máy.

| # | Chưa hữu ích ở đâu | Đã sửa |
|---|---|---|
| 1 | Tên miền không hỏng thì chỉ nói "DNS trả lời được" rồi dừng, dù trang vẫn không mở được | Thêm `checkup.py`: so với DNS của máy và thử nối tới trang |
| 2 | Mạng chặn cổng 53 thì báo hỏng, dù máy vẫn vào web bình thường | Báo "Trang vẫn mở được" và nói vì sao không xem được từng cấp |
| 3 | Dán cả đường link vào dòng lệnh thì bị báo "tên không tồn tại" | Tự lấy tên miền từ link; tên có dấu cũng dùng được |
| 4 | Không nhận ra tên miền sai chữ ký DNSSEC | Nhận ra 17/17, nhờ hỏi thêm 1.1.1.1 |
| 5 | Biết ai hỏng nhưng không biết mình nên làm gì | Mọi kết luận có lỗi đều kèm dòng "Nên làm" |
| 6 | Muốn báo lỗi thì phải tự gõ lại | Báo cáo soạn sẵn có nút chép, có giờ và IP từng server |
| 7 | Ô nhập có sẵn "facebook.com", trông như chỉ để demo | Để trống, ghi "Dán link trang bạn không mở được" |

Vẫn chưa làm được: người dùng phải cài Python và biết mở dòng lệnh. Nếu mất Internet hẳn thì họ cũng cần có sẵn chương trình trên máy.

## 4. Phần mềm, theo ISO/IEC 25010:2023

ISO/IEC 25010 cho biết cần xét những mặt nào của phần mềm nhưng không đưa ra ngưỡng đo. Vì vậy phần DNS được chấm theo các RFC. Giao diện do vai khán giả ở mục 2 xem xét; nhóm không kiểm định theo WCAG.

Nhóm không có toàn văn ISO/IEC 25010 (tài liệu trả phí), chỉ dùng danh sách 9 đặc tính.

### Kết quả

| Đặc tính | Bằng chứng | Kết quả |
|---|---|---|
| Đúng chức năng | So với `dig`: 10 truy vấn, 7 khớp, 3 khác IP (có thể do CDN) và đều khớp với authoritative server, 0 sai | Đạt |
| Hiệu năng | Thường dưới 1 giây khi không có server im lặng; lần hai lấy từ cache, 0 truy vấn | Đạt |
| Tương thích | `dig` hỏi được vào `--serve`. Hai lỗi EDNS đã sửa (số 1, 2 bên dưới) | Đạt sau khi sửa |
| Khả năng tương tác | Vai khán giả chấm ở mục 2, đã sửa các góp ý chính | Đạt trên màn hình máy tính; màn hình điện thoại còn khó đọc |
| Tin cậy | Test gửi 20.000 gói ngẫu nhiên hoặc bị sửa vào bộ đọc gói, không sập. Mạng chặn DNS: lỗi số 4 đã sửa | Đạt sau khi sửa |
| Bảo mật | ID và cổng ngẫu nhiên, lọc glue, chỉ nghe trên 127.0.0.1, tên miền lạ không chèn được mã vào trang demo. Lỗi số 2 ở mục 2 đã sửa | Đạt sau khi sửa, chưa có DNSSEC |
| Bảo trì | 369 test không cần mạng và 17 test hỏi server thật; pyflakes không có cảnh báo | Đạt |
| Linh hoạt | Test qua trên Windows và Ubuntu; resolver không cần cài thư viện, trang demo cần Streamlit; cú pháp hợp với Python 3.10 | Đạt, chưa thử trên máy khác |
| An toàn | Phần mềm không điều khiển thiết bị nào có thể gây hại cho người | Không áp dụng |

### Các lỗi đã tìm thấy và sửa

| # | Lỗi | Chuẩn | Đã sửa |
|---|---|---|---|
| 1 | `--serve` trả lời bình thường khi client dùng EDNS version lạ | RFC 6891 mục 6.1.3 (MUST) | Trả BADVERS, đã thử bằng `dig +edns=1` |
| 2 | `--serve` chấp nhận truy vấn có hai bản ghi OPT | RFC 6891 mục 6.1.1 (MUST) | Trả FORMERR |
| 3 | Zone trỏ NS về `127.0.0.1` khiến resolver hỏi chính máy đang chạy | Bảo mật | Bỏ qua địa chỉ 127.x và 0.x |
| 4 | Mạng chặn cổng 53 thì trang demo phải chờ 32 giây | Tin cậy | Còn khoảng 16 giây |

Ngoài ra:

- Trang web và `diagnose.py` từng tự kết luận riêng ai gây lỗi, nên có thể nói khác nhau. Giờ chỉ còn một nơi kết luận.
- Cache giờ hiểu rằng dưới một tên không tồn tại thì không có tên nào khác (RFC 8020, mức SHOULD).

Các lỗi trên đều có test, và các test đó đã fail trên code cũ.

### Những điểm chưa theo chuẩn, chấp nhận

| Điểm | Chuẩn | Lý do |
|---|---|---|
| `--serve` không có TCP | RFC 7766 | Chỉ dùng để demo |
| Resolver không kiểm tra DNSSEC | RFC 4035 | Ngoài phạm vi đề bài, `checkup.py` nhờ 1.1.1.1 |
| Không cập nhật danh sách root server khi khởi động | RFC 9609 | Danh sách ghi sẵn vẫn đúng ở ngày đối chiếu |
| Gửi tên đầy đủ cho mọi cấp | RFC 9156 | Đơn giản hơn khi giải thích từng bước |
| Zone hỏng: mỗi tên mới trong zone đó vẫn hỏi lại từ root một lần | RFC 9520 mục 3.3 | Mỗi lần chạy chỉ hỏi vài tên |

## Chưa kiểm tra

- Người dùng thật.
- Máy chiếu, mạng của trường và máy tính khác.
- Trình đọc màn hình, bàn phím và độ tương phản theo WCAG.
