# HL - DVWA/Apache: web log cho SQL Injection + detection

> Dựng DVWA trên Apache (cùng máy với Universal Forwarder), đưa access log về Splunk, gửi payload SQLi từ Kali rồi tìm dấu vết, viết query phát hiện. Mục tiêu: hiểu rõ web server logging ghi được gì — và không ghi được gì — khi bị khai thác.
> Ngày làm: 02/12/2026. Thuộc nhóm Detection Engineering trong [soc-home-lab](../README.md). Liên quan: [linux-endpoint](../linux-endpoint/README.md), [bots-v1](../bots-v1/README.md).

---

## 1. Mô hình

```
Kali 192.168.48.129  --SQLi (GET + POST)-->  ubuntu-ep01 192.168.48.134
                                                │ Apache + PHP + MariaDB + DVWA (security=Low)
                                                │ access.log / error.log
                                                │ Universal Forwarder :9997
                                                ▼
                                    Splunk Enterprise 192.168.48.132
                                    index=web  (sourcetype access_combined, apache_error)
```

- DVWA cài **trực tiếp trên ep01** (chung máy với forwarder đang gửi log Linux/auditd), thay vì dựng thêm VM riêng — quyết định sau khi cân nhắc 5 phương án, chọn hướng tiết kiệm tài nguyên vì ep01 còn dư RAM/disk.
- Index `web` tách riêng khỏi `linux` để không trộn log ứng dụng web với log hệ điều hành.

---

## 2. Các bước đã làm

| Bước | Việc | Kết quả |
|---|---|---|
| 1 | Chọn nơi đặt DVWA (ep01 vs máy riêng), snapshot trước khi làm | Chọn cài trên ep01 |
| 2 | Cài Apache + PHP + MariaDB + DVWA, set security Low, kiểm truy cập từ Kali | DVWA chạy, đăng nhập được, security=low xác nhận qua UI |
| 3 | Cấu hình forwarder gửi access.log + error.log, tạo index `web`, kiểm field | 18 event ban đầu, field đầy đủ (clientip/method/uri_path/uri_query/status/bytes/referer/useragent), lag ~1s, số event khớp `wc -l` ở nguồn |
| 4 | Gửi SQLi GET (OR tautology + UNION) kèm đối chứng, tìm trong Splunk | OR: bypass WHERE, trả 5 user thay vì 1. UNION: lấy được 6 cặp user/password (MD5 hash) thật từ bảng `users` |
| 5 | Gửi SQLi qua POST (form login), kiểm chứng access log không chứa body | Xác nhận: access log và error log **không** ghi lại nội dung `$_POST`, chỉ có method/path/status/bytes |
| 6 | Viết query phát hiện SQLi trong access log, đánh giá FP/evasion | Query scoring theo nhiều chỉ báo; phát hiện và sửa lỗi encoding khiến rule tautology bị vô hiệu |

---

## 3. SPL dùng được

**Đối chứng trước khi test (baseline để so `bytes`):**
```spl
index=web sourcetype=access_combined uri_path="*sqli*" uri_query="id=1&*" earliest=0
| table _time clientip uri_query status bytes
```

**Tìm bằng chứng SQLi GET:**
```spl
index=web sourcetype=access_combined uri_path="*sqli*" earliest=0
| sort _time
| table _time clientip uri_path uri_query status bytes useragent
```

**Phân biệt GET/POST để kiểm chứng access log không chứa body:**
```spl
index=web sourcetype=access_combined uri_path="*login*" earliest=-10m
| table _time clientip method uri_path uri_query status bytes
```

**Query phát hiện SQLi (bản đã sửa lỗi encoding):**
```spl
index=web sourcetype=access_combined earliest=-24h
| eval uri_query_decoded=urldecode(uri_query)
| eval has_quote=if(match(uri_query_decoded, "'"), 1, 0)
| eval has_union=if(match(uri_query_decoded, "(?i)union\s+select"), 1, 0)
| eval has_select_from=if(match(uri_query_decoded, "(?i)select.+from"), 1, 0)
| eval has_tautology=if(match(uri_query_decoded, "(?i)\d\s*'?\s*(or|OR)\s*'?\s*\d"), 1, 0)
| eval has_comment=if(match(uri_query_decoded, "--\s|#"), 1, 0)
| eval score=has_quote+has_union+has_select_from+has_tautology+has_comment
| where score>=1
| table _time clientip uri_path uri_query score status bytes
| sort - score
```

**Đo lag nạp log:**
```spl
index=web sourcetype=access_combined earliest=-10m
| eval lag=_indextime-_time
| table _time lag
```

---

## 4. Bài học / phát hiện quan trọng

**4.1. Security level của DVWA là cookie theo từng phiên, không phải cấu hình server dùng chung.** Trình duyệt và phiên `curl` có `PHPSESSID` khác nhau → đổi Low trên trình duyệt không ảnh hưởng gì tới phiên `curl`. Mỗi kịch bản test tự động phải tự set `security=low` cho đúng phiên của nó.

**4.2. DVWA bảo vệ CSRF không chỉ ở login — `security.php` cũng cần `user_token`, và token đổi theo từng lần tải trang.** Lệnh POST đổi security level thiếu `user_token` vẫn trả về `302` (nhìn như thành công) nhưng DVWA âm thầm giữ nguyên mức cũ. Phải lấy token **từ chính trang `security.php`**, không dùng lại token của trang login.

**4.3. Mã 200/302 không nói lên gì về việc tấn công có hiệu quả hay không — theo cả 2 chiều.** Lúc đổi security level thất bại, mã vẫn là `302` dù không có gì thay đổi. Lúc 3 request SQLi khác payload trả về cùng status + cùng `bytes` hệt nhau, đó mới là dấu hiệu tấn công **chưa** chạm được logic — phải so `bytes` với baseline đã xác nhận, không nhìn status code.

**4.4. `grep -c` đếm số dòng khớp, không đếm số lần xuất hiện.** DVWA xuất HTML không có ký tự xuống dòng thật giữa các dòng kết quả (chỉ có `<br />`), nên 5 lần "First name" vẫn nằm trên 1 dòng → `grep -c` luôn ra 1. Phải dùng `grep -o ... | wc -l` để đếm đúng.

**4.5. Regex loại trừ ký tự (`[^<]*`) có thể âm thầm không khớp nếu nội dung thật có chứa ký tự bị loại trừ.** `<pre>[^<]*</pre>` không khớp được khối `<pre>` thật của DVWA vì bên trong có thẻ `<br />` (chứa dấu `<`). Dùng `.* ` thay vì `[^<]*` khi không chắc nội dung có lồng thẻ khác.

**4.6. `bytes` trong access log có thể là `%O` (tổng byte gửi đi, gồm cả header) chứ không phải `%b` (thuần body) như sách thường mô tả.** So với kích thước file lưu bằng `curl -o` (chỉ có body) lệch một khoảng **cố định** (~272 byte trong lab này) — đúng bằng cỡ phần header HTTP không đổi giữa các response. Không ảnh hưởng tới việc phát hiện tấn công, nhưng phải biết cấu hình LogFormat thật trước khi so sánh số liệu tuyệt đối.

**4.7. Access log (và cả error log mặc định) không bao giờ ghi lại body của POST.** Đã kiểm chứng bằng thực nghiệm, không chỉ tin theo giáo trình: gửi `username=admin' OR '1'='1` qua POST, log chỉ có `"POST /DVWA/login.php" 302 420` — không một ký tự nào của payload lộ ra. Đây là giới hạn cấu trúc của log tầng web server, muốn bù phải dùng ModSecurity audit log, logging tầng ứng dụng, hoặc WAF — đổi lại là chi phí hiệu năng, log giờ chứa **mật khẩu dạng plaintext** (vi phạm nhiều chuẩn tuân thủ như PCI-DSS/GDPR nếu không redact), và dung lượng log tăng mạnh.

**4.8. Detection rule dựa trên regex phải so khớp trên giá trị đã decode, không phải giá trị thô URL-encoded.** Rule tautology (`\d'\s*(or|OR)...`) tìm dấu `'` thật nhưng `uri_query` lưu `%27` — rule này trên thực tế **không hề hoạt động**, chỉ "ăn may" nhờ rule khác (`has_quote`) cũng đang so trên `%27` kéo điểm lên. Phát hiện được lỗ hổng này ngay trong chính bài lab, không phải tình huống giả định — bài học: luôn `urldecode()` trước khi viết pattern, và luôn tự kiểm từng rule con có thật sự khớp hay chỉ "ăn theo" rule khác.

**4.9. Detection nên nhắm vào ý định trong request, không chờ xác nhận tấn công thành công.** Query ở bước 6 bắt được payload UNION/OR ở **cả 2 lần** — lần đầu khi app còn chặn (status 302, chưa hiệu quả) và lần sau khi app đã lộ (status 200, lấy được dữ liệu). Một SOC rule tốt phải cảnh báo ngay từ lần đầu, không đợi tấn công thành công mới phát hiện.

---

## 5. Giới hạn & hướng tiếp

- Chỉ test ở mức Low; chưa thử Medium/High để so sánh mức độ khó bypass khi có sanitization một phần.
- Query phát hiện SQLi chỉ bao phủ được GET (`uri_query`) — hoàn toàn mù với SQLi gửi qua POST do giới hạn access log đã chứng minh ở mục 4.7. Muốn phát hiện SQLi qua POST bắt buộc phải có nguồn log khác (ModSecurity/app log).
- Chưa thử blind/time-based SQLi (`SLEEP()`) — loại này không để lại pattern trong log, chỉ phát hiện được qua theo dõi thời gian phản hồi bất thường.
- Hướng mở rộng: bật ModSecurity (CRS) làm WAF thật trên ep01, so log WAF với access log hiện tại; hoặc thêm logging tầng ứng dụng có mask password trước khi ghi.

---

## 6. ATT&CK chạm tới

**T1190 — Exploit Public-Facing Application** (kỹ thuật chính): toàn bộ chuỗi tấn công — từ OR tautology bypass đến UNION-based data extraction — đều là khai thác lỗ hổng của ứng dụng web công khai (DVWA/Apache). ATT&CK không có sub-technique riêng cho "SQLi kéo dữ liệu qua UNION"; việc lấy được credential là **hệ quả** của T1190 chứ không map sang một technique Credential Access riêng, vì attacker không truy cập kho lưu trữ mật khẩu mà khai thác lỗi logic truy vấn của chính ứng dụng.

---

## 7. Bullet CV (EN)

**Web Application Attack Detection (Splunk, Apache)**
- Deployed a vulnerable web app (DVWA/Apache) alongside a Splunk forwarder, ingesting `access_combined` logs and verifying field extraction and sub-second ingestion lag.
- Reproduced and detected SQL injection (T1190) via both tautology-based (`OR '1'='1'`) and UNION-based data extraction, using `bytes`-based baseline comparison rather than HTTP status code to confirm exploitation.
- Built a multi-indicator SPL detection rule for SQLi in access logs, identified and fixed a URL-encoding blind spot in the detection logic, and empirically confirmed that default Apache logging does not capture POST request bodies — documenting the resulting detection gap and remediation trade-offs (ModSecurity audit logging, plaintext-credential compliance risk).
