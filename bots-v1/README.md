# HL - BOTS v1: điều tra vụ tấn công & deface web server

> Nạp dataset Splunk BOTS v1 (bản attack-only) vào Splunk server và tự điều tra chuỗi tấn công vào web `imreallynotbatman.com`. Mục tiêu: luyện cách dựng lại một cuộc xâm nhập web từ wire data + IDS + Sysmon.
> Ngày làm: 27/11/2026. Thuộc nhóm Threat Hunting trong [soc-home-lab](../README.md). Liên quan: [linux-endpoint](../linux-endpoint/README.md).

---

## 1. Nạp dataset — các bẫy

- **Dữ liệu đã index sẵn.** BOTS không "nhập rồi index lại" — giải nén nguyên một index (`botsv1_data_set`) vào `$SPLUNK_HOME/etc/apps/`. Vì vậy 135 MB **không tính vào license indexing**.
- **`homePath` trỏ vào chính app** (`$SPLUNK_HOME/etc/apps/botsv1_data_set/var/lib/splunk/...`), nên app tự chứa dữ liệu — chỉ cần copy vào `etc/apps`, không chuyển sang `$SPLUNK_DB`. Hướng dẫn chép cách của bản full (trỏ `$SPLUNK_DB`) sẽ ra 0 event.
- **`frozenTimePeriodInSecs = 377395200` (~11,96 năm).** Dữ liệu BOTS từ 8/2016 (~10 năm tuổi). Để retention mặc định (~6 năm) thì Splunk **đóng băng/xóa** toàn bộ ngay lần restart đầu → index rỗng. Gói đặt số lớn nên tránh được. Đừng hạ xuống.
- **Quyền file.** Splunk server chạy bằng user `splunk`; data thuộc `splunk:splunk`. Phải `chown -R splunk:splunk` app sau khi giải nén, và **restart bằng `sudo -u splunk`** (restart bằng root sẽ làm vài file thành của root → splunkd không ghi được).
- **Không cần cài add-on nào.** Kiểm trước khi cài: `stream:http`, `iis`, `XmlWinEventLog` (Sysmon), và cả `suricata` (`alert.*` qua auto-JSON) đều **tự tách field** — Stream đã tách lúc index. Tiết kiệm việc tải TA từ Splunkbase. Bài học: verify field thật trước, đừng cài theo danh sách.

**Sourcetype thật có (attack-only):** XmlWinEventLog 270k, stream:smb 151k, suricata 125k, WinEventLog 87k, WinRegistry 74k, stream:ip/tcp/http/dns..., fgt_* (FortiGate) 80k, iis 22k, nessus:scan 65. Tổng ~955k event.

---

## 2. Năm câu điều tra (query đã dùng)

> **Luôn `earliest=0` / All time.** Dữ liệu 2016, picker "Last 24 hours" sẽ ra rỗng. (Mẹo: `earliest=0` trong SPL đè lên picker, nhưng nên đặt picker = All time cho khớp, đừng dựa vào việc đè.)

### Câu 1 — IP web server imreallynotbatman.com
```spl
index=botsv1 earliest=0 sourcetype=stream:http site=imreallynotbatman.com
| stats count by dest_ip | sort - count
```
→ **192.168.250.70** (host Windows `we1149srv`). Phân biệt `site` (Host header, kẻ tấn công gõ) với `dest_ip` (IP thật).

### Câu 2 — IP brute-force (và tách khỏi IP scanner)
```spl
index=botsv1 earliest=0 sourcetype=stream:http http_method=POST uri_path="*administrator*"
| stats count by src_ip | sort - count
```
→ `23.22.63.114` (412 POST) và `40.80.148.42` (24 POST). Kiểm chéo:
```spl
index=botsv1 earliest=0 sourcetype=suricata alert.signature="ET SCAN Acunetix*"
| stats count by src_ip
```
→ **40.80.148.42 = máy quét (Acunetix)**; **23.22.63.114 = máy brute-force thật**. Bài học: scanner ≠ brute-forcer, đừng gộp.

### Câu 3 — Số mật khẩu đã thử
```spl
index=botsv1 earliest=0 sourcetype=stream:http http_method=POST uri_path="*administrator*"
| rex field=form_data "passwd=(?<passwd>[^&]+)"
| stats dc(passwd) as so_mat_khau count by src_ip
```
→ `23.22.63.114`: **412 mật khẩu khác nhau**. Nội dung POST nằm ở field `form_data` (`username=admin&passwd=...`), bị URL-encode.

### Câu 4 — Mật khẩu đăng nhập thành công
```spl
index=botsv1 earliest=0 sourcetype=stream:http http_method=POST uri_path="*administrator*"
| rex field=form_data "passwd=(?<passwd>[^&]+)"
| eval passwd=urldecode(passwd)
| stats count as so_lan dc(src_ip) as so_nguon values(src_ip) as cac_ip by passwd
| where so_lan > 1 | sort - so_lan
```
→ **`batman`**, gửi 2 lần từ 2 IP (`23.22.63.114` dò ra, `40.80.148.42` đăng nhập thật). Tín hiệu là **lặp lại + đổi nguồn**, không phải tần suất. *Bằng chứng chắc hơn:* kiểm response của lần `batman` từ `40.80.148.42` (mã chuyển hướng / kích thước khác loạt thất bại) — hai người có thể trùng mật khẩu, nên "lặp lại" chỉ là manh mối.

### Câu 5 — File thực thi lạ sau khi bị chiếm
```spl
index=botsv1 earliest=0 sourcetype=XmlWinEventLog EventCode=1
| rex field=Image "(?<exe>[^\\\\]+)$"
| stats count values(host) as host values(ParentImage) as cha by exe
| sort count
```
→ **`3791.exe`**, count 1, host `we1149srv`, **cha `cmd.exe`**. Lọc theo **độ hiếm + quan hệ cha-con**, không đoán tên. Lấy SHA256 ở field `Hashes`, tra VirusTotal → **66/71, trojan.swrort**, là bản **ApacheBench (ab.exe) bị trojan hóa**. (Đối chiếu SHA256 trên VT đúng bằng hash trong event, VT hiển thị tên gốc `ab.exe`.)

---

## 3. Chuỗi tấn công dựng lại được

```
40.80.148.42 (Acunetix) quét imreallynotbatman.com (192.168.250.70 / we1149srv)
        │
23.22.63.114 brute-force Joomla admin: 412 mật khẩu  →  tìm ra "batman"
        │
40.80.148.42 đăng nhập bằng admin/batman
        │
Trên we1149srv: cmd.exe  →  3791.exe (ApacheBench trojan, swrort)  →  deface/DoS
```
Recon, dò mật khẩu và đăng nhập đến từ **các máy khác nhau** — đúng cách một nhóm tấn công thật vận hành.

---

## 4. Bài học rút ra

- **Nạp dataset pre-indexed:** homePath tự chứa, frozenTime phải đủ lớn, quyền `splunk:splunk`, restart bằng `sudo -u splunk`.
- **Verify field trước khi cài add-on** — tiết kiệm được việc cài 5–6 TA.
- **`earliest=0` bắt buộc** với dữ liệu cũ; đừng để time picker đánh lừa.
- **Scanner ≠ brute-forcer:** luôn kiểm chéo IP qua nguồn khác (ở đây là suricata).
- **Mật khẩu thành công** nhận ra bằng lặp lại + đổi nguồn, xác nhận bằng response.
- **Săn tiến trình lạ** bằng độ hiếm + `ParentImage`, rồi xác thực bằng hash trên threat-intel, không khớp theo tên.

## 5. ATT&CK chạm tới
T1595 (Active Scanning), T1190 (Exploit Public-Facing App), T1110 (Brute Force), T1078 (Valid Accounts), T1059 (Command/Scripting — cmd.exe), T1105/T1486-ish (tool transfer & impact/deface).
