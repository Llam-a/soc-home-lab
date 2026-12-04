# SOC Home Lab — Splunk Detection Engineering & Threat Hunting

Home lab SOC cá nhân, dựng bằng VMware + Splunk Enterprise, dùng để luyện 2 nhóm kỹ năng cho vị trí SOC intern: **tự xây hạ tầng + viết detection** và **điều tra khi được giao dữ liệu/ticket có sẵn**. Mỗi project dưới đây có thể đọc độc lập; README này chỉ tổng hợp bức tranh chung và cách các project liên kết với nhau.

> **English summary.** A personal SOC home lab (VMware + Splunk Enterprise) split into two skill tracks: *detection engineering* (building the infrastructure myself and writing/testing Splunk detections — Windows brute force, a Windows intrusion chain, a Linux endpoint, and a vulnerable web app) and *threat hunting* (investigating a public attack dataset). Each sub-project is a standalone repo or folder with its own README; this page is the map between them.

---

## 1. Kiến trúc toàn lab

```mermaid
flowchart LR
  K["Kali 192.168.48.129<br/>(máy tấn công)"]

  subgraph W10["Windows 10 Pro 192.168.48.131"]
    direction TB
    S1["Sysmon + Security + PowerShell log"]
  end

  subgraph EP01["Ubuntu ep01 192.168.48.134"]
    direction TB
    S2["auth.log + auditd"]
    S3["DVWA / Apache access.log"]
  end

  K -- "RDP/SMB brute-force, PowerShell sim" --> W10
  K -- "SSH brute-force, SQLi" --> EP01

  W10 -- "Universal Forwarder" --> SP
  EP01 -- "Universal Forwarder" --> SP

  subgraph SP["Splunk Enterprise — Ubuntu 192.168.48.132"]
    direction TB
    I1["index=wineventlog, sysmon"]
    I2["index=linux"]
    I3["index=web"]
    I4["index=botsv1 (dataset công khai, nạp sẵn)"]
  end
```

- 3 máy chính dùng chung cho cả 2 nhóm: Kali (tấn công), Windows 10 (nền tảng Windows), ep01 (nền tảng Linux — chạy cả Linux endpoint lẫn DVWA để tiết kiệm tài nguyên).
- Dataset BOTS v1 không qua forwarder — nạp thẳng dưới dạng pre-indexed app vào cùng Splunk server, dùng chung hạ tầng điều tra.

---

## 2. Danh sách project

### Detection Engineering — tự dựng hạ tầng + tự viết detection

| Project | Mô tả | ATT&CK | Link |
|---|---|---|---|
| **T1110 Brute-force (Windows)** | Mô phỏng brute-force + password spraying trên Windows, 4 rule SPL dùng `streamstats` | T1110.001, T1110.003, T1078 | [splunk-t1110-detection-lab](https://github.com/Llam-a/splunk-t1110-detection-lab) |
| **Windows Intrusion Chain** | PowerShell thực thi → đọc LSASS → di chuyển ngang SMB/RDP, 5 rule, detection matrix kiểm thử từng rule | T1059.001, T1003.001, T1021.001/.002 | [windows-endpoint-detection-lab](https://github.com/Llam-a/windows-endpoint-detection-lab) |
| **Linux Endpoint** | Thêm endpoint Ubuntu, detect SSH brute-force + theo dõi thay đổi `/etc/passwd` qua auditd | T1110, T1098/T1136 | [linux-endpoint/](linux-endpoint/) |
| **DVWA SQLi (Apache)** | Dựng web dễ tổn thương, tái hiện SQL injection (tautology + UNION), viết + vá lỗi rule phát hiện | T1190 | [dvwa-sqli/](dvwa-sqli/) |

### Threat Hunting — điều tra trên dữ liệu có sẵn

| Project | Mô tả | ATT&CK | Link |
|---|---|---|---|
| **BOTS v1 — Web Defacement** | Nạp dataset công khai của Splunk, tự điều tra chuỗi tấn công thật (scan → brute-force → login → trojan) | T1595, T1190, T1110, T1078, T1059 | [bots-v1/](bots-v1/) |

---

## 3. Bảng ATT&CK coverage tổng hợp

| Tactic | Technique | Project |
|---|---|---|
| Reconnaissance | T1595 — Active Scanning | BOTS v1 |
| Initial Access | T1190 — Exploit Public-Facing Application | DVWA SQLi |
| Initial Access | T1110 — Brute Force (.001/.003) | T1110 lab, Linux Endpoint, BOTS v1 |
| Execution | T1059.001 — PowerShell | Windows Intrusion Chain |
| Credential Access | T1003.001 — LSASS Memory | Windows Intrusion Chain |
| Persistence / Privilege Escalation | T1078 — Valid Accounts | T1110 lab, BOTS v1 |
| Persistence | T1098/T1136 — Account Manipulation | Linux Endpoint |
| Lateral Movement | T1021.001/.002 — RDP/SMB | Windows Intrusion Chain |

---

## 4. Kỹ năng thể hiện

- **Xây dựng SIEM pipeline**: Universal Forwarder, index theo nguồn dữ liệu, xác minh field extraction và độ trễ nạp log trước khi tin vào bất kỳ query nào.
- **Detection engineering**: viết rule, kiểm thử bằng case đối chứng + case né rule, tinh chỉnh dựa trên false positive thật đo được (không chỉ viết 1 lần rồi để đó).
- **Threat hunting**: đặt câu hỏi điều tra, dùng phương pháp dự đoán-rồi-kiểm-chứng (`fieldsummary` trước khi viết query), phân biệt tín hiệu thật với nhiễu (scanner vs brute-forcer, độ hiếm tiến trình + quan hệ cha-con).
- **Đọc đúng giới hạn của log**: hiểu rõ web server access log không ghi POST body, HTTP 200 không đồng nghĩa thất bại, auditd gắn key chỉ vào 1 loại record — và biết khi nào cần nguồn log khác (ModSecurity, app-level logging) thay vì cố ép 1 nguồn log làm việc nó không làm được.

---

*Repo này là bản tổng hợp — chi tiết đầy đủ (kiến trúc máy, câu lệnh, ảnh chụp Splunk, bài học) nằm trong README của từng project.*
