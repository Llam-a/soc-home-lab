# SOC Home Lab

Một home lab Splunk + Active Directory tự dựng, dùng để thực hành **detection engineering**: tấn công từ Kali, điều tra log trong Splunk, viết detection rồi kiểm thử dương tính, âm tính và end-to-end. Mỗi kịch bản là một repo riêng; repo này là mục lục.

> Nội dung trong từng repo đều là kết quả đã chạy và kiểm chứng trong lab, không phải logic viết sẵn chưa test.

## Mô hình lab

| Máy | IP | Vai trò |
|---|---|---|
| SPL01 | 192.168.48.20 | Splunk Enterprise (SIEM) |
| DC01 | 192.168.48.10 | Domain Controller `lab.internal` (Windows Server 2025) |
| WS01 / WS02 | 192.168.48.101 / .102 | Máy trạm Windows trong domain |
| LNX01 | 192.168.48.30 | Máy chủ Ubuntu (auditd) |
| web01 | 192.168.48.40 | Web server Apache + DVWA |
| Kali | 192.168.48.50 | Máy tấn công |

```mermaid
flowchart LR
    Kali["Kali<br/>(attacker)"] --> web01["web01<br/>DVWA"]
    Kali --> LNX01["LNX01<br/>Ubuntu"]
    Kali --> WS["WS01 / WS02<br/>Windows"]
    Kali --> DC01["DC01<br/>lab.internal"]
    web01 -. UF .-> SPL01["SPL01<br/>Splunk"]
    LNX01 -. UF .-> SPL01
    WS -. UF .-> SPL01
    DC01 -. UF .-> SPL01
```

## Các kịch bản

| Repo | Nội dung | Detection |
|---|---|---|
| [splunk-t1110-detection-lab](https://github.com/Llam-a/splunk-t1110-detection-lab) | Password guessing và password spraying vào domain Windows; điều tra rồi viết rule nêu tên tài khoản bị chiếm | 2 |
| [lsass-pth-detection-lab](https://github.com/Llam-a/lsass-pth-detection-lab) | PowerShell ẩn → tắt Defender → dump LSASS → Pass-the-Hash sang máy khác | 4 |
| [linux-endpoint-detection-lab](https://github.com/Llam-a/linux-endpoint-detection-lab) | SSH brute-force trên Ubuntu rồi cài SSH key làm cửa sau; auth.log + auditd FIM | 3 |
| [dvwa-sqli-detection-lab](https://github.com/Llam-a/dvwa-sqli-detection-lab) | SQL injection vào DVWA, phát hiện trong Apache access log | 1 |
| [pivot-web-to-ad-detection](https://github.com/Llam-a/pivot-web-to-ad-detection) | **Chuỗi xuyên nền tảng:** Command Injection trên web01 → lấy credential service account → admin trên WS01 | 2 |

Repo `pivot-web-to-ad-detection` nối kịch bản DVWA (cùng web01) với kịch bản LSASS → Pass-the-Hash (cùng WS01), nên có thể đọc ba repo này thành một chuỗi từ web server vào domain.

## ATT&CK đã phủ

| Kỹ thuật | Repo |
|---|---|
| T1110.001 Password Guessing | splunk-t1110, linux-endpoint |
| T1110.003 Password Spraying | splunk-t1110 |
| T1059.001 PowerShell | lsass-pth |
| T1562.001 Impair Defenses | lsass-pth |
| T1003.001 LSASS Memory | lsass-pth |
| T1021.002 SMB/Admin Shares | lsass-pth |
| T1053.005 Scheduled Task | lsass-pth |
| T1078 / T1078.003 Valid Accounts | pivot, linux-endpoint |
| T1098.004 SSH Authorized Keys | linux-endpoint |
| T1046, T1033, T1082, T1087.001 Discovery | linux-endpoint |
| T1190 Exploit Public-Facing Application | dvwa-sqli, pivot |
| T1552.001 Credentials in Files | pivot |

## Kỹ năng thể hiện

- Dựng log pipeline (Universal Forwarder → Splunk) cho Windows, Linux và web server, kiểm tra từng bước.
- Điều tra từ log thô, dựng timeline, phân biệt hoạt động của admin với kẻ tấn công.
- Viết detection ngắn, kiểm thử dương tính, âm tính (có control check) và end-to-end bằng scheduled alert.
- Phát hiện và xử lý false positive thật khi chạy rule trên dữ liệu thật.
- Ghi rõ giới hạn của từng rule và của lab.
