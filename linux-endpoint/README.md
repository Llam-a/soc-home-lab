# HL - Linux Endpoint: thu thập log + detection SSH brute-force & auditd

> Bổ sung một endpoint Linux vào home lab Splunk. Mục tiêu: đưa log Linux (auth + auditd) về Splunk, phát hiện brute-force SSH và theo dõi thay đổi `/etc/passwd`, rồi so cách Linux và Windows ghi cùng một hành vi.
> Ngày làm: 26–27/11/2026. Thuộc nhóm Detection Engineering trong [soc-home-lab](../README.md). Liên quan: [splunk-t1110-detection-lab](https://github.com/Llam-a/splunk-t1110-detection-lab) (cùng kỹ thuật T1110, nền tảng Windows).

---

## 1. Mô hình

```
Kali 192.168.48.129  --SSH brute-force-->  ubuntu-ep01 192.168.48.134
                                              │ auth.log (sshd)
                                              │ audit.log (auditd)
                                              │ Universal Forwarder :9997
                                              ▼
                                  Splunk Enterprise 192.168.48.132
                                  index=linux  (sourcetype linux_secure, linux_audit)
```

- `ubuntu-ep01` **clone** từ VM Ubuntu đang chạy Splunk (nhanh hơn cài mới), 2 GB RAM, NAT cùng dải.
- Lab giờ có 3 nguồn: Windows (Sysmon + Security), Linux auth, Linux audit, cùng về một Splunk.

---

## 2. Các bước đã làm

| Bước | Việc | Kết quả |
|---|---|---|
| 1 | Clone VM, đổi danh tính, cài openssh-server + auditd, UTC | ep01 tách khỏi máy Splunk, SSH nghe cổng 22 |
| 2 | Cài Universal Forwarder, tạo index `linux`, gửi auth.log + audit.log | Forwarder `active`, kết nối ESTAB tới :9997 |
| 3 | Kiểm tra log về, field đã tách | 135 event, giờ đúng, lag < 1s |
| 4 | Brute-force SSH từ Kali, so với 4625 Windows | 15 invalid-user + 15 real-user từ 1 IP trong ~2 phút |
| 5 | Audit rule `-w /etc/passwd -p wa`, tạo/xóa user thử | Bắt được `useradd`/`userdel`, `auid` tố cáo người thật |

---

## 3. SPL dùng được

**Index có dữ liệu không (không phụ thuộc khung thời gian):**
```spl
| eventcount summarize=false index=linux
```

**Brute-force: gom theo IP nguồn, tách user lạ khỏi user thật**
```spl
index=linux sourcetype=linux_secure "Failed password" earliest=-30m
| rex "sshd\[\d+\]: Failed password for (?<invalid>invalid user )?(?<target_user>\S+) from (?<src_ip>\S+)"
| eval user_type=if(isnull(invalid), "user có thật", "user không tồn tại")
| stats count by src_ip target_user user_type
| sort - count
```
(Phần `sshd\[\d+\]:` ở đầu để loại các dòng log `sudo ... grep 'Failed password'` của chính mình — xem Bài học 5.)

**Nhịp độ theo phút (hình dạng brute-force):**
```spl
index=linux sourcetype=linux_secure "Failed password" earliest=-30m
| timechart span=1m count by user
```

**auditd: ghép mọi bản ghi của một hành động theo audit event id**
```spl
index=linux sourcetype=linux_audit earliest=-15m
| rex field=_raw "audit\((?<aid>[0-9.]+:[0-9]+)\)"
| stats values(type) as types values(comm) as comm values(exe) as exe values(auid) as auid values(key) as key by aid
| sort - aid
```

**Giải mã PROCTITLE (hex → dòng lệnh):**
```spl
index=linux sourcetype=linux_audit type=PROCTITLE earliest=-15m
| rex field=_raw "proctitle=(?<pt_hex>[0-9A-F]+)"
| eval cmd=replace(urldecode("%".replace(pt_hex,"(..)","\1%")),"%00"," ")
| table _time pt_hex cmd
```

---

## 4. Linux vs Windows: cùng hành vi, log khác nhau

| | Linux (auth.log) | Windows (Security 4625) |
|---|---|---|
| Nơi ghi | `sshd` ra syslog | Audit subsystem |
| User không tồn tại | chuỗi `invalid user` trong text | `Sub_Status 0xC0000064` |
| Sai mật khẩu (user thật) | không có `invalid user` | `Sub_Status 0xC000006A` |
| IP nguồn | phải tự tách bằng `rex` | field `Source_Network_Address` sẵn |
| User | tách từ text | field `Account_Name` |

Ý rút ra khi phỏng vấn: Windows cho field có cấu trúc sẵn; Linux buộc phải parse text, nên chất lượng detection phụ thuộc regex mình viết.

---

## 5. Bài học / phát hiện (phần quan trọng nhất)

**5.1. Forwarder không còn chạy bằng root.** Từ bản 9.1, gói .deb tạo user `splunkfwd`. Nhiều hướng dẫn cũ chạy `sudo ./splunk start` kiểu root → file của forwarder thuộc root, sau này `splunkfwd` không ghi được vào thư mục của chính nó. Phải khởi động lần đầu bằng `sudo -u splunkfwd`. (Mình đã mắc đúng lỗi này: lệnh `btool` chạy bằng root làm hỏng quyền `btool.log`, phải `chown -R splunkfwd:splunkfwd`.)

**5.2. Quyền đọc log: dùng nhóm `adm`, không dùng setfacl.** Trên Ubuntu, `auth.log` là `syslog:adm 640`, `/var/log/audit/audit.log` là `root:adm 640`. Chỉ cần `usermod -aG adm splunkfwd` là đọc được cả hai. Không dùng `setfacl` vì mỗi lần logrotate tạo file mới, ACL đặt trên file cũ mất → forwarder âm thầm ngừng gửi. Quyền theo nhóm thì bền. **Đánh đổi:** nhóm `adm` đọc rộng hơn mức cần; môi trường thật nên cân nhắc.

**5.3. Index phải tạo TRƯỚC khi forwarder gửi.** Dữ liệu gửi vào index chưa tồn tại bị bỏ, chỉ có cảnh báo trong Messages. Index `linux` tạo trên Splunk server, không phải trên forwarder.

**5.4. Fishbucket giữ vị trí đã đọc.** Lần chạy đầu (lúc thiếu outputs.conf) forwarder đã đọc hết file và lưu offset vào fishbucket. Khi sửa xong, nó đọc tiếp từ offset đó chứ không đọc lại từ đầu → phần log cũ không về Splunk. Bài học: "forwarder đang chạy và đã đọc file" ≠ "dữ liệu đã nằm trong Splunk".

**5.5. Ubuntu 24.04 đổi định dạng thời gian auth.log.** Nay là ISO 8601 có timezone: `2026-11-26T16:56:32.439903+00:00`, không còn `Nov 26 16:56:32`. Regex cũ bám định dạng cũ sẽ hỏng. Đặt máy về UTC để timeline khớp Windows; lệch giờ giữa các máy tạo "độ trễ giả".

**5.6. Độ trễ nạp log < 1 giây.** Ngược hẳn với 40 phút từng gặp ở máy Windows (do IOWait). Lý do: ep01 nhẹ, ổ đĩa chưa bị tranh chấp. Đo bằng `lag = _indextime - _time`.

**5.7. Đếm bằng match chuỗi thô lẫn cả log của admin.** Câu `"Failed password"` bắt luôn các dòng `sudo ... grep 'Failed password'` do chính mình gõ (chuỗi đó nằm trong field COMMAND). → rule thật phải neo theo tiến trình: `sshd\[\d+\]: Failed password...`.

**5.8. Field `user` do add-on tách bị sai với dòng `invalid user`.** Vì vậy tự viết `rex` là cần thiết, không phải màu mè. Luôn có một câu đối chứng ở nguồn (`grep -c` trên máy) để biết Splunk có bỏ sót event không.

**5.9. auid vs uid — chìa khóa truy vết.** Khi tạo user bằng `sudo useradd`: `uid=0` (root) nhưng `auid=1000` (labadmin). `auid` (login uid) giữ nguyên qua `sudo`/`su`, nên "ai thực sự làm" phải đọc `auid`, không phải `uid`.

**5.10. Một hành động = nhiều bản ghi audit, dính nhau qua event id.** `useradd` sinh `SYSCALL`, `PATH`, `PROCTITLE`, `CWD`... cùng một `audit(...:serial)`. Nhãn `-k passwd_change` **chỉ gắn vào SYSCALL**, nên lọc `key=passwd_change type=PROCTITLE` ra 0 kết quả. Muốn ghép đủ một hành động thì nhóm theo audit event id, không theo key. Số serial reset sau reboot → đừng dùng riêng serial làm khóa duy nhất.

**5.11. Rule auditctl trực tiếp không bền.** `auditctl -w ...` mất sau reboot. Phải ghi vào `/etc/audit/rules.d/*.rules` rồi `augenrules --load`. Hướng dẫn hay chỉ cách tạm thời → sau một lần reboot detection "tự nhiên hỏng".

**5.12. auditd ồn hay không là do rule.** auditd mới cài KHÔNG có rule nào, khá yên. Nó chỉ ồn khi dán bộ rule lớn hoặc theo dõi `-p r` (đọc `/etc/passwd` xảy ra liên tục). Dùng `-p wa` (chỉ write + attribute) là đủ cho mục tiêu, tránh ngập log.

**5.13. CONFIG_CHANGE tự ghi lại việc sửa audit.** Hành động nạp rule của mình xuất hiện dưới `type=CONFIG_CHANGE`. Tức là kẻ tấn công tắt/sửa audit rule cũng để lại dấu ở đây.

---

## 6. Giới hạn & hướng tiếp

- Mới dừng ở điều tra bằng search; **chưa lưu thành Scheduled Alert** như 5 rule bên Windows. Bước tiếp: lưu 2 alert (brute-force SSH, thay đổi `/etc/passwd`), có throttle + lọc `_indextime`.
- Chỉ 1 host, tài khoản cục bộ, chưa có baseline dài.
- Mô phỏng an toàn: không khai thác thật, không chiếm được máy.

---

## 7. Bullet CV (EN)

**Linux Endpoint Detection (Splunk, auditd)** — github.com/Llam-a/... *(nếu đẩy lên repo)*
- Onboarded a Linux endpoint to a Splunk home lab via Universal Forwarder (non-root `splunkfwd`, `adm`-group log access), ingesting `auth.log` and `auditd` into a dedicated index.
- Detected SSH brute-force (T1110) by parsing `sshd` logs with `rex`, separating invalid-user from valid-user attempts, and contrasting the telemetry with Windows 4625 sub-status codes.
- Built a selective auditd watch on `/etc/passwd` (T1098/T1136) and traced the real actor through `auid` across `sudo`, stitching multi-record audit events by audit ID.
