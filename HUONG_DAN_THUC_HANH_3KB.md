# Hướng dẫn Thực hành 3 Kịch bản (KB1 → KB2 → KB3)

> Tài liệu kiến trúc & cài đặt 3 VM xem tại [README.md](./README.md).

Thực hiện trên **3 máy ảo (3 VM)** cùng mạng LAN ảo `192.168.122.0/24` nhằm chứng minh **trọn chu trình quản lý logs hệ thống mạng**: thu thập đa nguồn & độ tin cậy (**KB1**), vòng đời lưu trữ & toàn vẹn bằng chứng số + kiểm toán CSDL (**KB2**), và phát hiện tấn công + phản ứng tự động SOAR (**KB3**).

---

## 1. Thông tin hệ thống & Tài khoản

| Thành phần | Địa chỉ | Ghi chú |
|---|---|---|
| **VM1 (`ubuntu-target`)** | `192.168.122.101` | Website tại `http://192.168.122.101`, Response API `:5001` |
| **VM2 (`ubuntu-logserver`)** | `192.168.122.102` | Splunk Web `http://192.168.122.102:8000` (hoặc `http://127.0.0.1:8000` trên VM2), Bridge `:8080`, SOAR `:5050`, Syslog `:5514` |
| **VM3 (`kali-attacker`)** | `192.168.122.104` | Chạy `kb1_syslog_test.py`, Burp Suite Intruder, `kb3_web_bruteforce.sh` |

**Tài khoản Website (`http://192.168.122.101/login`):**
- **Quản trị viên (`admin`):** `admin` / `Admin@2026` *(toàn quyền điểm & quản lý tài khoản)*
- **Giáo viên (`teacher`):** `giaovien` / `Gv@2026` *(xem, thêm, sửa điểm; không được xóa học sinh)*
- **Học sinh (`student`):** `hs01` → `hs15` / `Hs@2026` *(chỉ xem điểm của chính mình)*

---

## 2. Chuẩn bị trước khi bắt đầu

1. **Trên VM2 — Terminal 1** *(theo dõi log phản ứng SOAR theo thời gian thực)*:
   ```bash
   journalctl -u ltkb-soar -f
   ```
2. **Trên VM2 — Terminal 2** *(kiểm tra kết nối & dọn sạch blacklist)*:
   ```bash
   cd ~/ltkb
   python3 ip_ctl.py test
   python3 ip_ctl.py unblock --all
   ```
3. **Trên Splunk Web (`http://127.0.0.1:8000`):**
   - Mở tab **App Search & Reporting → Search** để dán các câu SPL kiểm chứng.
   - Mở tab **Dashboards → LTKB - Quan ly Logs Tap trung & Canh bao SOAR** để theo dõi trực quan.

---

## 3. Kịch bản 1 (KB1): Thu thập đa nguồn, chuẩn Syslog & Độ tin cậy (~3 phút)

**Mục tiêu:** Chứng minh hệ thống thu thập đồng thời qua **Agent** (Splunk Universal Forwarder `:9997`) và **Agentless** (Syslog RFC 5424 `:5514`), đồng bộ thời gian **NTP**, tách trường chuẩn hóa và đo thực tế tỷ lệ mất gói **TCP vs UDP**.

### Bước 1: Kiểm tra đồng bộ thời gian NTP trên cả 3 VM
Chạy trên **VM1, VM2 và VM3**:
```bash
timedatectl status | grep -E "Local time|Time zone|NTP service|synchronized"
```
→ Xác nhận cả 3 máy cùng múi giờ `Asia/Ho_Chi_Minh`, `NTP service: active`, `System clock synchronized: yes`.

### Bước 2: Gửi Syslog RFC 5424 từ VM1 (`rsyslog`) và giả lập router từ VM3
- **Trên VM1**, gửi 1 bản tin qua facility `local0.warn`:
  ```bash
  logger -p local0.warn -t ltkb-vm1 "KB1 test rsyslog TCP tu VM1"
  ```
- **Trên VM3** *(giả lập router/switch không cài Splunk Forwarder)*, gửi thẳng về VM2 qua TCP `:5514`:
  ```bash
  logger -n 192.168.122.102 -P 5514 -T --rfc5424 -p local0.err -t core-router "Interface eth0 link down"
  ```
- **Trên Splunk Search**, kiểm tra:
  ```spl
  index=main sourcetype=syslog ("ltkb-vm1" OR "core-router")
  ```
  → Thấy bản tin chuẩn RFC 5424 (`<PRI>1 ...`) từ cả VM1 và thiết bị giả lập `core-router` (`host=192.168.122.104`).

### Bước 3: Bắn 5.000 gói đo tỷ lệ mất gói TCP vs UDP (trên VM3)
```bash
python3 ~/kb1_syslog_test.py --host 192.168.122.102 --port 5514 --proto both --count 5000
```
- Chờ `3–5 giây`, dán đúng câu SPL mà script in ra vào **Splunk Search**, ví dụ:
  ```spl
  index=main sourcetype=syslog "run_id=<MA_RUN_ID>" | stats count, dc(seq) as unique_seq by proto
  ```
- **Quan sát:** đối chiếu số bản tin thực nhận trên Splunk với mốc `5000` gửi đi cho từng giao thức `tcp` và `udp` *(nếu mạng ảo quá nhanh mà UDP chưa rơi gói, có thể thử lại với `--count 20000`)*.

### Bước 4: Kiểm tra đa nguồn (4 lớp mạng) & tách trường tự động
Trên **Splunk Search**:
```spl
index=main | stats count by sourcetype | sort -count
```
→ Thấy đầy đủ các nguồn: `syslog` (Mạng), `ufw_log` (Firewall), `linux_secure` (OS), `access_combined` / `nginx:plus:error` (Proxy), `student_web_app` (Ứng dụng), `student_db_audit` (CSDL).

---

## 4. Kịch bản 2 (KB2): Vòng đời log 3 tầng, Toàn vẹn HMAC-SHA256 & Kiểm toán CSDL (~4–5 phút)

### Phần 2a — Xoay vòng log 3 tầng & Chuỗi băm toàn vẹn

#### Bước 1: Tầng App (`RotatingFileHandler`) & Tầng OS (`logrotate`) trên VM1
1. Tạo drop-in tạm thời để hạ ngưỡng xoay vòng `app.log` xuống **128 KB** (giữ tối đa **3** bản sao lưu) cho dễ demo:
   ```bash
   sudo mkdir -p /etc/systemd/system/ltkb-student-web.service.d
   printf "[Service]\nEnvironment=\"APP_LOG_MAX_BYTES=131072\"\nEnvironment=\"APP_LOG_BACKUP_COUNT=3\"\n" | \
     sudo tee /etc/systemd/system/ltkb-student-web.service.d/demo.conf
   sudo systemctl daemon-reload
   sudo systemctl restart ltkb-student-web.service
   ```
2. Chạy script kiểm thử rotation:
   ```bash
   sudo ~/kb2_log_rotation.sh
   ```
   *(Nếu chạy trên VM1 chưa copy script vào `~`, gọi trực tiếp `sudo /home/<user>/ltkb/kb2_log_rotation.sh`.)*
3. **Quan sát:**
   - Thư mục `/var/log/student-web/` chỉ giữ **tối đa 4 tệp** (`app.log`, `.1`, `.2`, `.3`), tệp cũ hơn đã tự bị xóa.
   - `logrotate` tự nén `/var/log/ltkb-demo.log` thành `.gz`, giảm dung lượng `> 90%`.
   - Dán câu SPL script in ra vào **Splunk Search**:
     ```spl
     index=main sourcetype=student_web_app "kb2-rot-<MA_RUN_ID>" | stats count
     ```
     → Kết quả **`count = 2000`**: chứng minh Splunk Forwarder đọc liên tục xuyên suốt khi tệp xoay vòng, không mất dòng và không đọc lặp.
4. *(Nhớ tháo drop-in sau khi xong KB2a hoặc cuối buổi nếu muốn trả về ngưỡng mặc định `5 MB`:)*
   ```bash
   sudo rm -f /etc/systemd/system/ltkb-student-web.service.d/demo.conf
   sudo systemctl daemon-reload && sudo systemctl restart ltkb-student-web.service
   ```

#### Bước 2: Kiểm tra chính sách bucket của Splunk trên VM2
```bash
sudo /opt/splunk/bin/splunk btool indexes list main --debug | grep -E "maxDataSize|maxTotalDataSizeMB|frozenTimePeriodInSecs|coldToFrozenDir"
```
→ Thấy rõ `maxTotalDataSizeMB = 512`, `frozenTimePeriodInSecs = 2592000` (30 ngày) và `coldToFrozenDir`.

#### Bước 3: Lưu trữ nén, kiểm tra toàn vẹn HMAC-SHA256 & dọn `bridge.db` trên VM2
Chạy lần lượt trên **VM2** (`cd ~/ltkb`):
1. Xem dung lượng `bridge.db` trước khi dọn:
   ```bash
   ls -lh /opt/ltkb/bridge.db*
   ```
2. Tạo gói lưu trữ đợt 1, phát sinh thêm 1 dòng log rồi tạo tiếp gói đợt 2 *(để `manifest.json` có chuỗi 2 mắt xích)*:
   ```bash
   python3 log_archive.py archive
   logger -n 127.0.0.1 -P 5514 -T --rfc5424 -t ltkb-kb2 "Su kien tao mat xich thu 2 trong manifest"
   sleep 4
   python3 log_archive.py archive
   python3 log_archive.py verify
   ```
   → Tất cả bản ghi hiển thị **`[OK] ... Toàn vẹn`**.
3. **Diễn tập phát hiện sửa trộm log (`TAMPERED`) & sửa manifest (`CHAIN_BROKEN`):**
   ```bash
   cp -r archive /tmp/bak_archive
   FIRST_GZ=$(ls -1 archive/logs_*.jsonl.gz | head -n 1)
   echo "tamper" >> "$FIRST_GZ"
   python3 log_archive.py verify                 # Kỳ vọng: [TAMPERED] (exit code 1)

   cp -r /tmp/bak_archive/* archive/
   sed -i '0,/"count": [0-9]*/s//"count": 99999/' archive/manifest.json
   python3 log_archive.py verify                 # Kỳ vọng: [CHAIN_BROKEN] (exit code 1)

   cp -r /tmp/bak_archive/* archive/
   rm -rf /tmp/bak_archive
   python3 log_archive.py verify                 # Khôi phục lại [OK]
   ```
4. **Kiểm chứng chính sách giữ lại (`PURGED`) & thu gọn `bridge.db` + xoay `soar_events.csv`:**
   ```bash
   python3 log_archive.py purge --minutes 0
   python3 log_archive.py list                   # Kỳ vọng: [PURGED] (chuỗi không gãy)
   python3 log_archive.py prune-db --minutes 0 --rotate-csv
   ls -lh /opt/ltkb/bridge.db*
   ```
   → `bridge.db` và `-wal` thu nhỏ dung lượng rõ rệt sau `VACUUM` + `wal_checkpoint(TRUNCATE)`.

---

### Phần 2b — Kiểm toán thay đổi dữ liệu CSDL (`db_audit.log`)

1. Trên trình duyệt máy Kali (hoặc máy host), truy cập `http://192.168.122.101/login`:
   - Đăng nhập **Giáo viên** (`giaovien` / `Gv@2026`) → sửa điểm Toán của học sinh `#1` (`Nguyễn Văn An`) từ `8.5` thành **`9.5`**, bấm **Lưu**.
   - Đăng xuất, đăng nhập **Quản trị viên** (`admin` / `Admin@2026`) → vào **Quản lý tài khoản**, đặt lại mật khẩu cho `hs01` thành `HsNew@2026`.
   - *(Tùy chọn demo Error Log)* Đăng xuất, đăng nhập `hs01`, nhập một dấu nháy đơn `'` vào ô tra cứu để gây lỗi cú pháp SQLite.
2. **Trên Splunk Search**, chạy:
   ```spl
   index=main sourcetype=student_db_audit | table _time, level, op, table, record_id, actor, src_ip, before, after, detail
   ```
   → Thấy rõ:
   - `UPDATE | students | 1 | giaovien | <IP> | toan=8.5,score=8.5 | toan=9.5,score=8.7`
   - `UPDATE | users | ... | admin | <IP> | password=[REDACTED] | password=[RESET]` *(không lộ mật khẩu)*
   - *(Nếu thử `'`)* `ERROR | QUERY_ERROR | students | - | hs01`

---

## 5. Kịch bản 3 (KB3): Phát hiện & Cô lập Brute-Force đăng nhập Web với Burp Suite Intruder (~3 phút)

**Mục tiêu:** Gửi tối thiểu **5 lần đăng nhập thất bại (`HTTP 401`, `event=login_failed`) trong vòng 60 giây** tới `/login` *(Splunk Bridge phát hiện trong cửa sổ 60s; Splunk Scheduled Alert dự phòng quét mỗi phút với cửa sổ 5 phút)* → Splunk/Bridge kích hoạt `WEB_BRUTE_FORCE` → SOAR **chặn vĩnh viễn IP Kali** qua UFW cho tới khi quản trị viên gỡ thủ công.

> Đảm bảo trước khi chạy KB3, IP `192.168.122.104` **không** nằm trong blacklist (`python3 ~/ltkb/ip_ctl.py unblock --all` trên VM2).

### Thực hành chính: Dùng Burp Suite Intruder trên Kali (VM3)
1. Mở **Burp Suite** trên Kali → vào tab **Proxy → Open browser** *(hoặc cấu hình Firefox trỏ proxy `127.0.0.1:8080`)*.
2. Truy cập `http://192.168.122.101/login`, bật **Intercept is on**, nhập `username=admin`, `password=test` rồi bấm **Đăng nhập**.
3. Trong Burp, chuột phải vào request `POST /login` → chọn **Send to Intruder** (`Ctrl+I`), rồi tắt **Intercept**.
4. Chuyển sang tab **Intruder → Positions**:
   - Giữ Attack type là **Sniper**.
   - Bấm **Clear §** ở bên phải.
   - Bôi đen giá trị `test` trong dòng `username=admin&password=test` → bấm **Add §** thành `password=§test§`.
5. Chuyển sang tab **Payloads → Payload configuration (Simple list)**, thêm **10 mật khẩu thử**:
   `123456`, `admin`, `password`, `admin123`, `qwerty`, `12345678`, `letmein`, `root2026`, `123456789`, `P@ssw0rd`.
6. Bấm **Start attack**:
   - ~5 request đầu trả về **Status `401`** (sai mật khẩu).
   - Sau lần sai thứ 5 khoảng `2–4 giây`, các request sau trong bảng Intruder báo **Error / Timeout** vì SOAR đã chèn luật `DENY IN 192.168.122.104` lên UFW của VM1.

### Cách dự phòng (CLI): Dùng script trên Terminal Kali
```bash
~/kb3_web_bruteforce.sh 192.168.122.101
```
→ Các request đầu trả `HTTP 401`, các request cuối trả `HTTP 000` (timeout do bị UFW chặn).

### Kiểm chứng phát hiện, chặn vĩnh viễn & gỡ chặn thủ công
1. **Trên Splunk Search:**
   ```spl
   index=main host="ubuntu-target" sourcetype=student_web_app "event=login_failed" 192.168.122.104
   ```
   → Thấy `>= 5` sự kiện `event=login_failed src_ip=192.168.122.104 status=401 user=admin`.
2. **Trên VM2 Terminal 1 (`journalctl -u ltkb-soar -f`):**
   - `Playbook: KB3_WEB_BRUTE_FORCE (chặn vĩnh viễn)`
   - `Phản ứng SOAR: blocked`
3. **Kiểm tra trạng thái chặn vĩnh viễn & gỡ chặn thủ công trên VM2 Terminal 2:**
   ```bash
   python3 ~/ltkb/ip_ctl.py list
   ```
   → Thấy `192.168.122.104 | vĩnh viễn | lý do: WEB_BRUTE_FORCE`.
   Sau khi kiểm chứng, chạy `python3 ~/ltkb/ip_ctl.py unblock --all` rồi `python3 ~/ltkb/ip_ctl.py list` → `(blacklist đang trống)`, và trên Kali truy cập lại `http://192.168.122.101/login` đã hoạt động bình thường.
4. **Xem bảng đo độ trễ phản ứng SOAR:**
   ```bash
   column -t -s, ~/ltkb/soar_events.csv
   ```
5. **Dọn sạch cuối buổi (nếu cần):** `python3 ~/ltkb/ip_ctl.py unblock --all`.

---

## 6. Xử lý sự cố nhanh

- **KB1 gửi TCP bị `Connection refused`:** kiểm tra VM2 đã nạp `inputs.conf` mới (`[tcp://5514]`, `[udp://5514]`), đã restart `Splunkd` và đã mở cổng `5514/tcp`, `5514/udp` trên UFW VM2 chưa (`ss -tulnp | grep 5514`).
- **KB2b không thấy `student_db_audit` trên Splunk:** kiểm tra `setfacl` đọc trên `/var/log/student-web/` và đã restart `SplunkForwarder` trên VM1 sau khi cập nhật `inputs.conf`.
- **KB3 Burp không bị timeout sau lần thứ 5:** kiểm tra `192.168.122.104` có vô tình bị chặn trước đó không (`sudo ufw status numbered` trên VM1), và kiểm tra 3 dịch vụ trên VM2 (`Splunkd`, `ltkb-splunk-bridge`, `ltkb-soar`) đang `active`.
