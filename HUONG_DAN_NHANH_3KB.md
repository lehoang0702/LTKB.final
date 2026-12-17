# Hướng dẫn nhanh 3 Kịch bản (KB1 → KB2 → KB3)

## Chuẩn bị
- Hệ thống **3 VM** đã đồng bộ sẵn: **VM1** (`ubuntu@192.168.122.101`), **VM2** (`ubuntu@192.168.122.102`), **VM3** (`kali@192.168.122.104`). *(Mẹo: SSH từ terminal máy host `ssh ubuntu@192.168.122.101` để `Ctrl+Shift+V` nếu console `virt-manager` không dán được.)*
- Trên **VM2**, mở Splunk Web tại `http://127.0.0.1:8000` → **Search & Reporting → Search** (chọn mốc thời gian **Last 15 minutes** hoặc **Last 24 hours** khi chốt số liệu `stats count`; nếu muốn xem log chạy trực tiếp thì chọn **Real-time → 30-minute window**).
- *(Bản đầy đủ gốc kèm phần mở rộng lưu trữ HMAC-SHA256 giữ tại `HUONG_DAN_THUC_HANH_3KB.md`.)*

---

## KB1 — Thu thập log đa nguồn & đo mất gói TCP/UDP

1. **Bắn gói kiểm thử Syslog (trên VM3):**
   ```bash
   python3 ~/kb1_syslog_test.py
   ```
   *(Mặc định gửi 5.000 TCP + 5.000 UDP chuẩn RFC 5424 tới `192.168.122.102:5514`. Nếu UDP chưa rơi gói, chạy lại với `--count 20000`.)*

2. **Đối chiếu số gói TCP vs UDP (trên Splunk):**
   Đợi `3–5 giây`, **copy đúng dòng SPL cuối cùng mà script vừa in ra** (có sẵn `run_id=...`, đừng giữ nguyên chữ mẫu) để đối chiếu TCP vs UDP với mốc `5000`:
   ```spl
   index=main sourcetype=syslog "run_id=<THAY_BANG_MA_SCRIPT_IN>" | stats count, dc(seq) as unique_seq by proto
   ```

3. **Kiểm tra đủ nguồn log đa lớp (trên Splunk — nên chụp lại sau KB2b để đủ 6 nguồn):**
   ```spl
   index=main | stats count by sourcetype | sort -count
   ```
   → Kỳ vọng: `syslog`, `ufw_log`, `linux_secure`, `access_combined`, `student_web_app`, `student_db_audit` *(và `nginx:plus:error` nếu có lỗi Nginx)*.

---

## KB2 — Xoay vòng log & Kiểm toán CSDL

### 2a. Xoay vòng log (trên VM1)

1. **Hạ ngưỡng `app.log` xuống `128 KB × 3` bản sao lưu** *(chỉ cần làm 1 lần; VM1 hiện đã có sẵn nếu chưa xóa `demo.conf`)*:
   ```bash
   sudo mkdir -p /etc/systemd/system/ltkb-student-web.service.d
   printf '[Service]\nEnvironment="APP_LOG_MAX_BYTES=131072"\nEnvironment="APP_LOG_BACKUP_COUNT=3"\n' | \
     sudo tee /etc/systemd/system/ltkb-student-web.service.d/demo.conf
   sudo systemctl daemon-reload && sudo systemctl restart ltkb-student-web.service
   ```

2. **Chạy script kiểm thử rotation** *(mất ~20–25 giây, mặc định `delay=8ms`, gửi 2.000 request và chạy `logrotate`)*:
   ```bash
   sudo ~/kb2_log_rotation.sh
   ```

3. **Kiểm tra 3 kết quả:**
   - Thư mục `/var/log/student-web/` giữ tối đa **4 tệp** (`app.log`, `.1`, `.2`, `.3`).
   - `logrotate` nén `/var/log/ltkb-demo.log` thành `.gz` giảm `> 90%` dung lượng.
   - Copy dòng SPL cuối cùng script in ra dán vào **Splunk** → kết quả phải đúng **`2000`**:
     ```spl
     index=main sourcetype=student_web_app "kb2-rot-<THAY_BANG_MA_SCRIPT_IN>" | stats count
     ```

4. *(Tùy chọn — chỉ chạy sau khi bảo vệ xong để trả về `5 MB`; trong lúc còn demo cứ giữ `128 KB` cho tiện:)*
   ```bash
   sudo rm -f /etc/systemd/system/ltkb-student-web.service.d/demo.conf
   sudo systemctl daemon-reload && sudo systemctl restart ltkb-student-web.service
   ```

### 2b. Kiểm toán CSDL (Trình duyệt → Splunk)

1. Mở `http://192.168.122.101/login`:
   - Đăng nhập **Giáo viên** (`giaovien` / `Gv@2026`) → sửa điểm Toán học sinh `#1` (ví dụ `8.5 → 9.5`) → **Lưu**.
   - Đăng xuất, đăng nhập **Quản trị viên** (`admin` / `Admin@2026`) → **Quản lý tài khoản** → đặt lại mật khẩu `hs01`. *(Lưu ý: nếu chạy lại lab sau này, nhớ mật khẩu `hs01` đã đổi khỏi `Hs@2026`.)*

2. **Kiểm tra trên Splunk:**
   ```spl
   index=main sourcetype=student_db_audit | table _time, op, table, actor, src_ip, before, after
   ```
   → Kỳ vọng: `before → after` khi sửa điểm và `password=[REDACTED] → password=[RESET]` khi đặt lại mật khẩu.

---

## KB3 — Kiểm thử phát hiện đăng nhập sai liên tiếp & chặn tạm 60s (Burp Suite Intruder → SOAR/UFW)

1. **Chuẩn bị trên VM2 (mở 2 terminal):**
   - **Terminal 1** *(xem log SOAR realtime)*:
     ```bash
     journalctl -u ltkb-soar -f
     ```
   - **Terminal 2** *(dọn sạch blacklist cũ)*:
     ```bash
     cd ~/ltkb && python3 ip_ctl.py unblock --all
     ```

2. **Gửi chuỗi đăng nhập sai thử nghiệm vào lab `http://192.168.122.101/login` bằng Burp Suite (trên VM3):**
   1. Mở **Burp Suite** → **Proxy → Open browser** *(hoặc trỏ Firefox qua `127.0.0.1:8080`)*, **để `Intercept is off`**.
   2. Vào `http://192.168.122.101/login`, nhập `username=admin`, `password=test` và bấm **Đăng nhập** 1 lần.
   3. Quay lại Burp, vào tab **Proxy → HTTP history** → chuột phải vào dòng **`POST /login`** *(không phải `GET /login`)* → chọn **Send to Intruder** (`Ctrl+I`). *(Nếu muốn dùng `Intercept`, chỉ bật `Intercept is on` **sau** khi trang `/login` đã tải xong.)*
   4. Tab **Intruder → Positions**: giữ **Sniper** → bấm **Clear §** → bôi đen đúng chữ `test` trong `password=test` → bấm **Add §** thành `password=§test§` *(kiểm tra bên phải **Request count** nhảy từ `0` lên bằng số chuỗi thử)*.
   5. Tab **Payloads → Simple list**: nhập `10–15` chuỗi thử bất kỳ (ví dụ `sai01` đến `sai12` — để tạo đủ `≥ 5` lỗi `HTTP 401` kích hoạt ngưỡng và thấy rõ các request sau bị timeout).
   6. Bấm **Start attack** *(bấm **OK** nếu Burp Community Edition hiện thông báo giới hạn tốc độ)*: ~5 request đầu trả **Status `401`**; sau vài giây các request sau báo **Error / Timeout** do SOAR đã chèn luật chặn trên UFW của VM1. Chụp ảnh xong thì **đóng cửa sổ attack** để Burp không tự gửi lại sau khi hết 60s.

3. **Kiểm chứng phát hiện & chặn tạm 60s:**
   - **Splunk Search:**
     ```spl
     index=main host="ubuntu-target" sourcetype=student_web_app "event=login_failed" 192.168.122.104
     ```
     → Thấy `≥ 5` sự kiện `status=401`.
   - **VM2 Terminal 1:** hiện `Playbook: KB3_WEB_BRUTE_FORCE (tạm chặn 60s)` và `Phản ứng SOAR: blocked`. *(Khi chụp ảnh đưa vào báo cáo, nhớ che/bỏ dòng `POST /webhook/splunk?token=...` hoặc lọc bằng `journalctl -u ltkb-soar -n 20 --no-pager | grep -v "token="`.)*
   - **VM2 Terminal 2:**
     ```bash
     python3 ~/ltkb/ip_ctl.py list
     ```
     → Thấy `192.168.122.104` đang đếm ngược TTL (`còn <N>s | lý do: WEB_BRUTE_FORCE`).

4. **Kiểm chứng tự gỡ chặn & đo độ trễ:**
   - Đợi hết **60 giây**, chạy lại `python3 ~/ltkb/ip_ctl.py list` → `(blacklist đang trống)`, VM3 vào lại `http://192.168.122.101/login` bình thường.
   - Xem bảng đo độ trễ phản ứng SOAR:
     ```bash
     column -t -s, ~/ltkb/soar_events.csv | tail -n 5
     ```
   - *(Ghi chú khi thuyết trình: giữ KB3 dưới góc độ "phát hiện bất thường theo ngưỡng từ log & phản ứng mở rộng ở lớp Firewall UFW".)*

---

## Tùy chọn & Ảnh bổ sung *(nếu muốn thêm "chất mạng" / bị hỏi)*

- Mở **Splunk → Dashboards → LTKB - Quan ly Logs Tap trung & Canh bao SOAR** để xem tổng quan.
- Xem log Firewall UFW trên Splunk:
  ```spl
  index=main sourcetype=ufw_log | head 10
  ```
- Test luồng `rsyslog` từ VM1 (`50-ltkb-forward.conf`):
  - **VM1:** `logger -p local0.warn -t ltkb-vm1 "test KB1 tu VM1"`
  - **Splunk:** `index=main sourcetype=syslog "ltkb-vm1"`
- Kiểm tra đồng bộ giờ NTP (cả 3 VM):
  ```bash
  timedatectl | grep -E "Time zone|synchronized"
  ```
- Xem chính sách vòng đời bucket Splunk (trên VM2):
  ```bash
  sudo /opt/splunk/bin/splunk btool indexes list main | grep -E "maxTotalDataSizeMB|frozenTimePeriodInSecs"
  ```
  *(Kỳ vọng `maxTotalDataSizeMB = 512`, `frozenTimePeriodInSecs = 2592000` = 30 ngày.)*

---

## Lưu ý lỗi hay gặp

- **Thiếu tệp `kb1_syslog_test.py` trên VM3 / `kb2_log_rotation.sh` trên VM1:** `scp` từ `/home/lvh/ltkb/` sang máy tương ứng.
- **KB1 báo `Connection refused` hoặc `TIMEOUT`:** kiểm tra `sudo ufw status`, `ss -tuln | grep 5514` và chắc chắn dịch vụ `Splunkd` đang chạy trên VM2.
- **KB1 / KB2a tìm trên Splunk ra `0`:** kiểm tra đúng `index=main`, đã thay đúng mã `run_id` / `kb2-rot-...` mà script in ra chưa, và không chọn nhầm `All time (real-time)`.
- **KB3 Burp không bị timeout sau lần thứ 5:** kiểm tra 3 dịch vụ `Splunkd`, `ltkb-splunk-bridge`, `ltkb-soar` đang `active`, chạy `cd ~/ltkb && python3 ip_ctl.py test`, đảm bảo đã chạy `unblock --all` trước đó và đợi qua cooldown `60s` giữa 2 lần test.
