# Hệ thống Quản lý Logs tập trung với Splunk & Mở rộng Phản ứng tự động (SOAR)

Kho mã nguồn hoàn chỉnh cho mô hình **3 máy ảo (3 VM)** giải quyết bài toán **quản lý nhật ký hệ thống mạng** qua **4 lớp** (Mạng/Firewall, Hệ điều hành, Proxy/Web, Cơ sở dữ liệu): thu thập đa mô hình (*Agent-based* Splunk Universal Forwarder + *Agentless* Syslog RFC 5424), chuẩn hóa trường dữ liệu, quản lý vòng đời 3 tầng (App `RotatingFileHandler`, OS `logrotate`, SIEM `indexes.conf` + `log_archive.py` với chuỗi băm **HMAC-SHA256**), kiểm toán thay đổi CSDL (`db_audit.log`) và mở rộng phát hiện/cô lập tự động **Web Login Brute-Force** qua **SOAR (`soar_worker.py`)** + **UFW (`response_api.py`)**.

> **Lưu ý an toàn Lab:** Dự án phục vụ môi trường thực hành/nghiên cứu nội bộ (`192.168.122.0/24`). Không triển khai trực tiếp ra Internet công cộng khi chưa đổi toàn bộ khóa bí mật mẫu và mật khẩu tài khoản demo (`Admin@2026`, `Gv@2026`, `Hs@2026`).

---

## Mục lục

1. [Kiến trúc hệ thống (3 VM) & Luồng xử lý](#1-kiến-trúc-hệ-thống-3-vm--luồng-xử-lý)
2. [Cấu trúc kho mã nguồn](#2-cấu-trúc-kho-mã-nguồn)
3. [Yêu cầu tiên quyết, Quy hoạch mạng & Khóa bí mật](#3-yêu-cầu-tiên-quyết-quy-hoạch-mạng--khóa-bí-mật)
4. [Ứng dụng sinh log & Phân quyền RBAC (`student_web`)](#4-ứng-dụng-sinh-log--phân-quyền-rbac-student_web)
5. [Hướng dẫn cài đặt chi tiết từ đầu trên 3 VM](#5-hướng-dẫn-cài-đặt-chi-tiết-từ-đầu-trên-3-vm)
6. [Kiểm tra nhanh sau cài đặt (Smoke Test)](#6-kiểm-tra-nhanh-sau-cài-đặt-smoke-test)
7. [Tổng quan 3 kịch bản thực nghiệm (KB1 → KB2 → KB3) & Cơ chế phát hiện kép](#7-tổng-quan-3-kịch-bản-thực-nghiệm-kb1--kb2--kb3--cơ-chế-phát-hiện-kép)
8. [Tham chiếu cấu hình, CLI & REST API](#8-tham-chiếu-cấu-hình-cli--rest-api)
9. [Kiểm thử đơn vị tự động (Local)](#9-kiểm-thử-đơn-vị-tự-động-local)
10. [Xử lý sự cố thường gặp](#10-xử-lý-sự-cố-thường-gặp)

---

## 1. Kiến trúc hệ thống (3 VM) & Luồng xử lý

| Máy ảo | Vai trò | IP mẫu | Dịch vụ / Thành phần chạy |
|---|---|---|---|
| **VM1 — `ubuntu-target`** | Máy chủ mục tiêu (4 lớp sinh log) | `192.168.122.101` | `student-web` (`127.0.0.1:5000`, SQLite WAL, `app.log` & `db_audit.log`), `nginx` (`:80`), `ufw`, `rsyslog` (`local0.* -> :5514`), `logrotate`, `SplunkForwarder` (`-> :9997`), `response_api.py` (`:5001`) |
| **VM2 — `ubuntu-logserver`** | Trung tâm Log / SIEM & SOAR | `192.168.122.102` | Splunk Enterprise (`:8000`, `:8089`, `:9997`, TCP/UDP `:5514` + Dashboard XML), `splunk_bridge.py` (`:8080`, `bridge.db`), `log_archive.py` (HMAC-SHA256), `soar_worker.py` (`:5050`), `ip_ctl.py` |
| **VM3 — `kali-attacker`** | Máy giả lập mạng & kiểm thử | `192.168.122.104` | `kb1_syslog_test.py`, Burp Suite Intruder & `kb3_web_bruteforce.sh` |

### Bản đồ 4 lớp nguồn log

| Lớp hệ thống | Nguồn sinh log | Cách thu thập | `sourcetype` trên Splunk |
|---|---|---|---|
| **Mạng / Thiết bị biên** | Router/Switch giả lập, `rsyslog` (`local0.*`) | Agentless Syslog RFC 5424 (`TCP/UDP :5514`) | `syslog` |
| **Firewall** | `/var/log/ufw.log` | Agent (`SplunkForwarder -> :9997`) | `ufw_log` |
| **Hệ điều hành (OS)** | `/var/log/auth.log` | Agent (`SplunkForwarder -> :9997`) | `linux_secure` |
| **Proxy / Web** | `/var/log/nginx/access.log`, `/var/log/nginx/error.log` | Agent (`SplunkForwarder -> :9997`) | `access_combined`, `nginx:plus:error` |
| **Ứng dụng Web** | `/var/log/student-web/app.log` *(Rotating)* | Agent (`SplunkForwarder -> :9997`) | `student_web_app` |
| **Cơ sở dữ liệu** | `/var/log/student-web/db_audit.log` *(Rotating)* | Agent (`SplunkForwarder -> :9997`) | `student_db_audit` |

### Luồng xử lý End-to-End

```mermaid
flowchart LR
  VM3["VM3 (Kali .104)<br/>KB1 Syslog · KB3 Brute-Force"] -->|"Syslog RFC 5424 TCP/UDP :5514"| SPL
  VM3 -->|"HTTP :80 (Burp / CLI)"| NGX["VM1 Nginx (:80)<br/>access.log · error.log"]
  NGX -->|"X-Real-IP -> :5000"| WEB["VM1 student_web (SQLite WAL)<br/>app.log · db_audit.log (Rotating)"]
  RSY["VM1 rsyslog (local0.*)"] -->|"TCP :5514 (RFC 5424 + queue)"| SPL
  NGX & WEB & OS["VM1 auth.log · ufw.log<br/>+ logrotate (.gz)"] -->|"Splunk Forwarder (:9997)"| SPL["VM2 Splunk Enterprise<br/>indexes.conf · props.conf · Dashboard"]
  SPL -->|"REST Poll (:8089)"| BR["VM2 splunk_bridge.py (:8080)<br/>SQLite bridge.db"]
  SPL -->|"Alert Webhook (:5050)"| SOAR["VM2 soar_worker.py<br/>KB3 chặn vĩnh viễn"]
  BR -->|"Poll /api/alerts"| SOAR
  BR & SOAR --> ARC["VM2 log_archive.py<br/>.jsonl.gz · manifest HMAC-SHA256<br/>prune bridge.db · rotate CSV"]
  SOAR & CLI["VM2 ip_ctl.py (CLI)"] -->|"POST /api/block (X-API-Key)"| RAPI["VM1 response_api.py (:5001)"]
  RAPI -->|"ufw insert 1 deny"| VM1["VM1 UFW Firewall"]
```

---

## 2. Cấu trúc kho mã nguồn

```text
.
├── README.md                                  # Tài liệu tổng quan, cài đặt chi tiết & tham chiếu
├── HUONG_DAN_THUC_HANH_3KB.md                 # Hướng dẫn thực hành từng bước KB1 -> KB2 -> KB3
├── requirements.txt                           # Thư viện Python cho VM1 & VM2 (flask>=3.0, requests>=2.31)
├── .env.example                               # Mẫu cấu hình SOAR, Bridge, Archive trên VM2
├── .gitignore                                 # Loại trừ .env, dữ liệu runtime, archive/, cache, report/
├── soar_config.py                             # Nạp biến môi trường dùng chung cho SOAR & CLI
├── soar_worker.py                             # SOAR Worker: Polling Bridge + Splunk Webhook -> chặn IP
├── ip_ctl.py                                  # CLI quản trị blacklist & kiểm tra kết nối (test/list/block/unblock)
├── kb1_syslog_test.py                         # KB1: Giả lập thiết bị mạng gửi Syslog RFC 5424 đo mất gói TCP/UDP
├── kb2_log_rotation.sh                        # KB2a: Kiểm thử RotatingFileHandler (app.log) & logrotate (OS)
├── kb3_web_bruteforce.sh                      # KB3 (dự phòng CLI): Thử mật khẩu đăng nhập /login liên tiếp
├── users_accounts.txt                         # Danh sách IP mẫu & tài khoản mặc định của Website
├── tests/
│   └── test_log_management.py                 # Kiểm thử đơn vị tự động (unittest)
├── vm1_target/                                # Mã nguồn & cấu hình cho VM1 (Target)
│   ├── student_web/
│   │   ├── app.py                             # Web Quản lý Điểm Học sinh (app.log + db_audit.log)
│   │   └── ltkb-student-web.service           # Systemd unit cho student_web
│   ├── nginx/
│   │   └── student-web.conf                   # Reverse proxy Nginx :80 -> 127.0.0.1:5000
│   ├── rsyslog/
│   │   └── 50-ltkb-forward.conf               # Chuyển tiếp riêng local0.* chuẩn RFC 5424 qua TCP :5514
│   ├── logrotate/
│   │   └── ltkb                               # Cấu hình logrotate tầng OS (nén .gz, xoay vòng)
│   ├── response_api.py                        # REST API nhận lệnh chặn/gỡ chặn IP qua UFW (:5001)
│   ├── ltkb-response-api.service              # Systemd unit mẫu cho response_api.py
│   └── splunkforwarder/
│       ├── inputs.conf                        # Theo dõi auth.log, ufw.log, nginx, app.log, db_audit.log
│       └── outputs.conf                       # Gửi log về Splunk Receiver VM2:9997
└── vm2_splunk/                                # Mã nguồn & cấu hình cho VM2 (Splunk + Bridge + Archive + SOAR)
    ├── splunk_bridge.py                       # Poll Splunk REST API -> SQLite -> phát hiện KB3 + /api/logs, /api/stats
    ├── log_archive.py                         # Lưu trữ .jsonl.gz, kiểm tra HMAC-SHA256 hash-chain, prune DB & xoay CSV
    ├── ltkb-splunk-bridge.service             # Systemd unit mẫu cho splunk_bridge.py
    ├── ltkb-soar.service                      # Systemd unit mẫu cho soar_worker.py
    └── splunk_conf/
        ├── inputs.conf                        # Mở SplunkTCP :9997 và Syslog TCP/UDP :5514
        ├── props.conf                         # Tách timestamp +07:00 và KV_MODE=auto cho app.log & db_audit.log
        ├── indexes.conf                       # Chính sách vòng đời bucket main (512 MB, 30 ngày, frozen)
        ├── server.conf.snippet                # Hạ minFreeSpace = 1000 MB tránh khóa search trên VM nhỏ
        ├── savedsearches.conf                 # Alert Rule KB3 Web Login Brute-Force (/login)
        └── ltkb_dashboard.xml                 # Splunk Dashboard Simple XML giám sát KB1, KB2, KB3
```

---

## 3. Yêu cầu tiên quyết, Quy hoạch mạng & Khóa bí mật

### Yêu cầu môi trường
- **Hệ điều hành:** Ubuntu Server/Desktop 22.04+ hoặc 24.04 cho **VM1** & **VM2**; Kali Linux cho **VM3**.
- **Tài nguyên khuyến nghị:**
  - **VM1 (`ubuntu-target`):** 2 vCPU, RAM ≥ 2 GB, Đĩa ≥ 20 GB.
  - **VM2 (`ubuntu-logserver`):** 2–4 vCPU, **RAM ≥ 4 GB** (Splunk Enterprise cần bộ nhớ ổn định), Đĩa trống ≥ 15 GB.
  - **VM3 (`kali-attacker`):** 2 vCPU, RAM ≥ 2 GB.
- **Phần mềm:** Python **≥ 3.10** (mã dùng `from __future__ import annotations` và cú pháp union `str | None`), `git`, `flask>=3.0`, `requests>=2.31`.
- **Mạng:** 3 VM cùng mạng Host-Only / NAT Network (mẫu dùng `192.168.122.0/24`) và ping thông nhau.

> **Ràng buộc bắt buộc về Hostname trên VM1:** Hostname của VM1 **phải đặt là `ubuntu-target`** (`sudo hostnamectl set-hostname ubuntu-target`) vì cả `vm2_splunk/splunk_bridge.py` và `vm2_splunk/splunk_conf/savedsearches.conf` đều lọc sự kiện theo `host="ubuntu-target"`. Nếu dùng hostname khác, cần cập nhật lại bộ lọc `host="..."` ở cả 2 file trên.

### Quy hoạch cổng & Firewall

| Máy ảo | Cổng / Giao thức | Phạm vi lắng nghe | Mục đích |
|---|---|---|---|
| **VM1** | `22/tcp` | LAN (`ufw allow`) | SSH quản trị |
| **VM1** | `80/tcp` | LAN (`ufw allow`) | Nginx Reverse Proxy phục vụ `student_web` |
| **VM1** | `5000/tcp` | `127.0.0.1` (nội bộ) | Flask `student_web` sau Nginx |
| **VM1** | `5001/tcp` | LAN (`ufw allow`) | `response_api.py` nhận lệnh block/unblock từ VM2 |
| **VM2** | `22/tcp` | LAN (`ufw allow`) | SSH quản trị |
| **VM2** | `8000/tcp` | LAN (`ufw allow`) | Splunk Web UI & Dashboard |
| **VM2** | `8080/tcp` | `0.0.0.0` (chỉ mở UFW nếu truy vấn từ ngoài) | `splunk_bridge.py` REST API (`/api/logs`, `/api/alerts`, `/api/stats`) |
| **VM2** | `8089/tcp` | Localhost (`127.0.0.1` cho Bridge) | Splunk Management REST API |
| **VM2** | `9997/tcp` | LAN (`ufw allow`) | Splunk Receiver nhận log từ `SplunkForwarder` trên VM1 |
| **VM2** | `5514/tcp`, `5514/udp` | LAN (`ufw allow`) | Splunk Syslog RFC 5424 (`rsyslog` VM1 + thiết bị giả lập VM3) |
| **VM2** | `5050/tcp` | `127.0.0.1` (nội bộ) | `soar_worker.py` nhận Alert Webhook từ Splunk |

### Đồng bộ 4 khóa bí mật trước khi vận hành

Sinh 4 chuỗi bí mật ngẫu nhiên (chạy trên VM2):
```bash
openssl rand -hex 24   # lặp lại để lấy 4 chuỗi riêng biệt
```

| Khóa bí mật | Giá trị mẫu trong repo | Nơi phải cấu hình khớp nhau |
|---|---|---|
| `RESPONSE_API_KEY` | `change-this-response-api-key` | 1) VM1 `/etc/systemd/system/ltkb-response-api.service`<br/>2) VM2 `~/ltkb/.env` |
| `SPLUNK_PASS` | `change-this-splunk-password` | 1) Mật khẩu user `admin` khi cài Splunk Enterprise<br/>2) VM2 `/etc/systemd/system/ltkb-splunk-bridge.service` |
| `SPLUNK_WEBHOOK_TOKEN` | `CHANGE_THIS_WEBHOOK_TOKEN` | 1) VM2 `/opt/splunk/etc/apps/search/local/savedsearches.conf` (`?token=...`)<br/>2) VM2 `~/ltkb/.env` |
| `ARCHIVE_SECRET` | `change-this-archive-secret` | VM2 `~/ltkb/.env` *(giữ cố định suốt vòng đời để `log_archive.py verify` xác thực chuỗi HMAC)* |

---

## 4. Ứng dụng sinh log & Phân quyền RBAC (`student_web`)

Website Quản lý Điểm Học sinh (`vm1_target/student_web/app.py`) đóng vai trò **dịch vụ mục tiêu trong mạng**, cung cấp nguồn log tầng ứng dụng và cơ sở dữ liệu:

- **CSDL SQLite chế độ WAL (`/var/lib/ltkb-web/students.db`):**
  - Bảng `students(id, name, toan, van, anh, li, hoa, score)`: tự khởi tạo **15 học sinh mẫu** nếu bảng trống.
  - Bảng `users(id, username, password_hash, role, student_id)`: danh sách chi tiết xem tại [users_accounts.txt](./users_accounts.txt).
    - **Quản trị (`admin`)**: `admin` / `Admin@2026`
    - **Giáo viên (`teacher`)**: `giaovien` / `Gv@2026`
    - **Học sinh (`student`)**: `hs01` → `hs15` / `Hs@2026`
- **Ma trận phân quyền 3 vai trò (RBAC):**
  - **Học sinh (`student`)**: chỉ xem được điểm của chính mình; truy cập `/admin` hoặc xem ID khác bị từ chối `403` (`forbidden_access`).
  - **Giáo viên (`teacher`)**: xem toàn trường, thêm mới và sửa điểm học sinh; không được xóa học sinh (`403`) và không truy cập `/admin/users` (`403`).
  - **Quản trị viên (`admin`)**: toàn quyền CRUD học sinh và quản trị tài khoản (`/admin/users`, tạo tài khoản, đổi mật khẩu).
- **Hai dòng log ứng dụng tự xoay vòng (`RotatingFileHandler`):**
  - `/var/log/student-web/app.log` (`sourcetype=student_web_app`): ghi nhận `login_success`, `login_failed` (HTTP `401`), `forbidden_access` (`403`), `unauthorized_access`, `not_found` (`404`), `sqli_attempt`, `password_reset`...
  - `/var/log/student-web/db_audit.log` (`sourcetype=student_db_audit`): ghi vết `INSERT`, `UPDATE`, `DELETE` trên `students` & `users` kèm **`before` → `after`** (tự che mật khẩu khi reset thành `password=[REDACTED]` → `password=[RESET]`) và `QUERY_ERROR` ở mức `ERROR` khi phát sinh lỗi SQLite.
  - Tham số tinh chỉnh qua biến môi trường của systemd unit: `APP_LOG_MAX_BYTES` (mặc định `5242880` = 5 MB), `APP_LOG_BACKUP_COUNT` (mặc định `3`), `DEFAULT_STUDENT_PASSWORD`, `WEB_SECRET_KEY` (nếu để trống sẽ tự sinh lưu vào `/var/lib/ltkb-web/.secret_key` với quyền `0600`).

---

## 5. Hướng dẫn cài đặt chi tiết từ đầu trên 3 VM

> **Quy ước IP trong lệnh mẫu:** `192.168.122.101` (VM1), `192.168.122.102` (VM2), `192.168.122.104` (VM3). Nếu mạng lab dùng dải IP khác, hãy thay nhất quán trong `50-ltkb-forward.conf`, `outputs.conf`, `PROTECTED_IPS`, `.env` và các kịch bản.

### Bước 0: Chuẩn bị chung trên cả 3 VM (NTP, Hostname & Clone mã nguồn)

Chạy trên **VM1, VM2 và VM3**:
```bash
sudo timedatectl set-timezone Asia/Ho_Chi_Minh
sudo timedatectl set-ntp true
timedatectl status | grep -E "Time zone|NTP service|synchronized"

sudo apt update && sudo apt install -y git
git clone https://github.com/lehoang0702/LTKB.final.git ~/ltkb
cd ~/ltkb
```

Đặt đúng hostname trên **VM1** và **VM2**:
```bash
# Chỉ chạy trên VM1:
sudo hostnamectl set-hostname ubuntu-target

# Chỉ chạy trên VM2:
sudo hostnamectl set-hostname ubuntu-logserver
```

---

### Bước 1: Cài đặt trên VM1 (`ubuntu-target` — `192.168.122.101`)

#### 1.1. Cài gói nền và cấu hình Firewall UFW
```bash
sudo apt update
sudo apt install -y nginx openssh-server ufw rsyslog logrotate python3-flask python3-requests acl

sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow 5001/tcp
sudo ufw logging on
sudo ufw --force enable
sudo ufw status numbered
```

#### 1.2. Cài đặt Splunk Universal Forwarder (chạy trước bước `setfacl`)
1. Tải gói `.deb` của **Splunk Universal Forwarder** cho Linux (`x86_64`) từ trang chủ Splunk vào VM1.
2. Cài đặt và kích hoạt chạy cùng systemd với user `splunkfwd`:
   ```bash
   sudo dpkg -i splunkforwarder-*.deb
   sudo /opt/splunkforwarder/bin/splunk start --accept-license --answer-yes --no-prompt
   sudo /opt/splunkforwarder/bin/splunk stop
   sudo /opt/splunkforwarder/bin/splunk enable boot-start -systemd-managed 1 -user splunkfwd
   sudo systemctl start SplunkForwarder.service
   id splunkfwd   # Xác nhận tài khoản splunkfwd đã tồn tại
   ```

#### 1.3. Cài đặt Website `student_web` và Nginx Reverse Proxy
```bash
cd ~/ltkb
sudo mkdir -p /opt/ltkb/student_web /var/lib/ltkb-web /var/log/student-web
sudo cp vm1_target/student_web/app.py /opt/ltkb/student_web/app.py
sudo chown -R www-data:adm /var/lib/ltkb-web /var/log/student-web

sudo cp vm1_target/student_web/ltkb-student-web.service /etc/systemd/system/ltkb-student-web.service
sudo systemctl daemon-reload
sudo systemctl enable --now ltkb-student-web.service

sudo cp vm1_target/nginx/student-web.conf /etc/nginx/sites-available/student-web
sudo ln -sf /etc/nginx/sites-available/student-web /etc/nginx/sites-enabled/default
sudo nginx -t && sudo systemctl reload nginx
```

#### 1.4. Cài đặt `response_api.py` (Thực thi lệnh chặn/gỡ UFW)
```bash
cd ~/ltkb
sudo mkdir -p /opt/ltkb /var/lib/ltkb
sudo cp vm1_target/response_api.py /opt/ltkb/response_api.py
sudo chmod +x /opt/ltkb/response_api.py
sudo cp vm1_target/ltkb-response-api.service /etc/systemd/system/ltkb-response-api.service
```
Mở file `/etc/systemd/system/ltkb-response-api.service` để thay khóa bí mật thật:
```bash
sudo nano /etc/systemd/system/ltkb-response-api.service
# Sửa dòng: Environment="RESPONSE_API_KEY=<KHOA_BI_MAT_RESPONSE_API>"
# Kiểm tra: Environment="PROTECTED_IPS=127.0.0.1,192.168.122.1,192.168.122.101,192.168.122.102"
```
Nạp và khởi chạy dịch vụ:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now ltkb-response-api.service
```

#### 1.5. Cấu hình `rsyslog`, `logrotate`, phân quyền ACL & Splunk Forwarder
```bash
cd ~/ltkb

# 1) rsyslog chuyển tiếp riêng facility local0.* theo RFC 5424 qua TCP :5514
# (Nếu IP VM2 khác 192.168.122.102, sửa trường target trong 50-ltkb-forward.conf trước khi copy)
sudo cp vm1_target/rsyslog/50-ltkb-forward.conf /etc/rsyslog.d/50-ltkb-forward.conf
sudo rsyslogd -N1 && sudo systemctl restart rsyslog

# 2) logrotate tầng OS
sudo cp vm1_target/logrotate/ltkb /etc/logrotate.d/ltkb

# 3) Cấp quyền ACL đọc log cho splunkfwd (bao gồm default ACL cho file log xoay vòng mới)
sudo setfacl -m u:splunkfwd:rx /var/log/nginx /var/log/student-web
sudo setfacl -d -m u:splunkfwd:r /var/log/student-web
sudo setfacl -d -m u:splunkfwd:r /var/log/nginx
sudo setfacl -m u:splunkfwd:r /var/log/auth.log /var/log/ufw.log /var/log/nginx/access.log /var/log/nginx/error.log /var/log/student-web/app.log /var/log/student-web/db_audit.log

# 4) Cấu hình Splunk Forwarder
# (Nếu IP VM2 khác 192.168.122.102, sửa trường server trong outputs.conf trước khi copy)
sudo cp vm1_target/splunkforwarder/inputs.conf /opt/splunkforwarder/etc/system/local/inputs.conf
sudo cp vm1_target/splunkforwarder/outputs.conf /opt/splunkforwarder/etc/system/local/outputs.conf
sudo chown splunkfwd:splunkfwd /opt/splunkforwarder/etc/system/local/{inputs,outputs}.conf
sudo systemctl restart SplunkForwarder.service
```

---

### Bước 2: Cài đặt trên VM2 (`ubuntu-logserver` — `192.168.122.102`)

#### 2.1. Cài gói Python & mở Firewall UFW
```bash
sudo apt update
sudo apt install -y python3-flask python3-requests ufw

sudo ufw allow 22/tcp
sudo ufw allow 8000/tcp
sudo ufw allow 9997/tcp
sudo ufw allow 5514/tcp
sudo ufw allow 5514/udp
# Nếu muốn truy cập API của splunk_bridge.py từ máy khác trong LAN:
# sudo ufw allow 8080/tcp
sudo ufw --force enable
```

#### 2.2. Cài đặt Splunk Enterprise
1. Tải gói `.deb` **Splunk Enterprise** cho Linux (`x86_64`) từ trang chủ Splunk vào VM2.
2. Cài đặt, tạo tài khoản `admin` và kích hoạt systemd `Splunkd.service`:
   ```bash
   sudo dpkg -i splunk-*.deb
   sudo /opt/splunk/bin/splunk start --accept-license --answer-yes
   # Nhập username 'admin' và mật khẩu Splunk (ghi nhớ để điền vào SPLUNK_PASS)
   sudo /opt/splunk/bin/splunk stop
   sudo /opt/splunk/bin/splunk enable boot-start -systemd-managed 1 -user splunk
   sudo systemctl start Splunkd.service
   ```

#### 2.3. Nạp cấu hình Splunk (Receiver, Props, Indexes, Saved Search, Dashboard, Disk)
```bash
cd ~/ltkb
sudo mkdir -p /opt/splunk/etc/apps/search/local/data/ui/views
sudo cp vm2_splunk/splunk_conf/inputs.conf /opt/splunk/etc/apps/search/local/inputs.conf
sudo cp vm2_splunk/splunk_conf/props.conf /opt/splunk/etc/apps/search/local/props.conf
sudo cp vm2_splunk/splunk_conf/indexes.conf /opt/splunk/etc/apps/search/local/indexes.conf
sudo cp vm2_splunk/splunk_conf/savedsearches.conf /opt/splunk/etc/apps/search/local/savedsearches.conf
sudo cp vm2_splunk/splunk_conf/ltkb_dashboard.xml /opt/splunk/etc/apps/search/local/data/ui/views/ltkb_dashboard.xml

# Sửa token Webhook trong savedsearches.conf khớp với SPLUNK_WEBHOOK_TOKEN sẽ đặt ở .env
sudo nano /opt/splunk/etc/apps/search/local/savedsearches.conf
```
*(Bắt buộc với VM dung lượng đĩa nhỏ)* Bổ sung giới hạn dung lượng trống tối thiểu (`minFreeSpace = 1000` MB) vào `/opt/splunk/etc/system/local/server.conf` từ `vm2_splunk/splunk_conf/server.conf.snippet`:
```bash
cat vm2_splunk/splunk_conf/server.conf.snippet
# Nếu /opt/splunk/etc/system/local/server.conf chưa có mục [diskUsage], nối thêm vào cuối file:
sudo tee -a /opt/splunk/etc/system/local/server.conf < vm2_splunk/splunk_conf/server.conf.snippet
```
Phân quyền và khởi động lại Splunk:
```bash
sudo chown -R splunk:splunk /opt/splunk/etc/apps/search/local /opt/splunk/etc/system/local/server.conf
sudo chmod 600 /opt/splunk/etc/apps/search/local/{inputs,props,indexes,savedsearches}.conf
sudo systemctl restart Splunkd.service
```
> *Ghi chú Splunk 9.x+:* Nếu Splunk chặn Webhook gọi `127.0.0.1` vì chính sách allowlist, thêm `[webhook]` kèm `allowlist.local = ^http://127\.0\.0\.1:5050/.*` vào `/opt/splunk/etc/system/local/alert_actions.conf` rồi restart `Splunkd.service`.

#### 2.4. Cài đặt `splunk_bridge.py` và `log_archive.py`
> **Chú ý User hệ điều hành:** Hai file unit `ltkb-splunk-bridge.service` và `ltkb-soar.service` mặc định chạy dưới tài khoản `User=ubuntu` (và `WorkingDirectory=/home/ubuntu/ltkb`). Nếu tên user trên VM2 khác `ubuntu` (ví dụ `lvh`), hãy cập nhật lại `User=` và đường dẫn tương ứng trong cả 2 file `.service`.

```bash
cd ~/ltkb
sudo mkdir -p /opt/ltkb
sudo chown "$USER":"$USER" /opt/ltkb

cp vm2_splunk/splunk_bridge.py /opt/ltkb/splunk_bridge.py
cp vm2_splunk/log_archive.py /opt/ltkb/log_archive.py
chmod +x /opt/ltkb/splunk_bridge.py /opt/ltkb/log_archive.py

sudo cp vm2_splunk/ltkb-splunk-bridge.service /etc/systemd/system/ltkb-splunk-bridge.service
sudo nano /etc/systemd/system/ltkb-splunk-bridge.service
# Sửa User=<username_VM2> (nếu khác ubuntu)
# Sửa Environment="SPLUNK_PASS=<MAT_KHAU_ADMIN_SPLUNK>"
# Kiểm tra PROTECTED_IPS phù hợp IP thực tế

sudo systemctl daemon-reload
sudo systemctl enable --now ltkb-splunk-bridge.service
```

#### 2.5. Cấu hình SOAR (`soar_worker.py`) & công cụ `ip_ctl.py`
```bash
cd ~/ltkb
cp .env.example .env
chmod 600 .env
nano .env
```
Trong `~/ltkb/.env`, cập nhật các giá trị bí mật & tham số thực tế:
- `TARGET_API_URL=http://192.168.122.101:5001`
- `RESPONSE_API_KEY=<khớp đúng với VM1>`
- `SPLUNK_WEBHOOK_TOKEN=<khớp đúng với savedsearches.conf>`
- `ARCHIVE_SECRET=<chuỗi bí mật dùng ký HMAC-SHA256>`
- `SOAR_WHITELIST=127.0.0.1,192.168.122.1,192.168.122.101,192.168.122.102`

Tạo bản copy thuận tiện cho `log_archive.py` tại `~/ltkb/` (nếu muốn gọi ngắn gọn `python3 log_archive.py`), cấp quyền thực thi và bật `ltkb-soar.service`:
```bash
cd ~/ltkb
cp vm2_splunk/log_archive.py ./log_archive.py
chmod +x soar_worker.py ip_ctl.py log_archive.py

sudo cp vm2_splunk/ltkb-soar.service /etc/systemd/system/ltkb-soar.service
sudo nano /etc/systemd/system/ltkb-soar.service
# Sửa User=<username_VM2>, WorkingDirectory=/home/<username_VM2>/ltkb, ExecStart=... nếu user khác ubuntu

sudo systemctl daemon-reload
sudo systemctl enable --now ltkb-soar.service
```

#### 2.6. *(Tùy chọn vận hành dài hạn)* Lên lịch tự động nén, lưu trữ & dọn DB (`cron`)
Mở `crontab -e` bằng user quản trị `~/ltkb`:
```cron
# Mỗi ngày lúc 02:00: archive log mới + dọn bản ghi đã archive quá RETENTION_DAYS + xoay CSV
0 2 * * * cd /home/ubuntu/ltkb && /usr/bin/python3 log_archive.py archive --prune-db --all-archived --rotate-csv >> /tmp/ltkb_archive.log 2>&1
# Mỗi ngày lúc 02:30: xóa gói .jsonl.gz quá RETENTION_DAYS (mặc định 30 ngày)
30 2 * * * cd /home/ubuntu/ltkb && /usr/bin/python3 log_archive.py purge >> /tmp/ltkb_archive.log 2>&1
```

---

### Bước 3: Cài đặt trên VM3 (`kali-attacker` — `192.168.122.104`)

Nếu đã clone repo về `~/ltkb` ở Bước 0:
```bash
cd ~/ltkb
chmod +x kb1_syslog_test.py kb3_web_bruteforce.sh
# Có thể copy 2 file test ra ~/ cho tiện thao tác theo hướng dẫn thực hành:
cp kb1_syslog_test.py kb3_web_bruteforce.sh ~/
```
Kiểm tra các công cụ sẵn có trên Kali:
```bash
python3 --version && which curl logger burpsuite
```

---

## 6. Kiểm tra nhanh sau cài đặt (Smoke Test)

1. **Trạng thái dịch vụ trên VM1:**
   ```bash
   sudo systemctl is-active nginx ltkb-student-web ltkb-response-api rsyslog SplunkForwarder
   ```
   *(Cả 5 dịch vụ phải trả về `active`.)*
2. **Trạng thái dịch vụ & cổng trên VM2:**
   ```bash
   sudo systemctl is-active Splunkd ltkb-splunk-bridge ltkb-soar
   ss -tulnp | grep -E ":(8000|8080|8089|9997|5514|5050)\b"
   ```
3. **Kiểm tra kết nối Bridge, Response API & SOAR từ VM2:**
   ```bash
   cd ~/ltkb
   python3 ip_ctl.py test
   curl -s http://127.0.0.1:5050/health
   ```
   Kỳ vọng cả `Target Response API` (`192.168.122.101:5001/health`), `Splunk Bridge` (`127.0.0.1:8080/health`) và SOAR (`127.0.0.1:5050/health`) đều trả về `"status": "ok"`.
4. **Kiểm tra giao diện Web & Splunk:**
   - Website: `http://192.168.122.101/login` (đăng nhập thử `admin` / `Admin@2026`).
   - Splunk Web: `http://192.168.122.102:8000` → mở **Dashboards → LTKB - Quan ly Logs Tap trung & Canh bao SOAR**.
5. **Truy vấn SPL kiểm tra log đã đổ về Splunk:**
   ```spl
   index=main | stats count by host, sourcetype
   ```

---

## 7. Tổng quan 3 kịch bản thực nghiệm (KB1 → KB2 → KB3) & Cơ chế phát hiện kép

Xem hướng dẫn thao tác chi tiết từng bước trong [HUONG_DAN_THUC_HANH_3KB.md](./HUONG_DAN_THUC_HANH_3KB.md).

| Kịch bản | Nhóm | Thao tác thực nghiệm chính | Bằng chứng kiểm chứng |
|---|---|---|---|
| **KB1** | **Quản lý log** *(Thu thập & Độ tin cậy)* | Kiểm tra NTP (`timedatectl`); gửi `rsyslog` TCP (`local0.warn`) từ VM1; giả lập router gửi RFC 5424 từ VM3; chạy `python3 kb1_syslog_test.py --proto both --count 5000` | Bảng đối chiếu `số gửi / số nhận / % mất gói` (TCP vs UDP) trên Splunk; Dashboard hiển thị đủ 7 `sourcetype` qua 4 lớp mạng |
| **KB2** | **Quản lý log** *(Vòng đời, Toàn vẹn & DB Audit)* | **2a:** Chạy `sudo ./kb2_log_rotation.sh` trên VM1 (App `128 KB × 4` tệp + OS `logrotate` `.gz`); kiểm tra `btool indexes`; chạy `log_archive.py` (`archive`, `verify`, diễn tập `TAMPERED`/`CHAIN_BROKEN`, `purge`, `prune-db --rotate-csv`). **2b:** Sửa điểm & reset mật khẩu trên Web | `ls -lh` thấy cắt & xóa tệp cũ, `.gz` giảm `>90%`; Splunk đếm đủ `2000/2000`; `log_archive.py` bắt đủ `OK / TAMPERED / CHAIN_BROKEN / PURGED`; bảng `student_db_audit` rõ `before → after` |
| **KB3** | **Khai thác & SOAR** *(Web Brute-Force)* | Dùng **Burp Suite Intruder** trên Kali (hoặc `kb3_web_bruteforce.sh`) thử `≥ 5` mật khẩu sai vào `/login` trong 60s | Splunk/Bridge kích hoạt `WEB_BRUTE_FORCE` → SOAR **chặn vĩnh viễn** qua UFW → Burp báo timeout → `ip_ctl.py list` hiện `vĩnh viễn` và gỡ thủ công bằng `ip_ctl.py unblock` |

### Cơ chế phát hiện kép & phản ứng SOAR cho KB3
1. **Luồng nhanh (`splunk_bridge.py`):** Poll Splunk mỗi `2s` → đếm `source='student_web' AND event_type='login_failed'` theo `src_ip`; đạt `≥ 5` lần trong cửa sổ **60 giây** (cooldown `60s`) → tạo alert `WEB_BRUTE_FORCE` → `soar_worker.py` poll mỗi `2s` và chặn ngay.
2. **Luồng SIEM chuẩn (`savedsearches.conf`):** Scheduled Alert `KB3 - Web Login Brute-Force (/login)` chạy mỗi phút (`* * * * *`), quét cửa sổ `-5m@m` (suppress `5m` theo `src_ip`), kích hoạt Webhook `POST http://127.0.0.1:5050/webhook/splunk?token=...`.
3. **Playbook & Chống chặn trùng (`soar_worker.py`):**
   - `KB3_WEB_BRUTE_FORCE`: mặc định `BRUTE_FORCE_BLOCK_TTL=0` (**chặn vĩnh viễn** cho tới khi quản trị viên gỡ thủ công; có thể đặt `> 0` để tạm chặn theo TTL giây). Các cảnh báo khác dùng `DEFAULT_CONTAINMENT` (chặn vĩnh viễn).
   - Cơ chế `_TEMP_BLOCK_CROSS_SOURCE_GUARD` ngăn Webhook chặn lại cùng IP đang trong chu kỳ tạm chặn của Bridge (và ngược lại), đồng thời cho phép nâng cấp ngay từ chặn tạm sang chặn vĩnh viễn khi có cảnh báo nghiêm trọng hơn.

---

## 8. Tham chiếu cấu hình, CLI & REST API

### Biến môi trường (`.env` trên VM2)

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `LOG_SERVER_URL` | `http://127.0.0.1:8080` | Địa chỉ `splunk_bridge.py` |
| `TARGET_API_URL` | `http://192.168.122.101:5001` | Địa chỉ `response_api.py` trên VM1 |
| `RESPONSE_API_KEY` | `change-this-response-api-key` | Khóa xác thực `X-API-Key` gọi Response API |
| `SOAR_WHITELIST` | `127.0.0.1,192.168.122.1,192.168.122.101,192.168.122.102` | Danh sách IP không bao giờ tự chặn |
| `POLL_INTERVAL` | `2` | Chu kỳ SOAR poll `/api/alerts` (giây) |
| `BLOCK_COOLDOWN` | `10` | Thời gian chờ tối thiểu giữa 2 lần chặn cùng 1 IP (giây) |
| `BRUTE_FORCE_BLOCK_TTL` | `0` | TTL chặn cho KB3 (giây; mặc định `0` = vĩnh viễn) |
| `WEBHOOK_HOST` / `WEBHOOK_PORT` | `127.0.0.1` / `5050` | Host & cổng nhận Splunk Webhook |
| `SPLUNK_WEBHOOK_TOKEN` | *(trống)* | Token xác thực Webhook (hỗ trợ `X-Webhook-Token`, `?token=`, `Bearer`) |
| `ENABLE_POLLING` | `true` | `true` = chạy cả Polling + Webhook; `false` = chỉ Webhook |
| `ARCHIVE_DIR` | `archive` | Thư mục lưu gói `.jsonl.gz` & `manifest.json` |
| `ARCHIVE_SECRET` | `change-this-archive-secret` | Khóa ký HMAC-SHA256 hash-chain |
| `RETENTION_DAYS` | `30` | Số ngày lưu giữ trước khi `purge` / `prune-db` |
| `BRIDGE_DB` | `/opt/ltkb/bridge.db` | Đường dẫn SQLite của Bridge |
| `SOAR_CSV` | `soar_events.csv` | Đường dẫn tệp đo độ trễ phản ứng SOAR |

### REST API nội bộ

| Dịch vụ | Endpoint | Phương thức | Xác thực | Mô tả |
|---|---|---|---|---|
| `response_api.py` (`:5001`) | `/health` | `GET` | Không | Kiểm tra sống dịch vụ |
| `response_api.py` (`:5001`) | `/api/blocked` | `GET` | `X-API-Key` | Xem blacklist hiện tại kèm TTL còn lại *(tự dọn mục hết hạn)* |
| `response_api.py` (`:5001`) | `/api/block` | `POST` | `X-API-Key` | Chặn IPv4 qua `ufw insert 1 deny` (`ip`, `reason`, `ttl`) |
| `response_api.py` (`:5001`) | `/api/unblock` | `POST` | `X-API-Key` | Gỡ chặn IPv4 khỏi UFW & file trạng thái |
| `splunk_bridge.py` (`:8080`) | `/health` | `GET` | Không | Trạng thái Bridge |
| `splunk_bridge.py` (`:8080`) | `/api/stats` | `GET` | Không | Thống kê số log/alert theo nguồn và loại |
| `splunk_bridge.py` (`:8080`) | `/api/logs` | `GET` | Không | Truy vấn log chuẩn hóa (`since_id`, `limit`, `source`, `src_ip`, `q`) |
| `splunk_bridge.py` (`:8080`) | `/api/alerts` | `GET` | Không | Lấy danh sách cảnh báo (`since_id`, `limit`) |
| `soar_worker.py` (`:5050`) | `/health` | `GET` | Không | Trạng thái Polling & Webhook |
| `soar_worker.py` (`:5050`) | `/webhook/splunk` | `POST` | Token | Nhận JSON cảnh báo từ Splunk Alert Action |

### Lệnh CLI nhanh (trên VM2 `~/ltkb`)

```bash
cd ~/ltkb

# Quản trị SOAR & Blacklist
python3 ip_ctl.py test                       # Kiểm tra kết nối Response API & Bridge
python3 ip_ctl.py list                       # Xem blacklist kèm TTL còn lại
python3 ip_ctl.py block <IP>                 # Chặn thủ công vĩnh viễn (thêm --ttl 60 nếu muốn tạm chặn)
python3 ip_ctl.py unblock <IP | --all>       # Gỡ chặn 1 IP hoặc dọn sạch blacklist

# Lưu trữ, toàn vẹn HMAC-SHA256 & vòng đời dữ liệu
python3 log_archive.py archive               # Kéo log mới -> nén .jsonl.gz + HMAC-SHA256
python3 log_archive.py verify                # Kiểm tra toàn vẹn hash-chain (OK/TAMPERED/CHAIN_BROKEN)
python3 log_archive.py list                  # Liệt kê trạng thái các gói đã lưu
python3 log_archive.py purge --minutes 0     # Xóa tệp .gz quá hạn (dùng --minutes 0 để demo)
python3 log_archive.py prune-db --minutes 0 --rotate-csv  # Dọn bridge.db + VACUUM & xoay CSV

# Chạy SOAR thủ công theo chế độ tùy chọn
python3 soar_worker.py --mode both           # Hoặc poll | webhook
```

---

## 9. Kiểm thử đơn vị tự động (Local)

Bộ kiểm thử (`tests/test_log_management.py`) chạy hoàn toàn cục bộ (không cần Splunk hay UFW thật):
```bash
python3 -m unittest discover -s tests -v
```
Các hạng mục được kiểm thử tự động gồm: tạo & gửi Syslog RFC 5424 qua TCP (`kb1_syslog_test.py`), xoay vòng `app.log` & kiểm toán `db_audit.log` che mật khẩu (`student_web/app.py`), chuẩn hóa & phát hiện Brute-Force (`splunk_bridge.py`), playbook & chống chặn trùng (`soar_worker.py`), CLI `ip_ctl.py`, và phân trang/lưu trữ/phát hiện sửa trộm/xóa giữ chuỗi HMAC-SHA256/dọn DB (`log_archive.py`).

---

## 10. Xử lý sự cố thường gặp

| Triệu chứng | Nguyên nhân phổ biến | Cách khắc phục |
|---|---|---|
| `splunk_bridge` không có dữ liệu dù Splunk có log | Hostname VM1 không phải `ubuntu-target`, hoặc sai `SPLUNK_PASS` | Đặt lại hostname VM1 (`sudo hostnamectl set-hostname ubuntu-target`) và kiểm tra `SPLUNK_PASS` trong `ltkb-splunk-bridge.service` |
| `setfacl: Option -m: Invalid argument` trên VM1 | Chạy `setfacl` trước khi cài Splunk Universal Forwarder nên chưa có user `splunkfwd` | Cài đặt và kích hoạt `SplunkForwarder` trước (Bước 1.2) rồi chạy lại các lệnh `setfacl` |
| Splunk báo khóa tìm kiếm vì thiếu dung lượng trống | VM có dưới 5 GB đĩa trống (ngưỡng mặc định của Splunk) | Nạp `vm2_splunk/splunk_conf/server.conf.snippet` (`minFreeSpace = 1000`) vào `/opt/splunk/etc/system/local/server.conf` và restart `Splunkd` |
| Webhook từ Splunk trả `401` hoặc bị từ chối | Token không khớp hoặc Splunk 9.x+ chặn URL nội bộ | Đồng bộ `SPLUNK_WEBHOOK_TOKEN` giữa `savedsearches.conf` và `.env`; thêm `webhook_allowlist` nếu dùng Splunk 9.x+ |
| `log_archive.py prune-db` báo `PermissionError` | User chạy lệnh không có quyền ghi `/opt/ltkb/bridge.db` | Đảm bảo chạy đúng user sở hữu `/opt/ltkb` (hoặc cấp quyền phù hợp cho `/opt/ltkb`) |
| KB1 bắn UDP không thấy mất gói | Mạng ảo localhost/bridge quá nhanh ở mốc `5000` gói | Tăng số gói thử nghiệm `--count 20000` và kiểm tra cổng `5514/udp` trên VM2 (`ss -tulnp | grep 5514`) |
