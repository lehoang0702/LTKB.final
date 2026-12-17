#!/usr/bin/env bash
# KB2a: Kiểm thử Log Rotation tầng ứng dụng (student_web/app.log) và tầng OS (logrotate).
# Chạy trên VM1 (ubuntu-target): sudo ./kb2_log_rotation.sh [SO_REQUEST] [URL] [DELAY_MS]
set -eu

COUNT="${1:-2000}"
URL="${2:-http://127.0.0.1:5000}"
DELAY_MS="${3:-8}"
RUN_ID="$(date -u +%Y%m%d_%H%M%S)"

echo ">>> [KB2a] Đang gửi ${COUNT} HTTP request tới ${URL} (run_id=${RUN_ID}, delay=${DELAY_MS}ms) để kích hoạt RotatingFileHandler..."
python3 - "$COUNT" "$URL" "$RUN_ID" "$DELAY_MS" <<'PY'
import http.client
import sys
import time
import urllib.parse

count = int(sys.argv[1])
url = urllib.parse.urlparse(sys.argv[2])
run_id = sys.argv[3]
delay_s = max(0.0, float(sys.argv[4]) / 1000.0)
host = url.hostname or "127.0.0.1"
port = url.port or (443 if url.scheme == "https" else 80)
pad = "a" * 180

conn = http.client.HTTPConnection(host, port, timeout=5)
ok = 0
for i in range(1, count + 1):
    path = f"/kb2-rot-{run_id}-{i:04d}-{pad}"
    for _attempt in range(2):
        try:
            conn.request("GET", path, headers={"Connection": "keep-alive"})
            resp = conn.getresponse()
            resp.read()
            ok += 1
            break
        except (http.client.HTTPException, OSError):
            conn.close()
            conn = http.client.HTTPConnection(host, port, timeout=5)
    if delay_s > 0:
        time.sleep(delay_s)
conn.close()
print(f"Đã gửi thành công {ok}/{count} request.")
PY

echo ""
echo ">>> [Tầng App] Danh sách tệp /var/log/student-web/app.log*:"
ls -lh /var/log/student-web/app.log* 2>/dev/null || echo "(Không tìm thấy /var/log/student-web/app.log*)"
file_cnt="$(ls -1 /var/log/student-web/app.log* 2>/dev/null | wc -l || true)"
echo "Tổng số tệp app.log* hiện có: ${file_cnt}"

echo ""
if [ "${EUID:-$(id -u)}" -eq 0 ] && [ -f /etc/logrotate.d/ltkb ]; then
  echo ">>> [Tầng OS] Tạo tệp /var/log/ltkb-demo.log (~1.5 MB) và chạy logrotate -f /etc/logrotate.d/ltkb..."
  rm -f /var/log/ltkb-demo.log*
  python3 - <<'PY'
from pathlib import Path
p = Path("/var/log/ltkb-demo.log")
line = "2026-12-16T16:30:00+07:00 level=INFO service=ltkb-demo msg=Sample OS log line for logrotate compression benchmark\n"
with p.open("w", encoding="utf-8") as f:
    for _ in range(14000):
        f.write(line)
PY
  orig_bytes="$(stat -c %s /var/log/ltkb-demo.log)"
  logrotate -f -v /etc/logrotate.d/ltkb 2>&1 | tail -n 15
  ls -lh /var/log/ltkb-demo.log*
  gz_file="$(ls -1t /var/log/ltkb-demo.log*.gz 2>/dev/null | head -n 1 || true)"
  if [ -n "$gz_file" ]; then
    gz_bytes="$(stat -c %s "$gz_file")"
    python3 - "$orig_bytes" "$gz_bytes" <<'PY'
import sys
orig, gz = int(sys.argv[1]), int(sys.argv[2])
saved = (1.0 - gz / orig) * 100.0 if orig > 0 else 0.0
print(f"Dung lượng trước nén: {orig} B -> sau nén (.gz): {gz} B (tiết kiệm {saved:.2f}%)")
PY
  fi
else
  echo ">>> [Tầng OS] Bỏ qua logrotate (cần chạy với sudo và đã copy cấu hình vào /etc/logrotate.d/ltkb)."
fi

echo ""
echo "--- TRUY VẤN SPLUNK ĐỐI CHIẾU (chờ 3-5 giây rồi chạy) ---"
echo "index=main sourcetype=student_web_app \"kb2-rot-${RUN_ID}\" | stats count"
