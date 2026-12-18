"""Cấu hình dùng chung cho soar_worker.py và ip_ctl.py (đọc từ biến môi trường / file .env)."""
import os
from pathlib import Path


def _load_dotenv(path: str = ".env") -> None:
    p = Path(path)
    if not p.exists():
        p = Path(__file__).resolve().parent / path
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_dotenv()

LOG_SERVER_URL = os.getenv("LOG_SERVER_URL", "http://127.0.0.1:8080").rstrip("/")
TARGET_API_URL = os.getenv("TARGET_API_URL", "http://192.168.122.101:5001").rstrip("/")
RESPONSE_API_KEY = os.getenv("RESPONSE_API_KEY", "change-this-response-api-key")

POLL_INTERVAL = float(os.getenv("POLL_INTERVAL", "2"))
# Không tự động chặn các IP này (IP admin, Log Server, máy chạy SOAR/Splunk...)
WHITELIST_IPS = {x.strip() for x in os.getenv(
    "SOAR_WHITELIST", "127.0.0.1,192.168.122.1,192.168.122.101,192.168.122.102").split(",") if x.strip()}
# Không chặn lặp lại cùng một IP trong khoảng này (giây)
BLOCK_COOLDOWN = int(os.getenv("BLOCK_COOLDOWN", "10"))
# Thời gian chặn cho KB3 Web Login Brute-Force (giây; 0 = chặn vĩnh viễn, mặc định 0)
BRUTE_FORCE_BLOCK_TTL = max(0, int(os.getenv("BRUTE_FORCE_BLOCK_TTL", "0")))

# Cấu hình SOAR Webhook (nhận cảnh báo từ Splunk) và chế độ chạy
WEBHOOK_HOST = os.getenv("WEBHOOK_HOST", "127.0.0.1")
WEBHOOK_PORT = int(os.getenv("WEBHOOK_PORT", "5050"))
SPLUNK_WEBHOOK_TOKEN = os.getenv("SPLUNK_WEBHOOK_TOKEN", "")
ENABLE_POLLING = os.getenv("ENABLE_POLLING", "true").strip().lower() in ("1", "true", "yes", "on")
