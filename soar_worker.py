#!/usr/bin/env python3
"""SOAR worker (TV3): nhận cảnh báo từ Log Server (polling) và/hoặc Splunk Alert (HTTP Webhook)
-> kiểm tra hợp lệ/whitelist/cooldown -> gọi API chặn IP trên Target (TV1).
Ghi soar_events.csv để đo độ trễ phản ứng."""
from __future__ import annotations

import argparse
import csv
import hmac
import ipaddress
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
from flask import Flask, jsonify, request

import soar_config as cfg

CSV_PATH = Path(os.getenv("SOAR_CSV", "soar_events.csv"))
CSV_HEADER = ["alert_id", "alert_type", "src_ip", "alert_created_at",
              "block_status", "blocked_at", "latency_s"]

_STATE_LOCK = threading.Lock()
_CSV_LOCK = threading.Lock()
_RECENTLY_BLOCKED: dict[str, float] = {}
_RECENT_BLOCK_TTL: dict[str, int] = {}
_TEMP_BLOCK_CROSS_SOURCE_GUARD: dict[str, tuple[float, str]] = {}
_POLLING_ACTIVE = False

app = Flask(__name__)


def valid_ipv4(ip: str | None) -> bool:
    try:
        return isinstance(ip, str) and ipaddress.ip_address(ip).version == 4
    except ValueError:
        return False


def resolve_playbook(alert_type: str | None) -> tuple[str, int]:
    """Ánh xạ loại cảnh báo sang (tên Playbook, TTL giây; 0 = chặn vĩnh viễn)."""
    t = str(alert_type or "").upper()
    if (
        "WEB_BRUTE" in t
        or "LOGIN BRUTE" in t
        or "WEB LOGIN" in t
        or "BRUTE_FORCE" in t
        or "BRUTE-FORCE" in t
        or t.startswith("KB3")
    ):
        return "KB3_WEB_BRUTE_FORCE", cfg.BRUTE_FORCE_BLOCK_TTL
    return "DEFAULT_CONTAINMENT", 0


def block_ip(ip: str, reason: str, ttl: int = 0) -> str:
    """Gọi API TV1. Trả về chuỗi trạng thái: blocked / already_blocked / forbidden / error:..."""
    try:
        r = requests.post(f"{cfg.TARGET_API_URL}/api/block",
                          json={"ip": ip, "reason": reason, "ttl": ttl},
                          headers={"X-API-Key": cfg.RESPONSE_API_KEY}, timeout=5)
        return r.json().get("status", f"http_{r.status_code}")
    except (requests.RequestException, ValueError) as exc:
        return f"error: {exc}"


def log_event(row: list) -> None:
    """Ghi một dòng sự kiện vào CSV theo chế độ an toàn đa luồng."""
    with _CSV_LOCK:
        new = not CSV_PATH.exists()
        with CSV_PATH.open("a", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            if new:
                w.writerow(CSV_HEADER)
            w.writerow(row)


def _parse_timestamp(val: str | int | float | None) -> datetime | None:
    """Phân tích chuỗi ISO-8601 hoặc Unix epoch thành datetime UTC."""
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        try:
            return datetime.fromtimestamp(float(val), tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            return None
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        iso = s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s
        try:
            t = datetime.fromisoformat(iso)
            return t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t
        except ValueError:
            pass
        try:
            return datetime.fromtimestamp(float(s), tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            return None
    return None


def seconds_since(iso_ts: str | int | float | None) -> str:
    """Độ trễ (giây) từ lúc tạo cảnh báo đến bây giờ (hỗ trợ cả ISO-8601 và Unix epoch)."""
    t = _parse_timestamp(iso_ts)
    if t is None:
        return ""
    delta = (datetime.now(timezone.utc) - t).total_seconds()
    return f"{max(0.0, delta):.1f}"


def _normalize_timestamp(val: str | int | float | None) -> str:
    """Chuẩn hóa timestamp về chuỗi ISO-8601 UTC (mặc định thời điểm hiện tại)."""
    t = _parse_timestamp(val) or datetime.now(timezone.utc)
    return t.astimezone(timezone.utc).isoformat(timespec="seconds")


def _first_value(d: dict, keys: tuple[str, ...]):
    """Lấy giá trị đầu tiên khác rỗng theo danh sách khóa, hỗ trợ multivalue list của Splunk."""
    for k in keys:
        if k not in d:
            continue
        v = d[k]
        if isinstance(v, (list, tuple)):
            for item in v:
                if item is None:
                    continue
                if isinstance(item, str):
                    if item.strip():
                        return item.strip()
                else:
                    return item
        elif isinstance(v, str):
            if v.strip():
                return v.strip()
        elif v is not None:
            return v
    return None


def parse_splunk_payload(payload: dict) -> dict:
    """Chuẩn hóa JSON từ Splunk Webhook Alert Action hoặc payload phẳng về định dạng cảnh báo chung."""
    res = payload.get("result") if isinstance(payload.get("result"), dict) else {}

    src_ip = _first_value(res, ("src_ip", "src", "clientip", "ip", "source_ip", "attacker_ip"))
    if src_ip is None:
        src_ip = _first_value(payload, ("src_ip", "src", "clientip", "ip", "source_ip", "attacker_ip"))
    if src_ip is not None:
        src_ip = str(src_ip).strip()

    alert_type = (
        _first_value(payload, ("search_name",))
        or _first_value(res, ("alert_type",))
        or _first_value(payload, ("alert_type",))
        or "SPLUNK_ALERT"
    )
    playbook, pb_ttl = resolve_playbook(str(alert_type))
    default_sev = "MEDIUM" if pb_ttl > 0 else "HIGH"
    severity = _first_value(res, ("severity",)) or _first_value(payload, ("severity",)) or default_sev
    host = (
        _first_value(res, ("host",))
        or _first_value(payload, ("host",))
        or _first_value(res, ("dest",))
        or "unknown"
    )

    detail = _first_value(res, ("detail", "message")) or _first_value(payload, ("detail", "message"))
    if not detail:
        parts = []
        cnt = _first_value(res, ("count",))
        if cnt is not None:
            parts.append(f"count={cnt}")
        uri = _first_value(res, ("uri_path", "http_path"))
        if uri is not None:
            parts.append(f"path={uri}")
        usr = _first_value(res, ("user", "username"))
        if usr is not None:
            parts.append(f"user={usr}")
        raw = _first_value(res, ("_raw",))
        if raw is not None:
            raw_s = str(raw).strip()
            parts.append(raw_s[:200] + ("..." if len(raw_s) > 200 else ""))
        detail = "; ".join(parts) if parts else "Splunk alert triggered"
    else:
        detail = str(detail)

    results_link = _first_value(payload, ("results_link",))
    if results_link:
        detail = f"{detail} ({results_link})"

    alert_id = (
        _first_value(payload, ("sid",))
        or _first_value(res, ("id",))
        or _first_value(payload, ("id",))
        or f"splunk-{int(time.time())}"
    )
    created_at = _normalize_timestamp(
        _first_value(res, ("created_at",))
        or _first_value(payload, ("created_at",))
        or _first_value(res, ("_time",))
        or _first_value(payload, ("_time",))
    )

    return {
        "id": alert_id,
        "alert_type": str(alert_type),
        "severity": str(severity),
        "host": str(host),
        "src_ip": src_ip,
        "detail": detail,
        "created_at": created_at,
    }


def handle_alert(alert: dict, recently_blocked: dict[str, float], source: str = "Log Server") -> dict:
    ip = alert.get("src_ip")
    atype = str(alert.get("alert_type", "UNKNOWN"))
    playbook, ttl = resolve_playbook(atype)
    status = "skipped"

    if not valid_ipv4(ip):
        status = "skipped_no_valid_ip"
    elif ip in cfg.WHITELIST_IPS:
        status = "skipped_whitelist"
    else:
        now = time.time()
        with _STATE_LOCK:
            last_t = recently_blocked.get(ip)
            last_ttl = _RECENT_BLOCK_TTL.get(ip, 0)
            in_cooldown = last_t is not None and (now - last_t < cfg.BLOCK_COOLDOWN)
            # Cho phép nâng cấp ngay từ chặn tạm (TTL > 0) sang chặn vĩnh viễn (TTL = 0)
            upgrading_to_perm = (last_ttl > 0 and ttl == 0)

            cross_t, cross_src = _TEMP_BLOCK_CROSS_SOURCE_GUARD.get(ip, (0.0, ""))
            temp_cross_dup = (
                ttl > 0
                and cross_src != ""
                and cross_src != source
                and (now - cross_t) < max(75, ttl + 15)
            )

            if (in_cooldown and not upgrading_to_perm) or temp_cross_dup:
                status = "skipped_cooldown"
            else:
                status = block_ip(ip, atype, ttl=ttl)
                if status in ("blocked", "already_blocked"):
                    recently_blocked[ip] = now
                    _RECENT_BLOCK_TTL[ip] = ttl
                    if ttl > 0 and status == "blocked":
                        _TEMP_BLOCK_CROSS_SOURCE_GUARD[ip] = (now, source)

    policy_desc = f"tạm chặn {ttl}s" if ttl > 0 else "chặn vĩnh viễn"
    msg = (f"[SOAR ALERT]\n"
           f"- Nguồn: {source}\n"
           f"- Playbook: {playbook} ({policy_desc})\n"
           f"- Loại: {atype} ({alert.get('severity')})\n"
           f"- Host: {alert.get('host')}\n"
           f"- IP nguồn: {ip}\n"
           f"- Chi tiết: {alert.get('detail')}\n"
           f"- Phản ứng SOAR: {status}")
    print(msg, "\n")
    log_event([alert.get("id"), atype, ip, alert.get("created_at"), status,
               datetime.now(timezone.utc).isoformat(timespec="seconds"),
               seconds_since(alert.get("created_at"))])
    return {
        "alert_id": alert.get("id"),
        "playbook": playbook,
        "ttl": ttl,
        "alert_type": atype,
        "src_ip": ip,
        "block_status": status,
        "source": source,
    }


def _verify_webhook_token() -> bool:
    expected = cfg.SPLUNK_WEBHOOK_TOKEN
    if not expected:
        return True
    token = request.headers.get("X-Webhook-Token", "")
    if not token:
        token = request.args.get("token", "")
    if not token:
        auth = request.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()
    return bool(token) and hmac.compare_digest(token, expected)


@app.get("/health")
def health():
    return jsonify({"status": "ok", "polling_enabled": _POLLING_ACTIVE, "webhook": True})


@app.post("/webhook/splunk")
def splunk_webhook():
    if not _verify_webhook_token():
        return jsonify({"status": "error", "detail": "Unauthorized"}), 401
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"status": "error", "detail": "Invalid JSON payload"}), 400
    alert = parse_splunk_payload(payload)
    result = handle_alert(alert, _RECENTLY_BLOCKED, source="Splunk Webhook")
    return jsonify({"status": "processed", **result}), 200


def poll_loop(recently_blocked: dict[str, float], stop_event: threading.Event | None = None) -> None:
    """Vòng lặp lấy cảnh báo mới từ Log Server (TV2)."""
    global _POLLING_ACTIVE
    last_id = None
    _POLLING_ACTIVE = True
    print(f"[SOAR] Log Server: {cfg.LOG_SERVER_URL} | Target API: {cfg.TARGET_API_URL}")
    try:
        while not (stop_event and stop_event.is_set()):
            try:
                if last_id is None:   # lần đầu: chỉ xử lý cảnh báo phát sinh từ bây giờ
                    first = requests.get(f"{cfg.LOG_SERVER_URL}/api/alerts?limit=1", timeout=5).json()
                    last_id = first["alerts"][0]["id"] if first.get("alerts") else 0
                    print(f"[SOAR] Theo dõi cảnh báo có id > {last_id}")
                data = requests.get(f"{cfg.LOG_SERVER_URL}/api/alerts?since_id={last_id}", timeout=5).json()
                for alert in sorted(data.get("alerts", []), key=lambda a: a["id"]):
                    last_id = max(last_id, alert["id"])
                    handle_alert(alert, recently_blocked, source="Log Server")
            except (requests.RequestException, ValueError, KeyError) as exc:
                print(f"[SOAR] Lỗi kết nối Log Server: {exc}")
            if stop_event:
                stop_event.wait(cfg.POLL_INTERVAL)
            else:
                time.sleep(cfg.POLL_INTERVAL)
    finally:
        _POLLING_ACTIVE = False


def main() -> None:
    default_mode = "both" if cfg.ENABLE_POLLING else "webhook"
    ap = argparse.ArgumentParser(description="SOAR Worker: Log Server polling & Splunk Webhook receiver")
    ap.add_argument("--mode", choices=["both", "poll", "webhook"], default=default_mode,
                    help=f"Chế độ chạy (mặc định theo ENABLE_POLLING: {default_mode})")
    ap.add_argument("--host", default=cfg.WEBHOOK_HOST, help=f"Host lắng nghe Webhook (mặc định {cfg.WEBHOOK_HOST})")
    ap.add_argument("--port", type=int, default=cfg.WEBHOOK_PORT, help=f"Cổng Webhook (mặc định {cfg.WEBHOOK_PORT})")
    args = ap.parse_args()

    if args.mode == "poll":
        poll_loop(_RECENTLY_BLOCKED)
    elif args.mode == "webhook":
        print(f"[SOAR] Splunk Webhook lắng nghe tại http://{args.host}:{args.port}/webhook/splunk | Target API: {cfg.TARGET_API_URL}")
        app.run(host=args.host, port=args.port, debug=False, use_reloader=False)
    else:
        stop_event = threading.Event()
        t = threading.Thread(target=poll_loop, args=(_RECENTLY_BLOCKED, stop_event), daemon=True)
        t.start()
        print(f"[SOAR] Chế độ kết hợp (Polling + Splunk Webhook) tại http://{args.host}:{args.port}/webhook/splunk")
        try:
            app.run(host=args.host, port=args.port, debug=False, use_reloader=False)
        finally:
            stop_event.set()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[SOAR] Dừng.")
