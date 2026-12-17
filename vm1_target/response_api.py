#!/usr/bin/env python3
"""Target Response API (TV1): nhận lệnh chặn/gỡ chặn IP từ SOAR/Dashboard qua UFW."""
from __future__ import annotations

import hmac
import ipaddress
import json
import os
import re
import subprocess
import threading
import time
from pathlib import Path

from flask import Flask, jsonify, request

app = Flask(__name__)

API_KEY = os.getenv("RESPONSE_API_KEY", "change-this-response-api-key")
PROTECTED_IPS = {
    x.strip()
    for x in os.getenv(
        "PROTECTED_IPS",
        "127.0.0.1,192.168.122.1,192.168.122.101,192.168.122.102",
    ).split(",")
    if x.strip()
}
STATE_FILE = Path("/var/lib/ltkb/blocked_ips.json")
_LOCK = threading.Lock()


def _authorized() -> bool:
    provided = request.headers.get("X-API-Key", "")
    return bool(API_KEY) and hmac.compare_digest(provided, API_KEY)


def _valid_ipv4(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).version == 4
    except ValueError:
        return False


def _load_state() -> dict[str, dict]:
    if not STATE_FILE.exists():
        return {}
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return {
                str(x): {"reason": "", "blocked_at": None, "expires_at": None}
                for x in data
                if str(x).strip()
            }
        if isinstance(data, dict):
            out: dict[str, dict] = {}
            for k, v in data.items():
                if isinstance(v, dict):
                    out[str(k)] = {
                        "reason": str(v.get("reason", "")),
                        "blocked_at": v.get("blocked_at"),
                        "expires_at": v.get("expires_at"),
                    }
                else:
                    out[str(k)] = {"reason": "", "blocked_at": None, "expires_at": None}
            return out
        return {}
    except (OSError, ValueError):
        return {}


def _save_state(state: dict[str, dict]) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")


def _ufw_has_deny(ip: str) -> bool:
    r = subprocess.run(["ufw", "status"], capture_output=True, text=True, check=False)
    pattern = re.compile(rf"\bDENY\s+IN\s+{re.escape(ip)}\b")
    return any(pattern.search(line) for line in r.stdout.splitlines())


def _remove_ufw_deny(ip: str) -> None:
    for _ in range(10):
        r = subprocess.run(
            ["ufw", "--force", "delete", "deny", "from", ip, "to", "any"],
            capture_output=True,
            text=True,
            check=False,
        )
        if r.returncode != 0 or not _ufw_has_deny(ip):
            break


def _prune_expired_locked(now: float | None = None) -> list[str]:
    """Xóa các IP đã hết hạn TTL khỏi UFW và file trạng thái (yêu cầu đang giữ _LOCK)."""
    cur = time.time() if now is None else now
    state = _load_state()
    expired = [
        ip
        for ip, meta in state.items()
        if meta.get("expires_at") is not None and float(meta["expires_at"]) <= cur
    ]
    if not expired:
        return []
    for ip in expired:
        _remove_ufw_deny(ip)
        state.pop(ip, None)
    _save_state(state)
    return expired


def _expiry_loop(interval: float = 2.0) -> None:
    while True:
        try:
            with _LOCK:
                removed = _prune_expired_locked()
            for ip in removed:
                print(f"[AUTO-UNBLOCK] Đã hết TTL, gỡ chặn IP {ip}", flush=True)
        except Exception as exc:
            print(f"[AUTO-UNBLOCK] Lỗi kiểm tra TTL: {exc}", flush=True)
        time.sleep(interval)


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "target-response-api"})


@app.get("/api/blocked")
def list_blocked():
    if not _authorized():
        return jsonify({"status": "unauthorized"}), 401
    now = time.time()
    with _LOCK:
        _prune_expired_locked(now)
        state = _load_state()
    ips = list(state.keys())
    details = []
    for ip, meta in state.items():
        exp = meta.get("expires_at")
        remaining = max(0, int(round(float(exp) - now))) if exp is not None else None
        details.append({
            "ip": ip,
            "reason": meta.get("reason", ""),
            "permanent": exp is None,
            "ttl_remaining": remaining,
            "expires_at": exp,
        })
    return jsonify({"status": "ok", "count": len(ips), "blocked_ips": ips, "details": details})


@app.post("/api/block")
def block_ip():
    if not _authorized():
        return jsonify({"status": "unauthorized"}), 401
    body = request.get_json(silent=True) or {}
    ip = str(body.get("ip", "")).strip()
    reason = str(body.get("reason", "")).strip()
    raw_ttl = body.get("ttl")
    if raw_ttl is None or raw_ttl == "":
        ttl = 0
    elif isinstance(raw_ttl, bool):
        return jsonify({"status": "error", "detail": "TTL không hợp lệ"}), 400
    else:
        try:
            ttl = int(float(raw_ttl))
        except (TypeError, ValueError):
            return jsonify({"status": "error", "detail": "TTL không hợp lệ"}), 400
        if ttl < 0:
            return jsonify({"status": "error", "detail": "TTL không được âm"}), 400

    if not _valid_ipv4(ip):
        return jsonify({"status": "error", "detail": "IP không hợp lệ"}), 400
    if ip in PROTECTED_IPS:
        return jsonify({"status": "forbidden", "detail": "IP nằm trong danh sách bảo vệ"}), 403

    now = time.time()
    expires_at = (now + ttl) if ttl > 0 else None

    with _LOCK:
        _prune_expired_locked(now)
        state = _load_state()
        existing = state.get(ip)
        if existing is not None:
            existing_exp = existing.get("expires_at")
            if existing_exp is not None and expires_at is None:
                # Nâng cấp từ chặn tạm thời sang chặn vĩnh viễn (vd: KB1 -> KB2/KB3)
                state[ip] = {
                    "reason": reason or existing.get("reason", ""),
                    "blocked_at": now,
                    "expires_at": None,
                }
                _save_state(state)
                return jsonify({"status": "blocked", "ip": ip, "reason": state[ip]["reason"], "ttl": 0, "upgraded": True})
            rem = max(1, int(round(float(existing_exp) - now))) if existing_exp is not None else 0
            return jsonify({"status": "already_blocked", "ip": ip, "ttl": rem})

        if not _ufw_has_deny(ip):
            try:
                subprocess.run(
                    ["ufw", "insert", "1", "deny", "from", ip, "to", "any", "comment", "ltkb-soar"],
                    check=True,
                    capture_output=True,
                    text=True,
                )
            except subprocess.CalledProcessError as exc:
                return jsonify({"status": "error", "detail": exc.stderr.strip() or str(exc)}), 500
        state[ip] = {"reason": reason, "blocked_at": now, "expires_at": expires_at}
        _save_state(state)
    return jsonify({"status": "blocked", "ip": ip, "reason": reason, "ttl": ttl})


@app.post("/api/unblock")
def unblock_ip():
    if not _authorized():
        return jsonify({"status": "unauthorized"}), 401
    body = request.get_json(silent=True) or {}
    ip = str(body.get("ip", "")).strip()
    if not _valid_ipv4(ip):
        return jsonify({"status": "error", "detail": "IP không hợp lệ"}), 400

    with _LOCK:
        state = _load_state()
        in_state = ip in state
        in_ufw = _ufw_has_deny(ip)
        if not in_state and not in_ufw:
            return jsonify({"status": "not_blocked", "ip": ip})
        _remove_ufw_deny(ip)
        state.pop(ip, None)
        _save_state(state)
    return jsonify({"status": "unblocked", "ip": ip})


if __name__ == "__main__":
    t = threading.Thread(target=_expiry_loop, daemon=True)
    t.start()
    app.run(host="0.0.0.0", port=5001, debug=False)
