#!/usr/bin/env python3
"""Splunk API Bridge (TV2 adapter): poll Splunk REST API -> chuẩn hóa SQLite -> phát hiện KB3 Web Brute-Force
-> cung cấp /api/stats, /api/logs, /api/alerts phục vụ soar_worker.py (KB3) và log_archive.py (KB2)."""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Flask, jsonify, request

app = Flask(__name__)

SPLUNK_URL = os.getenv("SPLUNK_URL", "https://127.0.0.1:8089").rstrip("/")
SPLUNK_USER = os.getenv("SPLUNK_USER", "admin")
SPLUNK_PASS = os.getenv("SPLUNK_PASS", "change-this-splunk-password")
DB_PATH = Path(os.getenv("BRIDGE_DB", "/opt/ltkb/bridge.db"))
POLL_INTERVAL = float(os.getenv("BRIDGE_POLL_INTERVAL", "2"))
PROTECTED_IPS = {
    x.strip()
    for x in os.getenv(
        "PROTECTED_IPS",
        "127.0.0.1,192.168.122.1,192.168.122.101,192.168.122.102",
    ).split(",")
    if x.strip()
}

SSL_CTX = ssl._create_unverified_context()
AUTH_HDR = "Basic " + base64.b64encode(f"{SPLUNK_USER}:{SPLUNK_PASS}".encode()).decode()
BRIDGE_START_EPOCH = int(time.time())
_DB_LOCK = threading.Lock()

NGINX_RE = re.compile(
    r'^(?P<src_ip>\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(?P<http_method>[A-Z]+)\s+(?P<http_path>[^\s"]+)\s+[^"]*"\s+(?P<status_code>\d+)'
)
SSH_FAIL_RE = re.compile(r"Failed password for (?:invalid user )?(?P<username>\S+) from (?P<src_ip>\S+) port")
SSH_OK_RE = re.compile(r"Accepted \S+ for (?P<username>\S+) from (?P<src_ip>\S+) port")
SSH_FROM_RE = re.compile(r"(?:from\s+(?P<ip1>\d+\.\d+\.\d+\.\d+)\s+port|rhost=(?P<ip2>\d+\.\d+\.\d+\.\d+))")
SSH_USER_RE = re.compile(r"(?:\buser=(?P<u1>\S+)|for (?:invalid user )?(?P<u2>\S+) from)")
UFW_SRC_RE = re.compile(r"\bSRC=(\S+)")
WEB_APP_KV_RE = re.compile(r'(\w+)=(?:"([^"]*)"|(\S+))')


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH, timeout=15.0)
    c.row_factory = sqlite3.Row
    return c


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _DB_LOCK, _conn() as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.execute(
            """CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                splunk_key TEXT UNIQUE,
                indextime INTEGER,
                timestamp TEXT,
                host TEXT,
                source TEXT,
                src_ip TEXT,
                username TEXT,
                event_type TEXT,
                http_method TEXT,
                http_path TEXT,
                status_code INTEGER,
                raw_log TEXT,
                created_at TEXT
            )"""
        )
        c.execute(
            """CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_type TEXT,
                severity TEXT,
                src_ip TEXT,
                host TEXT,
                source TEXT,
                detail TEXT,
                raw_log TEXT,
                created_at TEXT
            )"""
        )
        c.execute("CREATE INDEX IF NOT EXISTS idx_logs_src_ts ON logs(event_type, src_ip, timestamp)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_alerts_type_ip_ts ON alerts(alert_type, src_ip, created_at)")


def _parse_splunk_time(tstr: str | None) -> datetime:
    if not tstr:
        return datetime.now(timezone.utc)
    s = tstr.strip()
    # e.g. "2026-12-08 08:26:49.000 UTC", "2026-12-09 11:41:57.707 +07", "2026-12-08T08:26:49.000+00:00"
    tz = None
    if s.endswith(" UTC"):
        s = s[:-4].strip()
        tz = timezone.utc
    else:
        m_tz = re.search(r"\s+([+-])(\d{2})(?::?(\d{2}))?$", s)
        if m_tz:
            sign = 1 if m_tz.group(1) == "+" else -1
            hh = int(m_tz.group(2))
            mm = int(m_tz.group(3) or 0)
            tz = timezone(sign * timedelta(hours=hh, minutes=mm))
            s = s[: m_tz.start()].strip()
    s = re.sub(r"\.\d+$", "", s)
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=tz or timezone.utc).astimezone(timezone.utc)
        except ValueError:
            pass
    try:
        dt = datetime.fromisoformat(tstr.strip())
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def _normalize(row: dict) -> dict:
    st = row.get("sourcetype", "")
    raw = row.get("_raw", "") or ""
    host = row.get("host", "ubuntu-target")
    dt = _parse_splunk_time(row.get("_time"))
    ts_iso = dt.isoformat(timespec="seconds")
    try:
        indextime = int(float(row.get("_indextime") or 0))
    except (TypeError, ValueError):
        indextime = 0

    src_ip = None
    username = None
    http_method = None
    http_path = None
    status_code = None

    if st == "access_combined":
        source = "nginx"
        event_type = "web_request"
        m = NGINX_RE.search(raw)
        if m:
            src_ip = m.group("src_ip")
            http_method = m.group("http_method")
            http_path = m.group("http_path")
            status_code = int(m.group("status_code"))
    elif st == "nginx:plus:error":
        source = "nginx"
        event_type = "nginx_error"
    elif st == "linux_secure":
        source = "ssh"
        m_fail = SSH_FAIL_RE.search(raw)
        m_ok = SSH_OK_RE.search(raw)
        if m_fail:
            event_type = "ssh_failed_login"
            username = m_fail.group("username")
            src_ip = m_fail.group("src_ip")
        elif m_ok:
            event_type = "ssh_login_success"
            username = m_ok.group("username")
            src_ip = m_ok.group("src_ip")
        else:
            event_type = "ssh_event"
            mf = SSH_FROM_RE.search(raw)
            if mf:
                src_ip = mf.group("ip1") or mf.group("ip2")
            mu = SSH_USER_RE.search(raw)
            if mu:
                username = mu.group("u1") or mu.group("u2")
    elif st == "ufw_log":
        source = "ufw"
        event_type = "port_probe"
        ms = UFW_SRC_RE.search(raw)
        if ms:
            src_ip = ms.group(1)
    elif st == "student_web_app":
        source = "student_web"
        kv = {m.group(1): (m.group(2) if m.group(2) is not None else m.group(3)) for m in WEB_APP_KV_RE.finditer(raw)}
        event_type = kv.get("event") or "web_app_event"
        src_ip = kv.get("src_ip")
        u = kv.get("user")
        username = None if u in (None, "", "-") else u
        http_method = kv.get("method")
        http_path = kv.get("path")
        raw_status = kv.get("status")
        if raw_status:
            try:
                status_code = int(raw_status)
            except ValueError:
                status_code = None
    elif st == "student_db_audit":
        source = "db_audit"
        kv = {m.group(1): (m.group(2) if m.group(2) is not None else m.group(3)) for m in WEB_APP_KV_RE.finditer(raw)}
        op = (kv.get("op") or "event").lower()
        event_type = f"db_{op}"
        src_ip = kv.get("src_ip")
        u = kv.get("actor")
        username = None if u in (None, "", "-") else u
    elif st == "syslog":
        source = "syslog"
        event_type = "syslog_event"
        try:
            if host and ipaddress.ip_address(str(host)).version == 4:
                src_ip = str(host)
        except ValueError:
            src_ip = None
    else:
        source = st or "unknown"
        event_type = "other"

    return {
        "splunk_key": f"{row.get('_bkt', '')}|{row.get('_cd', '')}",
        "indextime": indextime,
        "timestamp": ts_iso,
        "evt_dt": dt,
        "host": host,
        "source": source,
        "src_ip": src_ip,
        "username": username,
        "event_type": event_type,
        "http_method": http_method,
        "http_path": http_path,
        "status_code": status_code,
        "raw_log": raw,
        "created_at": ts_iso,
    }


def _query_splunk(max_indextime: int | None) -> list[dict]:
    base_filter = (
        'index=main ((host="ubuntu-target" '
        '(sourcetype=access_combined OR sourcetype=linux_secure OR sourcetype=ufw_log '
        'OR sourcetype="nginx:plus:error" OR sourcetype=student_web_app OR sourcetype=student_db_audit)) '
        'OR sourcetype=syslog)'
    )
    if max_indextime:
        idx_from = max(0, max_indextime - 5)
        spl = f"search {base_filter} _index_earliest={idx_from} | sort 0 _time, _cd | table _bkt, _cd, _indextime, _time, host, sourcetype, _raw"
        earliest = "-24h"
    else:
        spl = f"search {base_filter} | sort 0 _time, _cd | table _bkt, _cd, _indextime, _time, host, sourcetype, _raw"
        earliest = "-24h"

    data = urllib.parse.urlencode({"search": spl, "output_mode": "json", "earliest_time": earliest}).encode()
    req = urllib.request.Request(
        f"{SPLUNK_URL}/services/search/jobs/export",
        data=data,
        headers={"Authorization": AUTH_HDR},
    )
    with urllib.request.urlopen(req, context=SSL_CTX, timeout=15) as r:
        lines = r.read().decode("utf-8", errors="replace").splitlines()
    out = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        if "result" in obj:
            out.append(obj["result"])
    return out


def _detect_and_insert(c: sqlite3.Connection, rec: dict) -> None:
    is_live = rec["indextime"] >= (BRIDGE_START_EPOCH - 5)
    alert_dt = datetime.now(timezone.utc) if is_live else rec["evt_dt"]
    alert_ts = alert_dt.isoformat(timespec="seconds")
    cooldown_since = (alert_dt - timedelta(seconds=60)).isoformat(timespec="seconds")
    win_start = (rec["evt_dt"] - timedelta(seconds=60)).isoformat(timespec="seconds")
    win_end = rec["timestamp"]
    src_ip = rec["src_ip"]

    if src_ip and src_ip in PROTECTED_IPS:
        return

    if rec["source"] == "student_web" and rec["event_type"] == "login_failed" and src_ip:
        cnt = c.execute(
            """SELECT COUNT(*) FROM logs
               WHERE source='student_web' AND event_type='login_failed' AND src_ip=? AND timestamp >= ? AND timestamp <= ?""",
            (src_ip, win_start, win_end),
        ).fetchone()[0]
        if cnt >= 5:
            dup = c.execute(
                """SELECT 1 FROM alerts
                   WHERE alert_type='WEB_BRUTE_FORCE' AND src_ip=? AND created_at >= ? LIMIT 1""",
                (src_ip, cooldown_since),
            ).fetchone()
            if not dup:
                c.execute(
                    """INSERT INTO alerts (alert_type, severity, src_ip, host, source, detail, raw_log, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        "WEB_BRUTE_FORCE",
                        "MEDIUM",
                        src_ip,
                        rec["host"],
                        "student_web",
                        f"Phát hiện {cnt} lần đăng nhập /login thất bại từ {src_ip} trong 60s",
                        rec["raw_log"],
                        alert_ts,
                    ),
                )


def poll_once() -> None:
    with _DB_LOCK, _conn() as c:
        row = c.execute("SELECT MAX(indextime) AS m FROM logs").fetchone()
        max_idx = row["m"] if row and row["m"] is not None else None
    try:
        raw_rows = _query_splunk(max_idx)
    except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
        print(f"[BRIDGE] Lỗi poll Splunk: {exc}", flush=True)
        return

    if not raw_rows:
        return

    with _DB_LOCK, _conn() as c:
        for rr in raw_rows:
            rec = _normalize(rr)
            if not rec["splunk_key"] or rec["splunk_key"] == "|":
                continue
            cur = c.execute(
                """INSERT OR IGNORE INTO logs
                   (splunk_key, indextime, timestamp, host, source, src_ip, username, event_type,
                    http_method, http_path, status_code, raw_log, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    rec["splunk_key"],
                    rec["indextime"],
                    rec["timestamp"],
                    rec["host"],
                    rec["source"],
                    rec["src_ip"],
                    rec["username"],
                    rec["event_type"],
                    rec["http_method"],
                    rec["http_path"],
                    rec["status_code"],
                    rec["raw_log"],
                    rec["created_at"],
                ),
            )
            if cur.rowcount == 1:
                _detect_and_insert(c, rec)


def _poller_loop() -> None:
    while True:
        try:
            poll_once()
        except Exception as exc:
            print(f"[BRIDGE] Unexpected error: {exc}", flush=True)
        time.sleep(POLL_INTERVAL)


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "splunk-bridge"})


@app.get("/api/stats")
def stats():
    with _DB_LOCK, _conn() as c:
        total_logs = c.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
        total_alerts = c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        ssh_failed = c.execute("SELECT COUNT(*) FROM logs WHERE event_type='ssh_failed_login'").fetchone()[0]
        web_login_failed = c.execute(
            "SELECT COUNT(*) FROM logs WHERE source='student_web' AND event_type='login_failed'"
        ).fetchone()[0]
        by_type = {
            r["alert_type"]: r["cnt"]
            for r in c.execute("SELECT alert_type, COUNT(*) AS cnt FROM alerts GROUP BY alert_type").fetchall()
        }
        logs_by_source = {
            r["source"]: r["cnt"]
            for r in c.execute("SELECT source, COUNT(*) AS cnt FROM logs GROUP BY source").fetchall()
        }
    return jsonify(
        {
            "total_logs": total_logs,
            "total_alerts": total_alerts,
            "ssh_failed_logs": ssh_failed,
            "web_login_failed_logs": web_login_failed,
            "logs_by_source": logs_by_source,
            "alerts_by_type": by_type,
        }
    )


@app.get("/api/logs")
def get_logs():
    limit = request.args.get("limit", default=50, type=int) or 50
    limit = max(1, min(limit, 1000))
    since_id = request.args.get("since_id", type=int)
    source = (request.args.get("source") or "").strip()
    src_ip = (request.args.get("src_ip") or "").strip()
    q = (request.args.get("q") or "").strip().lower()
    sql = (
        "SELECT id, timestamp, host, source, src_ip, username, event_type, "
        "http_method, http_path, status_code, raw_log, created_at FROM logs "
    )
    conditions: list[str] = []
    params: list = []
    if since_id is not None:
        conditions.append("id > ?")
        params.append(since_id)
    if source:
        conditions.append("source=?")
        params.append(source)
    if src_ip:
        conditions.append("src_ip=?")
        params.append(src_ip)
    if q:
        conditions.append("LOWER(raw_log) LIKE ?")
        params.append(f"%{q}%")
    if conditions:
        sql += "WHERE " + " AND ".join(conditions) + " "
    sql += "ORDER BY id ASC LIMIT ?" if since_id is not None else "ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with _DB_LOCK, _conn() as c:
        rows = [dict(r) for r in c.execute(sql, params).fetchall()]
    return jsonify({"count": len(rows), "logs": rows})


@app.get("/api/alerts")
def get_alerts():
    since_id = request.args.get("since_id", type=int)
    with _DB_LOCK, _conn() as c:
        if since_id is not None:
            rows = [
                dict(r)
                for r in c.execute(
                    "SELECT id, alert_type, severity, src_ip, host, source, detail, raw_log, created_at "
                    "FROM alerts WHERE id > ? ORDER BY id ASC",
                    (since_id,),
                ).fetchall()
            ]
        else:
            limit = request.args.get("limit", default=50, type=int) or 50
            limit = max(1, min(limit, 500))
            rows = [
                dict(r)
                for r in c.execute(
                    "SELECT id, alert_type, severity, src_ip, host, source, detail, raw_log, created_at "
                    "FROM alerts ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            ]
    return jsonify({"count": len(rows), "alerts": rows})


if __name__ == "__main__":
    init_db()
    poll_once()
    t = threading.Thread(target=_poller_loop, daemon=True)
    t.start()
    app.run(host="0.0.0.0", port=8080, debug=False)
