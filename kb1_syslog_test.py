#!/usr/bin/env python3
"""KB1 Benchmark & giả lập thiết bị mạng gửi Syslog RFC 5424 (agentless) qua TCP/UDP.
Dùng để đo độ tin cậy truyền tải (tỷ lệ mất gói TCP vs UDP) tới Splunk (:5514).
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import time
from datetime import datetime, timezone


def compute_pri(facility: int = 16, severity: int = 6) -> int:
    """Tính trường PRI RFC 5424 = facility * 8 + severity (mặc định local0.info = 134)."""
    if not (0 <= facility <= 23):
        raise ValueError(f"Facility không hợp lệ (0..23): {facility}")
    if not (0 <= severity <= 7):
        raise ValueError(f"Severity không hợp lệ (0..7): {severity}")
    return facility * 8 + severity


def build_rfc5424_message(
    pri: int = 134,
    hostname: str = "-",
    app_name: str = "core-router",
    pid: str | int = "-",
    msgid: str = "KB1",
    message: str = "",
    ts: datetime | None = None,
) -> str:
    """Tạo một bản tin Syslog chuẩn RFC 5424:
    <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
    """
    if not (0 <= pri <= 191):
        raise ValueError(f"PRI không hợp lệ (0..191): {pri}")
    dt = (ts or datetime.now(timezone.utc)).astimezone(timezone.utc)
    ts_str = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    host_tok = (hostname or "-").strip().split()[0]
    app_tok = (app_name or "-").strip().split()[0]
    pid_tok = str(pid if pid not in (None, "") else "-").strip().split()[0]
    msg_tok = (msgid or "-").strip().split()[0]
    return f"<{pri}>1 {ts_str} {host_tok} {app_tok} {pid_tok} {msg_tok} - {message}"


def send_tcp(
    host: str,
    port: int,
    count: int,
    run_id: str,
    app_name: str = "core-router",
    delay_us: int = 0,
    timeout: float = 10.0,
) -> tuple[int, float]:
    """Gửi `count` bản tin Syslog RFC 5424 qua một kết nối TCP."""
    hostname = socket.gethostname() or "kali-attacker"
    pid = os.getpid()
    pri = compute_pri(16, 6)  # local0.info
    t0 = time.perf_counter()
    sent = 0
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        for i in range(1, count + 1):
            payload = (
                f"run_id={run_id} proto=tcp seq={i:06d} total={count} "
                f"msg=LTKB_KB1_SYSLOG_BENCH"
            )
            line = build_rfc5424_message(
                pri=pri,
                hostname=hostname,
                app_name=app_name,
                pid=pid,
                msgid="KB1",
                message=payload,
            )
            sock.sendall((line + "\n").encode("utf-8"))
            sent += 1
            if delay_us > 0:
                time.sleep(delay_us / 1_000_000.0)
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
    finally:
        sock.close()
    elapsed = max(1e-6, time.perf_counter() - t0)
    return sent, elapsed


def send_udp(
    host: str,
    port: int,
    count: int,
    run_id: str,
    app_name: str = "core-router",
    delay_us: int = 0,
) -> tuple[int, float]:
    """Gửi `count` bản tin Syslog RFC 5424 qua các gói datagram UDP."""
    hostname = socket.gethostname() or "kali-attacker"
    pid = os.getpid()
    pri = compute_pri(16, 6)  # local0.info
    t0 = time.perf_counter()
    sent = 0
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for i in range(1, count + 1):
            payload = (
                f"run_id={run_id} proto=udp seq={i:06d} total={count} "
                f"msg=LTKB_KB1_SYSLOG_BENCH"
            )
            line = build_rfc5424_message(
                pri=pri,
                hostname=hostname,
                app_name=app_name,
                pid=pid,
                msgid="KB1",
                message=payload,
            )
            sock.sendto(line.encode("utf-8"), (host, port))
            sent += 1
            if delay_us > 0:
                time.sleep(delay_us / 1_000_000.0)
    finally:
        sock.close()
    elapsed = max(1e-6, time.perf_counter() - t0)
    return sent, elapsed


def main() -> int:
    ap = argparse.ArgumentParser(
        description="KB1: Kiểm thử độ tin cậy truyền Syslog RFC 5424 (TCP vs UDP) tới Splunk"
    )
    ap.add_argument("--host", default="192.168.122.102", help="IP máy chủ Splunk/Syslog (mặc định 192.168.122.102)")
    ap.add_argument("--port", type=int, default=5514, help="Cổng Syslog (mặc định 5514)")
    ap.add_argument("--proto", choices=["both", "tcp", "udp"], default="both", help="Giao thức thử nghiệm")
    ap.add_argument("--count", type=int, default=5000, help="Số bản tin mỗi giao thức (mặc định 5000)")
    ap.add_argument("--app-name", default="core-router", help="Tên ứng dụng/thiết bị giả lập trong header RFC 5424")
    ap.add_argument("--run-id", default="", help="Mã đợt thử (mặc định UTC YYYYMMDD_HHMMSS)")
    ap.add_argument("--delay-us", type=int, default=0, help="Độ trễ giữa 2 bản tin (micro giây)")
    ap.add_argument("--timeout", type=float, default=10.0, help="Timeout kết nối TCP (giây)")
    args = ap.parse_args()

    if args.count <= 0:
        print("[LỖI] --count phải > 0", file=sys.stderr)
        return 1

    run_id = args.run_id.strip() or datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    protos = ["tcp", "udp"] if args.proto == "both" else [args.proto]

    print(f">>> [KB1] Syslog RFC 5424 Benchmark -> {args.host}:{args.port} | run_id={run_id} | count={args.count}/proto")
    results: list[tuple[str, int, float]] = []

    for proto in protos:
        try:
            if proto == "tcp":
                sent, elapsed = send_tcp(
                    args.host, args.port, args.count, run_id, args.app_name, args.delay_us, args.timeout
                )
            else:
                sent, elapsed = send_udp(
                    args.host, args.port, args.count, run_id, args.app_name, args.delay_us
                )
            results.append((proto, sent, elapsed))
        except OSError as exc:
            print(f"[LỖI] Không gửi được qua {proto.upper()} tới {args.host}:{args.port}: {exc}", file=sys.stderr)
            return 1

    print("\n--- KẾT QUẢ PHÍA GỬI ---")
    print(f"{'Giao thức':<10} {'Đã gửi':>10} {'Thời gian (s)':>15} {'Tốc độ (msg/s)':>17}")
    for proto, sent, elapsed in results:
        rate = sent / elapsed
        print(f"{proto.upper():<10} {sent:>10} {elapsed:>15.3f} {rate:>17.1f}")

    print("\n--- TRUY VẤN SPLUNK ĐỐI CHIẾU (chờ 3-5 giây rồi chạy) ---")
    print(f'index=main sourcetype=syslog "run_id={run_id}" | stats count, dc(seq) as unique_seq by proto')
    return 0


if __name__ == "__main__":
    sys.exit(main())
