#!/usr/bin/env python3
"""Công cụ CLI quản lý blacklist & kiểm tra kết nối hệ thống SOAR (test / list / block / unblock)."""
from __future__ import annotations

import argparse
import sys

import requests

import soar_config as cfg

HEADERS = {"X-API-Key": cfg.RESPONSE_API_KEY}


def cmd_test() -> int:
    ok = True
    for name, url in (
        ("Target Response API", f"{cfg.TARGET_API_URL}/health"),
        ("Splunk Bridge", f"{cfg.LOG_SERVER_URL}/health"),
    ):
        try:
            r = requests.get(url, timeout=5)
            r.raise_for_status()
            print(f"[OK] {name}: {url} -> {r.json()}")
        except (requests.RequestException, ValueError) as exc:
            print(f"[LỖI] {name}: {url} -> {exc}", file=sys.stderr)
            ok = False
    return 0 if ok else 1


def cmd_list() -> int:
    r = requests.get(f"{cfg.TARGET_API_URL}/api/blocked", headers=HEADERS, timeout=5)
    r.raise_for_status()
    data = r.json()
    details = data.get("details")
    if details is None:
        details = [{"ip": ip, "reason": "", "permanent": True, "ttl_remaining": None} for ip in data.get("blocked_ips", [])]
    if not details:
        print("(blacklist đang trống)")
        return 0
    print(f"Tổng số IP đang bị chặn: {len(details)}")
    for item in details:
        if item.get("permanent") or item.get("ttl_remaining") is None:
            ttl_desc = "vĩnh viễn"
        else:
            ttl_desc = f"còn {item['ttl_remaining']}s"
        reason = item.get("reason") or "-"
        print(f" - {item['ip']:<16} | {ttl_desc:<12} | lý do: {reason}")
    return 0


def cmd_block(ip: str, ttl: int, reason: str) -> int:
    r = requests.post(
        f"{cfg.TARGET_API_URL}/api/block",
        json={"ip": ip, "ttl": ttl, "reason": reason},
        headers=HEADERS,
        timeout=5,
    )
    data = r.json()
    print(f"[{data.get('status', r.status_code)}] {ip} (ttl={ttl}s, reason={reason})")
    return 0 if r.ok else 1


def unblock_one(ip: str) -> dict:
    r = requests.post(
        f"{cfg.TARGET_API_URL}/api/unblock",
        json={"ip": ip},
        headers=HEADERS,
        timeout=5,
    )
    data = r.json()
    print(f"[{data.get('status', r.status_code)}] {ip}")
    return data


def cmd_unblock(target: str | None, all_ips: bool) -> int:
    if all_ips or target == "--all":
        r = requests.get(f"{cfg.TARGET_API_URL}/api/blocked", headers=HEADERS, timeout=5)
        r.raise_for_status()
        ips = r.json().get("blocked_ips", [])
        if not ips:
            print("(blacklist đang trống)")
            return 0
        for ip in ips:
            unblock_one(ip)
        return 0
    if not target:
        print("Cần truyền <IP> hoặc --all", file=sys.stderr)
        return 1
    unblock_one(target)
    return 0


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    known = {"test", "list", "block", "unblock", "-h", "--help"}
    if raw_argv and raw_argv[0] not in known:
        raw_argv = ["unblock"] + raw_argv

    ap = argparse.ArgumentParser(description="CLI quản trị blacklist & kiểm tra kết nối LTKB SOAR")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("test", help="Kiểm tra kết nối tới Target Response API và Splunk Bridge")
    sub.add_parser("list", help="Xem danh sách IP đang bị chặn kèm thời gian TTL còn lại")

    p_blk = sub.add_parser("block", help="Chặn thủ công một địa chỉ IP")
    p_blk.add_argument("ip", help="Địa chỉ IPv4 cần chặn")
    p_blk.add_argument("--ttl", type=int, default=0, help="Thời gian tạm chặn (giây; mặc định 0 = vĩnh viễn)")
    p_blk.add_argument("--reason", default="manual_cli_block", help="Lý do chặn")

    p_ub = sub.add_parser("unblock", help="Gỡ chặn một IP hoặc toàn bộ blacklist")
    p_ub.add_argument("target", nargs="?", help="Địa chỉ IPv4 cần gỡ chặn")
    p_ub.add_argument("--all", action="store_true", help="Gỡ chặn toàn bộ IP trong blacklist")

    args = ap.parse_args(raw_argv)

    try:
        if args.cmd == "test":
            return cmd_test()
        if args.cmd == "list":
            return cmd_list()
        if args.cmd == "block":
            return cmd_block(args.ip, max(0, args.ttl), args.reason)
        if args.cmd == "unblock":
            return cmd_unblock(args.target, args.all)
    except (requests.RequestException, ValueError) as exc:
        print(f"[LỖI] Không kết nối được API: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
