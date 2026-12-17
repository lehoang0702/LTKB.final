#!/usr/bin/env python3
"""Lưu trữ, kiểm tra toàn vẹn HMAC-SHA256 hash-chain và quản lý vòng đời (retention) logs.
Ghép và nâng cấp từ module của TV3 (Theanh212/ltkb):
- archive  : kéo log mới phân trang theo since_id (hoặc đọc từ SQLite), nén .jsonl.gz, ghi manifest.json (HMAC-SHA256)
- verify   : phát hiện tệp bị sửa/xóa và manifest bị sửa/xóa mục (OK / TAMPERED / MISSING / CHAIN_BROKEN / PURGED)
- list     : liệt kê trạng thái các gói lưu trữ trong manifest
- purge    : xóa tệp .jsonl.gz quá hạn lưu giữ (giữ dấu vết trong manifest mà không làm gãy hash-chain)
- prune-db : dọn bản ghi quá hạn trong bridge.db (kèm WAL checkpoint + VACUUM) và xoay vòng/nén soar_events.csv
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import hmac
import json
import os
import sqlite3
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import requests
except ImportError:  # pragma: no cover - fallback dùng urllib nếu thiếu requests
    requests = None

GENESIS = "0" * 64


def _load_dotenv() -> None:
    """Nạp biến môi trường từ .env (ưu tiên thư mục hiện tại, thư mục script, hoặc ~/ltkb/.env)."""
    candidates = [
        Path(".env"),
        Path(__file__).resolve().parent / ".env",
        Path(__file__).resolve().parent.parent / ".env",
        Path.home() / "ltkb" / ".env",
    ]
    seen: set[Path] = set()
    for p in candidates:
        rp = p.resolve()
        if rp in seen or not rp.is_file():
            continue
        seen.add(rp)
        for line in rp.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_dotenv()


def _cfg_api_url(override: str | None = None) -> str:
    return (override or os.getenv("LOG_SERVER_URL", "http://127.0.0.1:8080")).rstrip("/")


def _cfg_archive_dir(override: str | None = None) -> Path:
    return Path(override or os.getenv("ARCHIVE_DIR", "archive"))


def _cfg_secret() -> bytes:
    return os.getenv("ARCHIVE_SECRET", "change-this-archive-secret").encode("utf-8")


def _cfg_retention_days(override: int | None = None) -> int:
    if override is not None:
        return int(override)
    return int(os.getenv("RETENTION_DAYS", "30"))


def _cfg_bridge_db(override: str | None = None) -> Path:
    return Path(override or os.getenv("BRIDGE_DB", "/opt/ltkb/bridge.db"))


def _cfg_soar_csv(override: str | None = None) -> Path:
    return Path(override or os.getenv("SOAR_CSV", "soar_events.csv"))


def _cfg_page_size(override: int | None = None) -> int:
    if override is not None:
        return max(1, int(override))
    return max(1, int(os.getenv("ARCHIVE_PAGE_SIZE", "1000")))


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso(val: str | None) -> datetime | None:
    if not val:
        return None
    s = val.strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _manifest_path(archive_dir: Path) -> Path:
    return archive_dir / "manifest.json"


def _load_manifest(archive_dir: Path) -> dict:
    mp = _manifest_path(archive_dir)
    if mp.exists():
        return json.loads(mp.read_text(encoding="utf-8"))
    return {"entries": []}


def _save_manifest(archive_dir: Path, manifest: dict) -> None:
    archive_dir.mkdir(parents=True, exist_ok=True)
    _manifest_path(archive_dir).write_text(
        json.dumps(manifest, ensure_ascii=False, indent=1),
        encoding="utf-8",
    )


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _chain(prev: str, entry: dict, secret: bytes | None = None) -> str:
    key = secret if secret is not None else _cfg_secret()
    msg = "|".join([
        prev,
        entry["file"],
        entry["sha256"],
        str(entry["count"]),
        str(entry["max_id"]),
        entry["created_at"],
    ])
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).hexdigest()


def _http_get_json(url: str, params: dict) -> dict:
    if requests is not None:
        r = requests.get(url, params=params, timeout=10)
        r.raise_for_status()
        return r.json()
    qs = urllib.parse.urlencode(params)
    full_url = f"{url}?{qs}" if qs else url
    with urllib.request.urlopen(full_url, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _fetch_logs_api(api_url: str, last_id: int, page_size: int) -> list[dict]:
    collected: list[dict] = []
    cursor = last_id
    while True:
        data = _http_get_json(
            f"{api_url}/api/logs",
            {"since_id": cursor, "limit": page_size},
        )
        batch = data.get("logs", [])
        if not batch:
            break
        batch_sorted = sorted(
            (row for row in batch if int(row.get("id", 0)) > cursor),
            key=lambda row: int(row["id"]),
        )
        if not batch_sorted:
            break
        collected.extend(batch_sorted)
        new_cursor = int(batch_sorted[-1]["id"])
        if new_cursor <= cursor or len(batch) < page_size:
            break
        cursor = new_cursor
    return collected


def _fetch_logs_db(db_path: Path, last_id: int) -> list[dict]:
    if not db_path.exists():
        raise FileNotFoundError(f"Không tìm thấy cơ sở dữ liệu: {db_path}")
    conn = sqlite3.connect(db_path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT id, timestamp, host, source, src_ip, username, event_type, "
            "http_method, http_path, status_code, raw_log, created_at "
            "FROM logs WHERE id > ? ORDER BY id ASC",
            (last_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def archive_now(
    api_url: str | None = None,
    archive_dir: Path | None = None,
    from_db: Path | None = None,
    page_size: int | None = None,
) -> dict:
    """Kéo toàn bộ log mới hơn max_id trong manifest, nén .jsonl.gz và nối chuỗi HMAC-SHA256."""
    adir = archive_dir or _cfg_archive_dir()
    psize = _cfg_page_size(page_size)
    manifest = _load_manifest(adir)
    last_id = max((int(e["max_id"]) for e in manifest["entries"]), default=0)

    if from_db is not None:
        logs = _fetch_logs_db(from_db, last_id)
    else:
        logs = _fetch_logs_api(_cfg_api_url(api_url), last_id, psize)

    if not logs:
        return {"status": "nothing_new", "detail": "Không có log mới kể từ lần lưu trữ trước"}

    adir.mkdir(parents=True, exist_ok=True)
    created = _now()
    min_id = int(logs[0]["id"])
    max_id = int(logs[-1]["id"])
    base_name = f"logs_{created.strftime('%Y%m%d_%H%M%S')}_id{min_id}-{max_id}.jsonl.gz"
    path = adir / base_name
    if path.exists():
        base_name = f"logs_{created.strftime('%Y%m%d_%H%M%S_%f')}_id{min_id}-{max_id}.jsonl.gz"
        path = adir / base_name

    raw_bytes = 0
    with gzip.open(path, "wt", encoding="utf-8") as f:
        for row in logs:
            line = json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n"
            raw_bytes += len(line.encode("utf-8"))
            f.write(line)

    gz_bytes = path.stat().st_size
    saved_pct = round((1.0 - gz_bytes / raw_bytes) * 100.0, 2) if raw_bytes > 0 else 0.0

    entry = {
        "file": base_name,
        "sha256": sha256_file(path),
        "count": len(logs),
        "min_id": min_id,
        "max_id": max_id,
        "created_at": created.isoformat(timespec="seconds"),
        "purged": False,
    }
    prev = manifest["entries"][-1]["chain"] if manifest["entries"] else GENESIS
    entry["prev"] = prev
    entry["chain"] = _chain(prev, entry)
    manifest["entries"].append(entry)
    _save_manifest(adir, manifest)

    return {
        "status": "archived",
        "file": base_name,
        "count": len(logs),
        "min_id": min_id,
        "max_id": max_id,
        "raw_bytes": raw_bytes,
        "gz_bytes": gz_bytes,
        "saved_pct": saved_pct,
        "sha256": entry["sha256"],
    }


def verify_all(archive_dir: Path | None = None) -> list[dict]:
    """Kiểm tra toàn vẹn tất cả bản ghi: OK / TAMPERED / MISSING / CHAIN_BROKEN / PURGED."""
    adir = archive_dir or _cfg_archive_dir()
    manifest = _load_manifest(adir)
    secret = _cfg_secret()
    out: list[dict] = []
    prev = GENESIS
    for e in manifest["entries"]:
        path = adir / e["file"]
        expected_chain = _chain(e.get("prev", ""), e, secret)
        chain_ok = e.get("prev") == prev and hmac.compare_digest(expected_chain, e.get("chain", ""))
        if not chain_ok:
            status, detail = "CHAIN_BROKEN", "Manifest bị sửa hoặc có mục bị xóa/chèn"
        elif e.get("purged"):
            status, detail = "PURGED", "Đã xóa theo chính sách lưu giữ"
        elif not path.exists():
            status, detail = "MISSING", "Tệp lưu trữ không còn tồn tại"
        elif sha256_file(path) != e["sha256"]:
            status, detail = "TAMPERED", "Mã băm SHA-256 không khớp: tệp đã bị sửa"
        else:
            status, detail = "OK", "Toàn vẹn"
        out.append({
            "file": e["file"],
            "count": e["count"],
            "created_at": e["created_at"],
            "size": path.stat().st_size if path.exists() else 0,
            "sha256": e["sha256"],
            "status": status,
            "detail": detail,
        })
        prev = e.get("chain", prev)
    return out


def purge_old(
    archive_dir: Path | None = None,
    days: int | None = None,
    minutes: int | None = None,
) -> list[str]:
    """Xóa tệp .jsonl.gz quá hạn lưu giữ và đánh dấu purged=True trong manifest."""
    adir = archive_dir or _cfg_archive_dir()
    now = _now()
    if minutes is not None:
        cutoff = None if minutes <= 0 else now - timedelta(minutes=minutes)
    else:
        ret_days = _cfg_retention_days(days)
        cutoff = None if ret_days <= 0 else now - timedelta(days=ret_days)

    manifest = _load_manifest(adir)
    removed: list[str] = []
    for e in manifest["entries"]:
        if e.get("purged"):
            continue
        dt = _parse_iso(e.get("created_at"))
        if cutoff is None or (dt is not None and dt <= cutoff):
            p = adir / e["file"]
            if p.exists():
                p.unlink()
            e["purged"] = True
            removed.append(e["file"])
    _save_manifest(adir, manifest)
    return removed


def rotate_csv(
    csv_path: Path,
    max_bytes: int = 1024 * 1024,
    keep_backups: int = 5,
) -> dict:
    """Xoay vòng và nén .gz cho tệp soar_events.csv khi vượt max_bytes, giữ nguyên dòng header."""
    if not csv_path.exists():
        return {"rotated": False, "reason": "file_not_found"}
    size_before = csv_path.stat().st_size
    if size_before < max_bytes:
        return {"rotated": False, "reason": "below_threshold", "size_bytes": size_before}

    text = csv_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    if len(lines) <= 1:
        return {"rotated": False, "reason": "header_only", "size_bytes": size_before}
    header = lines[0]

    keep = max(0, int(keep_backups))
    backup_file: Path | None = None
    if keep >= 1:
        oldest = csv_path.with_name(f"{csv_path.name}.{keep}.gz")
        if oldest.exists():
            oldest.unlink()
        for idx in range(keep - 1, 0, -1):
            src = csv_path.with_name(f"{csv_path.name}.{idx}.gz")
            dst = csv_path.with_name(f"{csv_path.name}.{idx + 1}.gz")
            if src.exists():
                src.replace(dst)
        backup_file = csv_path.with_name(f"{csv_path.name}.1.gz")
        with gzip.open(backup_file, "wt", encoding="utf-8") as gz:
            gz.write(text if text.endswith("\n") else text + "\n")

    csv_path.write_text(header + "\n", encoding="utf-8")
    return {
        "rotated": True,
        "size_before": size_before,
        "gz_bytes": backup_file.stat().st_size if backup_file and backup_file.exists() else 0,
        "size_after": csv_path.stat().st_size,
        "backup": str(backup_file) if backup_file else None,
    }


def prune_bridge_db(
    db_path: Path,
    days: int | None = None,
    minutes: int | None = None,
    archive_dir: Path | None = None,
    all_archived: bool = False,
) -> dict:
    """Xóa bản ghi logs/alerts quá hạn khỏi bridge.db, chạy WAL checkpoint và VACUUM."""
    if not db_path.exists():
        return {"status": "db_not_found", "db": str(db_path)}

    now = _now()
    if minutes is not None:
        cutoff = None if minutes <= 0 else now - timedelta(minutes=minutes)
    else:
        ret_days = _cfg_retention_days(days)
        cutoff = None if ret_days <= 0 else now - timedelta(days=ret_days)

    max_archived_id: int | None = None
    if all_archived:
        adir = archive_dir or _cfg_archive_dir()
        manifest = _load_manifest(adir)
        max_archived_id = max((int(e["max_id"]) for e in manifest["entries"]), default=0)

    wal_path = Path(f"{db_path}-wal")
    db_before = db_path.stat().st_size
    wal_before = wal_path.stat().st_size if wal_path.exists() else 0

    conn = sqlite3.connect(db_path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        log_ids: list[int] = []
        alert_ids: list[int] = []

        log_rows = conn.execute("SELECT id, created_at FROM logs").fetchall()
        for r in log_rows:
            rid = int(r["id"])
            if all_archived and max_archived_id is not None and rid > max_archived_id:
                continue
            dt = _parse_iso(r["created_at"])
            if cutoff is None or (dt is not None and dt <= cutoff):
                log_ids.append(rid)

        alert_rows = conn.execute("SELECT id, created_at FROM alerts").fetchall()
        for r in alert_rows:
            dt = _parse_iso(r["created_at"])
            if cutoff is None or (dt is not None and dt <= cutoff):
                alert_ids.append(int(r["id"]))

        chunk = 500
        for i in range(0, len(log_ids), chunk):
            part = log_ids[i : i + chunk]
            ph = ",".join("?" for _ in part)
            conn.execute(f"DELETE FROM logs WHERE id IN ({ph})", part)
        for i in range(0, len(alert_ids), chunk):
            part = alert_ids[i : i + chunk]
            ph = ",".join("?" for _ in part)
            conn.execute(f"DELETE FROM alerts WHERE id IN ({ph})", part)
        conn.commit()
    finally:
        conn.close()

    # Thực thi WAL checkpoint + VACUUM ngoài transaction để thu hồi dung lượng đĩa ngay
    vac = sqlite3.connect(db_path, timeout=15.0, isolation_level=None)
    try:
        vac.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        vac.execute("VACUUM")
        vac.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        vac.close()

    db_after = db_path.stat().st_size
    wal_after = wal_path.stat().st_size if wal_path.exists() else 0
    return {
        "status": "pruned",
        "db": str(db_path),
        "logs_deleted": len(log_ids),
        "alerts_deleted": len(alert_ids),
        "db_bytes_before": db_before,
        "db_bytes_after": db_after,
        "wal_bytes_before": wal_before,
        "wal_bytes_after": wal_after,
    }


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Quản lý lưu trữ, toàn vẹn HMAC-SHA256 và retention cho mini-SIEM LTKB"
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_arc = sub.add_parser("archive", help="Kéo log mới, nén .jsonl.gz và ghi manifest HMAC-SHA256")
    p_arc.add_argument("--api-url", default=None, help="URL splunk_bridge (mặc định LOG_SERVER_URL)")
    p_arc.add_argument("--archive-dir", default=None, help="Thư mục lưu trữ (mặc định ARCHIVE_DIR)")
    p_arc.add_argument("--from-db", default=None, help="Đọc trực tiếp từ bridge.db thay vì gọi HTTP API")
    p_arc.add_argument("--page-size", type=int, default=None, help="Số bản ghi mỗi trang khi poll API")
    p_arc.add_argument("--prune-db", action="store_true", help="Dọn bridge.db sau khi archive")
    p_arc.add_argument("--db", default=None, help="Đường dẫn bridge.db (mặc định BRIDGE_DB)")
    p_arc.add_argument("--days", type=int, default=None, help="Số ngày giữ lại khi prune-db")
    p_arc.add_argument("--minutes", type=int, default=None, help="Số phút giữ lại (0 = dọn hết) khi prune-db")
    p_arc.add_argument("--all-archived", action="store_true", help="Chỉ xóa log đã được archive vào manifest")
    p_arc.add_argument("--rotate-csv", action="store_true", help="Xoay vòng soar_events.csv nếu vượt ngưỡng")
    p_arc.add_argument("--csv", default=None, help="Đường dẫn soar_events.csv (mặc định SOAR_CSV)")
    p_arc.add_argument("--max-csv-bytes", type=int, default=1024 * 1024, help="Ngưỡng xoay vòng CSV (bytes)")
    p_arc.add_argument("--keep-csv-backups", type=int, default=5, help="Số tệp CSV nén giữ lại")

    p_ver = sub.add_parser("verify", help="Kiểm tra toàn vẹn SHA-256 & HMAC hash-chain")
    p_ver.add_argument("--archive-dir", default=None, help="Thư mục lưu trữ")

    p_lst = sub.add_parser("list", help="Liệt kê các gói lưu trữ trong manifest")
    p_lst.add_argument("--archive-dir", default=None, help="Thư mục lưu trữ")

    p_prg = sub.add_parser("purge", help="Xóa tệp .jsonl.gz quá hạn lưu giữ")
    p_prg.add_argument("--archive-dir", default=None, help="Thư mục lưu trữ")
    p_prg.add_argument("--days", type=int, default=None, help="Số ngày giữ lại (mặc định RETENTION_DAYS)")
    p_prg.add_argument("--minutes", type=int, default=None, help="Số phút giữ lại (0 = xóa toàn bộ, dùng demo)")

    p_prn = sub.add_parser("prune-db", help="Dọn bản ghi quá hạn trong bridge.db và xoay vòng soar_events.csv")
    p_prn.add_argument("--db", default=None, help="Đường dẫn bridge.db (mặc định BRIDGE_DB)")
    p_prn.add_argument("--days", type=int, default=None, help="Số ngày giữ lại")
    p_prn.add_argument("--minutes", type=int, default=None, help="Số phút giữ lại (0 = dọn toàn bộ)")
    p_prn.add_argument("--archive-dir", default=None, help="Thư mục lưu trữ (dùng với --all-archived)")
    p_prn.add_argument("--all-archived", action="store_true", help="Chỉ xóa log đã archive trong manifest")
    p_prn.add_argument("--rotate-csv", action="store_true", help="Xoay vòng soar_events.csv")
    p_prn.add_argument("--csv", default=None, help="Đường dẫn soar_events.csv")
    p_prn.add_argument("--max-csv-bytes", type=int, default=1024 * 1024, help="Ngưỡng xoay vòng CSV (bytes)")
    p_prn.add_argument("--keep-csv-backups", type=int, default=5, help="Số tệp CSV nén giữ lại")

    args = ap.parse_args()

    if args.cmd == "archive":
        adir = _cfg_archive_dir(args.archive_dir)
        from_db = Path(args.from_db) if args.from_db else None
        res = archive_now(
            api_url=args.api_url,
            archive_dir=adir,
            from_db=from_db,
            page_size=args.page_size,
        )
        if args.prune_db:
            res["prune_result"] = prune_bridge_db(
                _cfg_bridge_db(args.db),
                days=args.days,
                minutes=args.minutes,
                archive_dir=adir,
                all_archived=args.all_archived,
            )
        if args.rotate_csv:
            res["csv_rotate_result"] = rotate_csv(
                _cfg_soar_csv(args.csv),
                max_bytes=args.max_csv_bytes,
                keep_backups=args.keep_csv_backups,
            )
        print(json.dumps(res, ensure_ascii=False, indent=1))
        return 0

    if args.cmd in ("verify", "list"):
        adir = _cfg_archive_dir(args.archive_dir)
        res = verify_all(adir)
        for r in res:
            print(f"[{r['status']:<12}] {r['file']}  ({r['count']} logs, {r['size']} B)  {r['detail']}")
        if not res:
            print("(chưa có bản lưu trữ)")
        bad = {"TAMPERED", "MISSING", "CHAIN_BROKEN"}
        return 1 if args.cmd == "verify" and any(r["status"] in bad for r in res) else 0

    if args.cmd == "purge":
        adir = _cfg_archive_dir(args.archive_dir)
        removed = purge_old(adir, days=args.days, minutes=args.minutes)
        print(json.dumps({"purged": removed}, ensure_ascii=False, indent=1))
        return 0

    if args.cmd == "prune-db":
        adir = _cfg_archive_dir(args.archive_dir)
        out = prune_bridge_db(
            _cfg_bridge_db(args.db),
            days=args.days,
            minutes=args.minutes,
            archive_dir=adir,
            all_archived=args.all_archived,
        )
        if args.rotate_csv:
            out["csv_rotated"] = rotate_csv(
                _cfg_soar_csv(args.csv),
                max_bytes=args.max_csv_bytes,
                keep_backups=args.keep_csv_backups,
            )
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
