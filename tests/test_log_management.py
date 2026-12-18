#!/usr/bin/env python3
"""Kiểm thử đơn vị tự động cho các chức năng quản lý log & SOAR của dự án LTKB."""
from __future__ import annotations

import gzip
import importlib.util
import json
import logging
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from werkzeug.serving import make_server

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "vm2_splunk"))

import kb1_syslog_test  # noqa: E402
import ip_ctl  # noqa: E402
import log_archive  # noqa: E402
import soar_worker  # noqa: E402
import splunk_bridge  # noqa: E402


def _load_student_web_module(tmp_dir: Path):
    """Nạp vm1_target/student_web/app.py với đường dẫn DB & log nằm trong tmp_dir."""
    os.environ["STUDENT_DB_PATH"] = str(tmp_dir / "students.db")
    os.environ["APP_LOG_PATH"] = str(tmp_dir / "app.log")
    os.environ["DB_AUDIT_LOG_PATH"] = str(tmp_dir / "db_audit.log")
    os.environ["APP_LOG_MAX_BYTES"] = "1024"
    os.environ["APP_LOG_BACKUP_COUNT"] = "2"

    for logger_name in ("student_web", "student_db_audit"):
        lg = logging.getLogger(logger_name)
        for h in list(lg.handlers):
            lg.removeHandler(h)
            h.close()

    mod_name = "ltkb_student_web_test_mod"
    sys.modules.pop(mod_name, None)
    spec = importlib.util.spec_from_file_location(
        mod_name, REPO_ROOT / "vm1_target" / "student_web" / "app.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestSyslogBenchmark(unittest.TestCase):
    def test_build_rfc5424_and_send_tcp(self) -> None:
        pri = kb1_syslog_test.compute_pri(16, 6)
        self.assertEqual(pri, 134)
        sample = kb1_syslog_test.build_rfc5424_message(
            pri=pri,
            hostname="vm3-test",
            app_name="core-router",
            pid=1234,
            msgid="KB1",
            message="run_id=r1 proto=tcp seq=000001",
            ts=datetime(2026, 12, 16, 9, 30, 0, tzinfo=timezone.utc),
        )
        self.assertRegex(
            sample,
            r"^<134>1 2026-12-16T09:30:00Z vm3-test core-router 1234 KB1 - run_id=r1 proto=tcp seq=000001$",
        )

        received_chunks: list[bytes] = []
        srv = socket.create_server(("127.0.0.1", 0))
        port = srv.getsockname()[1]

        def _accept_one() -> None:
            conn, _ = srv.accept()
            with conn:
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    received_chunks.append(chunk)

        t = threading.Thread(target=_accept_one, daemon=True)
        t.start()
        try:
            sent, elapsed = kb1_syslog_test.send_tcp(
                "127.0.0.1", port, count=25, run_id="unit_r1", app_name="core-router"
            )
            t.join(timeout=5)
        finally:
            srv.close()

        self.assertEqual(sent, 25)
        self.assertGreater(elapsed, 0.0)
        lines = b"".join(received_chunks).decode("utf-8").splitlines()
        self.assertEqual(len(lines), 25)
        for idx, line in enumerate(lines, start=1):
            self.assertIn("run_id=unit_r1", line)
            self.assertIn(f"seq={idx:06d}", line)


class TestStudentWebAuditAndRotation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self._orig_env = {
            k: os.environ.get(k)
            for k in (
                "STUDENT_DB_PATH",
                "APP_LOG_PATH",
                "DB_AUDIT_LOG_PATH",
                "APP_LOG_MAX_BYTES",
                "APP_LOG_BACKUP_COUNT",
            )
        }
        self.web_mod = _load_student_web_module(self.tmp_dir)
        self.client = self.web_mod.app.test_client()

    def tearDown(self) -> None:
        for logger_name in ("student_web", "student_db_audit"):
            lg = logging.getLogger(logger_name)
            for h in list(lg.handlers):
                lg.removeHandler(h)
                h.close()
        for k, v in self._orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def _login(self, username: str, password: str) -> None:
        r = self.client.post(
            "/login",
            data={"username": username, "password": password},
            follow_redirects=False,
        )
        self.assertIn(r.status_code, (200, 302))

    def test_app_log_rotation_and_db_audit(self) -> None:
        # 1. Kích hoạt xoay vòng app.log (1024 B, backupCount=2 -> tối đa 3 tệp)
        pad = "x" * 120
        for i in range(30):
            r = self.client.get(f"/kb2-rot-test-{i:03d}-{pad}")
            self.assertEqual(r.status_code, 404)

        rot_files = sorted(self.tmp_dir.glob("app.log*"))
        self.assertLessEqual(len(rot_files), 3)
        self.assertTrue((self.tmp_dir / "app.log").exists())
        self.assertTrue((self.tmp_dir / "app.log.1").exists())
        self.assertTrue((self.tmp_dir / "app.log.2").exists())

        # 2. Giáo viên sửa điểm học sinh #1 -> kiểm tra before -> after trong db_audit.log
        self._login("giaovien", "Gv@2026")
        r_edit = self.client.post(
            "/admin/students/1/edit",
            data={
                "name": "Nguyễn Văn An",
                "toan": "9.5",
                "van": "8.0",
                "anh": "8.8",
                "li": "8.2",
                "hoa": "9.0",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_edit.status_code, 302)

        # 3. Giáo viên không được phép xóa học sinh -> 403
        r_del = self.client.post("/admin/students/1/delete")
        self.assertEqual(r_del.status_code, 403)

        # 4. Admin reset mật khẩu hs01 -> che mật khẩu trong db_audit.log
        self._login("admin", "Admin@2026")
        conn = sqlite3.connect(self.tmp_dir / "students.db")
        try:
            hs01_id = conn.execute(
                "SELECT id FROM users WHERE username='hs01'"
            ).fetchone()[0]
        finally:
            conn.close()

        secret_pw = "SecretNewPw123"
        r_rst = self.client.post(
            f"/admin/users/{hs01_id}/reset-password",
            data={"password": secret_pw},
            follow_redirects=False,
        )
        self.assertEqual(r_rst.status_code, 302)

        # 5. Học sinh gửi nháy đơn gây lỗi SQLite -> QUERY_ERROR mức ERROR
        self._login("hs01", secret_pw)
        r_err = self.client.get("/search?q='")
        self.assertEqual(r_err.status_code, 200)

        audit_text = (self.tmp_dir / "db_audit.log").read_text(encoding="utf-8")
        self.assertIn("op=UPDATE table=students record_id=1 actor=giaovien", audit_text)
        self.assertIn('before="toan=8.5,score=8.5"', audit_text)
        self.assertIn('after="toan=9.5,score=8.7"', audit_text)
        self.assertIn('before="password=[REDACTED]" after="password=[RESET]"', audit_text)
        self.assertNotIn(secret_pw, audit_text)
        self.assertIn("level=ERROR op=QUERY_ERROR table=students", audit_text)


class TestLogArchive(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.db_path = self.tmp_dir / "bridge.db"
        self.archive_dir = self.tmp_dir / "archive"
        self.csv_path = self.tmp_dir / "soar_events.csv"
        self._orig_db = splunk_bridge.DB_PATH
        self._orig_archive_secret = os.environ.get("ARCHIVE_SECRET")
        os.environ["ARCHIVE_SECRET"] = "unit-test-secret"
        splunk_bridge.DB_PATH = self.db_path
        splunk_bridge.init_db()

    def tearDown(self) -> None:
        splunk_bridge.DB_PATH = self._orig_db
        if self._orig_archive_secret is None:
            os.environ.pop("ARCHIVE_SECRET", None)
        else:
            os.environ["ARCHIVE_SECRET"] = self._orig_archive_secret
        self._tmp.cleanup()

    def _insert_logs(self, start_idx: int, count: int) -> None:
        ts = "2026-12-16T09:00:00+00:00"
        with closing(sqlite3.connect(self.db_path)) as c:
            for i in range(start_idx, start_idx + count):
                c.execute(
                    """INSERT INTO logs
                       (splunk_key, indextime, timestamp, host, source, src_ip, username,
                        event_type, http_method, http_path, status_code, raw_log, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        f"bkt|{i}",
                        1700000000 + i,
                        ts,
                        "ubuntu-target",
                        "student_web",
                        "192.168.122.104",
                        "admin",
                        "login_failed",
                        "POST",
                        "/login",
                        401,
                        f"sample log line #{i}",
                        ts,
                    ),
                )
            c.commit()

    def _insert_alerts(self, count: int) -> None:
        ts = "2026-12-16T09:00:00+00:00"
        with closing(sqlite3.connect(self.db_path)) as c:
            for i in range(1, count + 1):
                c.execute(
                    """INSERT INTO alerts
                       (alert_type, severity, src_ip, host, source, detail, raw_log, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        "WEB_BRUTE_FORCE",
                        "MEDIUM",
                        "192.168.122.104",
                        "ubuntu-target",
                        "student_web",
                        f"alert #{i}",
                        f"raw #{i}",
                        ts,
                    ),
                )
            c.commit()

    def _run_cli(self, *args: str) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env["ARCHIVE_SECRET"] = "unit-test-secret"
        return subprocess.run(
            [sys.executable, str(REPO_ROOT / "vm2_splunk" / "log_archive.py"), *args],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_archive_pagination_hash_chain_tamper_purge_and_prune(self) -> None:
        self._insert_logs(1, 15)
        self._insert_alerts(5)
        self.csv_path.write_text(
            "alert_id,alert_type,src_ip,alert_created_at,block_status,blocked_at,latency_s\n"
            "a1,WEB_BRUTE_FORCE,192.168.122.104,2026-12-16T09:00:00+00:00,blocked,2026-12-16T09:00:02+00:00,2.0\n",
            encoding="utf-8",
        )

        srv = make_server("127.0.0.1", 0, splunk_bridge.app)
        port = srv.server_port
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            api_url = f"http://127.0.0.1:{port}"
            # Đợt 1: 15 log qua phân trang page_size=10
            r1 = self._run_cli(
                "archive",
                "--api-url",
                api_url,
                "--archive-dir",
                str(self.archive_dir),
                "--page-size",
                "10",
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            res1 = json.loads(r1.stdout)
            self.assertEqual(res1["status"], "archived")
            self.assertEqual(res1["count"], 15)

            # Đợt 2: thêm 10 log -> tổng 25 log, tạo mắt xích thứ 2 trong manifest
            self._insert_logs(16, 10)
            r2 = self._run_cli(
                "archive",
                "--api-url",
                api_url,
                "--archive-dir",
                str(self.archive_dir),
                "--page-size",
                "10",
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            res2 = json.loads(r2.stdout)
            self.assertEqual(res2["count"], 10)
            self.assertEqual(res2["max_id"], 25)
        finally:
            srv.shutdown()
            srv.server_close()

        # Verify bình thường -> 2 OK
        rv = self._run_cli("verify", "--archive-dir", str(self.archive_dir))
        self.assertEqual(rv.returncode, 0, rv.stdout)
        self.assertEqual(rv.stdout.count("[OK"), 2)

        backup_dir = self.tmp_dir / "bak"
        shutil.copytree(self.archive_dir, backup_dir)

        # Sửa 1 byte tệp .jsonl.gz -> TAMPERED (exit 1)
        gz_files = sorted(self.archive_dir.glob("logs_*.jsonl.gz"))
        with gz_files[0].open("ab") as f:
            f.write(b"\x00")
        rt = self._run_cli("verify", "--archive-dir", str(self.archive_dir))
        self.assertEqual(rt.returncode, 1)
        self.assertIn("[TAMPERED", rt.stdout)

        # Khôi phục rồi xóa 1 tệp .jsonl.gz -> MISSING (exit 1)
        shutil.copy2(backup_dir / gz_files[0].name, gz_files[0])
        gz_files[0].unlink()
        rm = self._run_cli("verify", "--archive-dir", str(self.archive_dir))
        self.assertEqual(rm.returncode, 1)
        self.assertIn("[MISSING", rm.stdout)

        # Khôi phục rồi sửa manifest.json -> CHAIN_BROKEN (exit 1)
        shutil.copy2(backup_dir / gz_files[0].name, gz_files[0])
        mp = self.archive_dir / "manifest.json"
        mdata = json.loads(mp.read_text(encoding="utf-8"))
        mdata["entries"][0]["count"] = 99999
        mp.write_text(json.dumps(mdata), encoding="utf-8")
        rc = self._run_cli("verify", "--archive-dir", str(self.archive_dir))
        self.assertEqual(rc.returncode, 1)
        self.assertIn("[CHAIN_BROKEN", rc.stdout)

        # Khôi phục manifest -> purge --minutes 0 -> PURGED (verify vẫn exit 0)
        shutil.copy2(backup_dir / "manifest.json", mp)
        rp = self._run_cli("purge", "--archive-dir", str(self.archive_dir), "--minutes", "0")
        self.assertEqual(rp.returncode, 0, rp.stderr)
        rv2 = self._run_cli("verify", "--archive-dir", str(self.archive_dir))
        self.assertEqual(rv2.returncode, 0, rv2.stdout)
        self.assertEqual(rv2.stdout.count("[PURGED"), 2)

        # Dọn bridge.db & xoay soar_events.csv
        rpr = self._run_cli(
            "prune-db",
            "--db",
            str(self.db_path),
            "--archive-dir",
            str(self.archive_dir),
            "--minutes",
            "0",
            "--rotate-csv",
            "--csv",
            str(self.csv_path),
            "--max-csv-bytes",
            "10",
            "--keep-csv-backups",
            "2",
        )
        self.assertEqual(rpr.returncode, 0, rpr.stderr)
        prune_out = json.loads(rpr.stdout)
        self.assertEqual(prune_out["logs_deleted"], 25)
        self.assertEqual(prune_out["alerts_deleted"], 5)
        self.assertTrue(prune_out["csv_rotated"]["rotated"])

        with closing(sqlite3.connect(self.db_path)) as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM logs").fetchone()[0], 0)
            self.assertEqual(c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 0)

        rot_gz = self.tmp_dir / "soar_events.csv.1.gz"
        self.assertTrue(rot_gz.exists())
        csv_lines = self.csv_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(csv_lines), 1)
        self.assertEqual(
            csv_lines[0],
            "alert_id,alert_type,src_ip,alert_created_at,block_status,blocked_at,latency_s",
        )
        with gzip.open(rot_gz, "rt", encoding="utf-8") as gf:
            self.assertIn("WEB_BRUTE_FORCE", gf.read())


class TestSoarAndBridge(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self._orig_db = splunk_bridge.DB_PATH
        self._orig_csv = soar_worker.CSV_PATH
        splunk_bridge.DB_PATH = self.tmp_dir / "bridge.db"
        splunk_bridge.init_db()
        soar_worker.CSV_PATH = self.tmp_dir / "soar_events.csv"
        soar_worker._RECENTLY_BLOCKED.clear()
        soar_worker._RECENT_BLOCK_TTL.clear()
        soar_worker._TEMP_BLOCK_CROSS_SOURCE_GUARD.clear()

    def tearDown(self) -> None:
        splunk_bridge.DB_PATH = self._orig_db
        soar_worker.CSV_PATH = self._orig_csv
        soar_worker._RECENTLY_BLOCKED.clear()
        soar_worker._RECENT_BLOCK_TTL.clear()
        soar_worker._TEMP_BLOCK_CROSS_SOURCE_GUARD.clear()
        self._tmp.cleanup()

    def test_soar_playbook_and_cross_source_guard(self) -> None:
        pb, ttl = soar_worker.resolve_playbook("KB3 - Web Login Brute-Force (/login)")
        self.assertEqual(pb, "KB3_WEB_BRUTE_FORCE")
        self.assertEqual(ttl, 0)

        a1 = {
            "id": "1",
            "alert_type": "WEB_BRUTE_FORCE",
            "severity": "MEDIUM",
            "host": "ubuntu-target",
            "src_ip": "192.168.122.104",
            "detail": "5 failed logins",
            "created_at": "2026-12-16T09:00:00+00:00",
        }
        with patch.object(soar_worker, "block_ip", return_value="blocked") as mock_blk_default:
            r_def = soar_worker.handle_alert(a1, soar_worker._RECENTLY_BLOCKED, source="Log Server")
            self.assertEqual(r_def["block_status"], "blocked")
            self.assertEqual(r_def["ttl"], 0)
            self.assertEqual(mock_blk_default.call_count, 1)

        soar_worker._RECENTLY_BLOCKED.clear()
        soar_worker._RECENT_BLOCK_TTL.clear()
        soar_worker._TEMP_BLOCK_CROSS_SOURCE_GUARD.clear()

        with patch.object(soar_worker.cfg, "BRUTE_FORCE_BLOCK_TTL", 60):
            pb_tmp, ttl_tmp = soar_worker.resolve_playbook("KB3 - Web Login Brute-Force (/login)")
            self.assertEqual(pb_tmp, "KB3_WEB_BRUTE_FORCE")
            self.assertEqual(ttl_tmp, 60)

            with patch.object(soar_worker, "block_ip", return_value="blocked") as mock_blk:
                r1 = soar_worker.handle_alert(a1, soar_worker._RECENTLY_BLOCKED, source="Log Server")
                self.assertEqual(r1["block_status"], "blocked")
                self.assertEqual(r1["ttl"], 60)

                # Nguồn Splunk Webhook bắn sau không bị kích hoạt kép với playbook TTL > 0
                r2 = soar_worker.handle_alert(a1, soar_worker._RECENTLY_BLOCKED, source="Splunk Webhook")
                self.assertEqual(r2["block_status"], "skipped_cooldown")
                self.assertEqual(mock_blk.call_count, 1)

                # Cảnh báo mặc định vĩnh viễn (ttl=0) vẫn được phép nâng cấp ngay
                a_perm = {**a1, "id": "2", "alert_type": "DEFAULT_CONTAINMENT"}
                r3 = soar_worker.handle_alert(a_perm, soar_worker._RECENTLY_BLOCKED, source="Splunk Webhook")
                self.assertEqual(r3["block_status"], "blocked")
                self.assertEqual(r3["ttl"], 0)
                self.assertEqual(mock_blk.call_count, 2)

    def test_bridge_normalize_detect_and_api_filters(self) -> None:
        rec_audit = splunk_bridge._normalize(
            {
                "_bkt": "b1",
                "_cd": "1:1",
                "_indextime": "1700000100",
                "_time": "2026-12-16T16:00:00+07:00",
                "host": "ubuntu-target",
                "sourcetype": "student_db_audit",
                "_raw": '2026-12-16T16:00:00+07:00 level=INFO op=UPDATE table=students record_id=1 actor=giaovien src_ip=192.168.122.1 before="toan=8.5" after="toan=9.5"',
            }
        )
        self.assertEqual(rec_audit["source"], "db_audit")
        self.assertEqual(rec_audit["event_type"], "db_update")
        self.assertEqual(rec_audit["username"], "giaovien")
        self.assertEqual(rec_audit["src_ip"], "192.168.122.1")

        rec_sys = splunk_bridge._normalize(
            {
                "_bkt": "b1",
                "_cd": "1:2",
                "_indextime": "1700000101",
                "_time": "2026-12-16T16:00:01+07:00",
                "host": "192.168.122.104",
                "sourcetype": "syslog",
                "_raw": "<134>1 2026-12-16T09:00:01Z kali core-router 123 KB1 - run_id=r9 seq=000001",
            }
        )
        self.assertEqual(rec_sys["source"], "syslog")
        self.assertEqual(rec_sys["event_type"], "syslog_event")
        self.assertEqual(rec_sys["src_ip"], "192.168.122.104")

        # Đưa vào DB: UFW SYN_PROBE & Nginx SQLi KHÔNG tạo alert; đủ 5 login_failed tạo 1 alert
        raw_rows = [
            {
                "_bkt": "b1",
                "_cd": "2:1",
                "_indextime": "1700000102",
                "_time": "2026-12-16T16:00:02+07:00",
                "host": "ubuntu-target",
                "sourcetype": "ufw_log",
                "_raw": "SYN_PROBE IN=eth0 SRC=192.168.122.104 DPT=22",
            },
            {
                "_bkt": "b1",
                "_cd": "2:2",
                "_indextime": "1700000103",
                "_time": "2026-12-16T16:00:03+07:00",
                "host": "ubuntu-target",
                "sourcetype": "access_combined",
                "_raw": '192.168.122.104 - - [16/Dec/2026:16:00:03 +0700] "GET /search?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 400 120',
            },
        ]
        for idx in range(5):
            raw_rows.append(
                {
                    "_bkt": "b1",
                    "_cd": f"3:{idx}",
                    "_indextime": str(1700000110 + idx),
                    "_time": f"2026-12-16T16:00:{10 + idx:02d}+07:00",
                    "host": "ubuntu-target",
                    "sourcetype": "student_web_app",
                    "_raw": f'2026-12-16T16:00:{10 + idx:02d}+07:00 level=WARN event=login_failed src_ip=192.168.122.104 method=POST path=/login status=401 user=admin detail="Invalid"',
                }
            )
        raw_rows.extend(
            [
                {
                    "_bkt": "b1",
                    "_cd": "1:1",
                    "_indextime": "1700000100",
                    "_time": "2026-12-16T16:00:00+07:00",
                    "host": "ubuntu-target",
                    "sourcetype": "student_db_audit",
                    "_raw": '2026-12-16T16:00:00+07:00 level=INFO op=UPDATE table=students record_id=1 actor=giaovien src_ip=192.168.122.1 before="toan=8.5" after="toan=9.5"',
                },
                {
                    "_bkt": "b1",
                    "_cd": "1:2",
                    "_indextime": "1700000101",
                    "_time": "2026-12-16T16:00:01+07:00",
                    "host": "192.168.122.104",
                    "sourcetype": "syslog",
                    "_raw": "<134>1 2026-12-16T09:00:01Z kali core-router 123 KB1 - run_id=r9 seq=000001",
                },
            ]
        )

        with splunk_bridge._DB_LOCK, closing(splunk_bridge._conn()) as c:
            with c:
                for rr in raw_rows:
                    rec = splunk_bridge._normalize(rr)
                    c.execute(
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
                    splunk_bridge._detect_and_insert(c, rec)

        cli = splunk_bridge.app.test_client()
        stats = cli.get("/api/stats").get_json()
        self.assertEqual(stats["total_alerts"], 1)
        self.assertIn("WEB_BRUTE_FORCE", stats["alerts_by_type"])
        self.assertIn("db_audit", stats["logs_by_source"])
        self.assertIn("syslog", stats["logs_by_source"])

        q_res = cli.get("/api/logs?source=syslog&src_ip=192.168.122.104&q=r9").get_json()
        self.assertEqual(q_res["count"], 1)

        pag_res = cli.get("/api/logs?since_id=2&limit=3").get_json()
        self.assertEqual(pag_res["count"], 3)
        ids = [row["id"] for row in pag_res["logs"]]
        self.assertEqual(ids, sorted(ids))
        self.assertTrue(all(i > 2 for i in ids))


class TestIpCtlCli(unittest.TestCase):
    def test_subcommands_and_backward_compat(self) -> None:
        class _FakeResp:
            def __init__(self, payload: dict, ok: bool = True, code: int = 200) -> None:
                self._payload = payload
                self.ok = ok
                self.status_code = code

            def raise_for_status(self) -> None:
                if not self.ok:
                    raise RuntimeError("http error")

            def json(self) -> dict:
                return self._payload

        with patch.object(ip_ctl.requests, "get") as m_get, patch.object(
            ip_ctl.requests, "post"
        ) as m_post:
            m_get.return_value = _FakeResp({"status": "ok"})
            self.assertEqual(ip_ctl.main(["test"]), 0)
            self.assertEqual(m_get.call_count, 2)

            m_get.return_value = _FakeResp(
                {
                    "status": "ok",
                    "blocked_ips": ["192.168.122.104"],
                    "details": [
                        {
                            "ip": "192.168.122.104",
                            "reason": "WEB_BRUTE_FORCE",
                            "permanent": False,
                            "ttl_remaining": 45,
                        }
                    ],
                }
            )
            self.assertEqual(ip_ctl.main(["list"]), 0)

            m_post.return_value = _FakeResp({"status": "blocked"})
            self.assertEqual(ip_ctl.main(["block", "192.168.122.104", "--ttl", "60"]), 0)

            m_post.return_value = _FakeResp({"status": "unblocked"})
            # Tương thích cú pháp cũ ip_ctl.py <IP>
            self.assertEqual(ip_ctl.main(["192.168.122.104"]), 0)
            self.assertEqual(m_post.call_count, 2)


if __name__ == "__main__":
    unittest.main()
