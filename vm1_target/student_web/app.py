#!/usr/bin/env python3
"""Ứng dụng Web Quản lý Điểm Học sinh (chạy trên VM1 ubuntu-target sau Nginx).
Cung cấp CSDL SQLite (students, users), tài khoản riêng cho từng học sinh,
phân quyền 3 vai trò (student / teacher / admin) và ghi log cấu trúc key-value
phục vụ giám sát Splunk & phản ứng SOAR."""
from __future__ import annotations

import logging
import os
import re
import secrets
import sqlite3
import threading
from datetime import datetime
from functools import wraps
from logging.handlers import RotatingFileHandler
from pathlib import Path

from flask import (
    Flask,
    flash,
    g,
    has_request_context,
    jsonify,
    redirect,
    render_template_string,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

DB_PATH = Path(os.getenv("STUDENT_DB_PATH", "/var/lib/ltkb-web/students.db"))
LOG_PATH = Path(os.getenv("APP_LOG_PATH", "/var/log/student-web/app.log"))
DB_AUDIT_LOG_PATH = Path(os.getenv("DB_AUDIT_LOG_PATH", "/var/log/student-web/db_audit.log"))
APP_LOG_MAX_BYTES = max(1024, int(os.getenv("APP_LOG_MAX_BYTES", str(5 * 1024 * 1024))))
APP_LOG_BACKUP_COUNT = max(1, int(os.getenv("APP_LOG_BACKUP_COUNT", "3")))
WEB_HOST = os.getenv("WEB_HOST", "127.0.0.1")
WEB_PORT = int(os.getenv("WEB_PORT", "5000"))

DEFAULT_STUDENT_PASSWORD = os.getenv("DEFAULT_STUDENT_PASSWORD", "Hs@2026")

_DB_LOCK = threading.Lock()

# Phát hiện mẫu thử SQL Injection phổ biến trong tham số truy vấn
SQLI_PATTERN = re.compile(
    r"(?i)(?:"
    r"union\s+select|"
    r"'\s*(?:or|and)\b|"
    r'"\s*(?:or|and)\b|'
    r"\bor\s+1\s*=\s*1\b|"
    r"\band\s+1\s*=\s*1\b|"
    r"--|/\*|\*/|;|"
    r"\bsleep\s*\(|\bbenchmark\s*\("
    r")"
)

USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")

SEED_STUDENTS = [
    ("Nguyễn Văn An", 8.5, 8.0, 8.8, 8.2, 9.0),
    ("Trần Thị Bình", 9.2, 8.8, 9.5, 9.0, 9.5),
    ("Lê Hoàng Cường", 7.5, 7.0, 7.2, 7.8, 7.5),
    ("Phạm Minh Dũng", 6.8, 6.5, 7.0, 6.9, 6.8),
    ("Hoàng Thị Hà", 9.5, 9.2, 9.8, 9.6, 9.9),
    ("Vũ Đức Hải", 5.5, 5.8, 5.2, 5.4, 5.6),
    ("Đặng Thu Hương", 9.0, 8.8, 9.1, 8.6, 9.0),
    ("Bùi Quang Huy", 7.2, 6.9, 7.0, 7.4, 7.0),
    ("Đỗ Ngọc Khánh", 9.8, 9.5, 9.9, 9.9, 9.9),
    ("Ngô Thị Lan", 6.2, 6.5, 6.0, 6.1, 6.2),
    ("Dương Quốc Long", 4.5, 4.8, 4.2, 4.6, 4.4),
    ("Lý Thảo My", 8.2, 8.5, 8.0, 7.8, 8.0),
    ("Phan Tuấn Nam", 7.8, 7.5, 8.0, 7.9, 7.8),
    ("Tạ Bảo Ngọc", 9.0, 9.1, 9.2, 8.8, 8.9),
    ("Trịnh Gia Phúc", 5.8, 6.0, 5.5, 6.2, 6.0),
]

SEED_STAFF = [
    ("admin", "Admin@2026", "admin"),
    ("giaovien", "Gv@2026", "teacher"),
]

ROLE_LABELS = {
    "student": "Học sinh",
    "teacher": "Giáo viên",
    "admin": "Quản trị viên",
}


def _load_or_create_secret() -> str:
    env_key = os.getenv("WEB_SECRET_KEY", "").strip()
    if env_key:
        return env_key
    secret_file = DB_PATH.parent / ".secret_key"
    try:
        secret_file.parent.mkdir(parents=True, exist_ok=True)
        if secret_file.exists():
            val = secret_file.read_text(encoding="utf-8").strip()
            if val:
                return val
        val = secrets.token_hex(32)
        secret_file.write_text(val, encoding="utf-8")
        try:
            os.chmod(secret_file, 0o600)
        except OSError:
            pass
        return val
    except OSError:
        return secrets.token_hex(32)


app = Flask(__name__)
app.secret_key = _load_or_create_secret()


def _build_rotating_logger(
    name: str, path: Path, max_bytes: int, backup_count: int
) -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    logger.propagate = False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handler: logging.Handler = RotatingFileHandler(
            path, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8"
        )
    except OSError:
        handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    return logger


APP_LOGGER = _build_rotating_logger(
    "student_web", LOG_PATH, APP_LOG_MAX_BYTES, APP_LOG_BACKUP_COUNT
)
DB_AUDIT_LOGGER = _build_rotating_logger(
    "student_db_audit", DB_AUDIT_LOG_PATH, APP_LOG_MAX_BYTES, APP_LOG_BACKUP_COUNT
)


def _client_ip() -> str:
    remote = (request.remote_addr or "0.0.0.0").strip()
    if remote in ("127.0.0.1", "::1"):
        real_ip = (request.headers.get("X-Real-IP") or "").strip()
        if real_ip:
            return real_ip
    return remote


def _clean_token(val: str | None, default: str = "-") -> str:
    if not val:
        return default
    cleaned = re.sub(r"[\s\"'=]+", "_", val.strip())
    return cleaned[:64] if cleaned else default


def _clean_detail(val: str | None) -> str:
    if not val:
        return ""
    return val.replace("\r", " ").replace("\n", " ").replace('"', "'")[:300]


def write_app_log(
    event: str,
    status: int,
    user: str | None = None,
    detail: str = "",
    level: str = "INFO",
) -> None:
    ts = datetime.now().astimezone().isoformat(timespec="seconds")
    ip = _clean_token(_client_ip(), "0.0.0.0")
    method = _clean_token(request.method, "GET")
    path = _clean_token(request.full_path.rstrip("?") if request.query_string else request.path, "/")
    usr = _clean_token(user if user is not None else session.get("user"), "-")
    evt = _clean_token(event, "app_event")
    det = _clean_detail(detail)
    line = (
        f"{ts} level={level} event={evt} src_ip={ip} "
        f'method={method} path={path} status={status} user={usr} detail="{det}"'
    )
    APP_LOGGER.info(line)


def _format_student_snapshot(
    row_or_dict, keys: list[str] | tuple[str, ...] | None = None
) -> str:
    cols = keys or ("name", "toan", "van", "anh", "li", "hoa", "score")
    parts: list[str] = []
    for k in cols:
        val = row_or_dict[k]
        if isinstance(val, str):
            parts.append(f"{k}={val.replace(',', ';').replace(chr(34), chr(39))}")
        else:
            parts.append(f"{k}={val}")
    return ",".join(parts)


def write_db_audit(
    op: str,
    table: str,
    record_id: int | str,
    before: str = "",
    after: str = "",
    detail: str = "",
    level: str = "INFO",
    user: str | None = None,
) -> None:
    """Ghi nhật ký kiểm toán thay đổi dữ liệu và lỗi truy vấn CSDL vào db_audit.log."""
    ts = datetime.now().astimezone().isoformat(timespec="seconds")
    if has_request_context():
        ip = _clean_token(_client_ip(), "0.0.0.0")
        usr = _clean_token(user if user is not None else session.get("user"), "-")
    else:
        ip = "127.0.0.1"
        usr = _clean_token(user, "system")
    lvl = _clean_token(level, "INFO")
    op_tok = _clean_token(op, "EVENT")
    tbl_tok = _clean_token(table, "-")
    rid_tok = _clean_token(str(record_id), "-")
    bef = _clean_detail(before)
    aft = _clean_detail(after)
    det = _clean_detail(detail)
    line = (
        f'{ts} level={lvl} op={op_tok} table={tbl_tok} record_id={rid_tok} '
        f'actor={usr} src_ip={ip} before="{bef}" after="{aft}" detail="{det}"'
    )
    DB_AUDIT_LOGGER.info(line)


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH, timeout=15.0)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(_exc: BaseException | None = None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def _create_student_account(conn: sqlite3.Connection, student_id: int) -> str:
    """Tạo tài khoản riêng cho học sinh (hs01, hs02, ...) nếu chưa tồn tại."""
    existing = conn.execute(
        "SELECT username FROM users WHERE student_id = ?",
        (student_id,),
    ).fetchone()
    if existing:
        return existing[0]

    base = f"hs{student_id:02d}"
    candidate = base
    suffix = 1
    while conn.execute("SELECT 1 FROM users WHERE username = ?", (candidate,)).fetchone():
        candidate = f"{base}_{suffix}"
        suffix += 1

    conn.execute(
        "INSERT INTO users (username, password_hash, role, student_id) VALUES (?, ?, 'student', ?)",
        (candidate, generate_password_hash(DEFAULT_STUDENT_PASSWORD), student_id),
    )
    return candidate


def _ensure_student_accounts(conn: sqlite3.Connection) -> None:
    """Đảm bảo mọi học sinh trong bảng students đều có một tài khoản student riêng."""
    rows = conn.execute("SELECT id FROM students ORDER BY id ASC").fetchall()
    for r in rows:
        _create_student_account(conn, int(r[0]))


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _DB_LOCK:
        conn = sqlite3.connect(DB_PATH, timeout=15.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                """CREATE TABLE IF NOT EXISTS students (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    toan REAL NOT NULL DEFAULT 0,
                    van REAL NOT NULL DEFAULT 0,
                    anh REAL NOT NULL DEFAULT 0,
                    li REAL NOT NULL DEFAULT 0,
                    hoa REAL NOT NULL DEFAULT 0,
                    score REAL NOT NULL DEFAULT 0
                )"""
            )
            st_cols = {row[1] for row in conn.execute("PRAGMA table_info(students)").fetchall()}
            for col in ("toan", "van", "anh", "li", "hoa", "score"):
                if col not in st_cols:
                    conn.execute(f"ALTER TABLE students ADD COLUMN {col} REAL NOT NULL DEFAULT 0")

            conn.execute(
                """CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'student',
                    student_id INTEGER
                )"""
            )
            cols = {row[1] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
            if "role" not in cols:
                conn.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'student'")
            if "student_id" not in cols:
                conn.execute("ALTER TABLE users ADD COLUMN student_id INTEGER")
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_student_id ON users(student_id) WHERE student_id IS NOT NULL"
            )

            cnt_students = conn.execute("SELECT COUNT(*) FROM students").fetchone()[0]
            if cnt_students == 0:
                rows_to_insert = [
                    (name, t, v, a, l, h, round((t + v + a + l + h) / 5.0, 2))
                    for name, t, v, a, l, h in SEED_STUDENTS
                ]
                conn.executemany(
                    "INSERT INTO students (name, toan, van, anh, li, hoa, score) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    rows_to_insert,
                )
            else:
                seed_map = {n: (t, v, a, l, h) for n, t, v, a, l, h in SEED_STUDENTS}
                old_rows = conn.execute(
                    "SELECT id, name, toan, van, anh, li, hoa, score FROM students"
                ).fetchall()
                for rid, rname, t, v, a, l, h, rscore in old_rows:
                    if t == 0 and v == 0 and a == 0 and l == 0 and h == 0 and rscore > 0:
                        if rname in seed_map:
                            nt, nv, na, nl, nh = seed_map[rname]
                        else:
                            nt = nv = na = nl = nh = round(float(rscore), 2)
                        avg_sc = round((nt + nv + na + nl + nh) / 5.0, 2)
                        conn.execute(
                            "UPDATE students SET toan=?, van=?, anh=?, li=?, hoa=?, score=? WHERE id=?",
                            (nt, nv, na, nl, nh, avg_sc, rid),
                        )

            for uname, raw_pw, role in SEED_STAFF:
                row = conn.execute("SELECT id FROM users WHERE username = ?", (uname,)).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO users (username, password_hash, role, student_id) VALUES (?, ?, ?, NULL)",
                        (uname, generate_password_hash(raw_pw), role),
                    )
                else:
                    conn.execute(
                        "UPDATE users SET role = ?, student_id = NULL WHERE id = ?",
                        (role, row[0]),
                    )

            _ensure_student_accounts(conn)
            conn.commit()
        finally:
            conn.close()


def _current_user_record() -> dict | None:
    uname = session.get("user")
    if not uname:
        return None
    row = get_db().execute(
        "SELECT id, username, role, student_id FROM users WHERE username = ?",
        (uname,),
    ).fetchone()
    if row is None:
        session.clear()
        return None
    session["role"] = row["role"]
    session["student_id"] = row["student_id"]
    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "student_id": row["student_id"],
        "role_label": ROLE_LABELS.get(row["role"], row["role"]),
    }


def _forbidden_response(usr: dict, detail: str, is_api: bool = False):
    write_app_log("forbidden_access", 403, user=usr["username"], detail=detail, level="WARN")
    if is_api or request.path.startswith("/api/") or request.method != "GET":
        return jsonify({"status": "forbidden", "detail": "Bạn không có quyền thực hiện thao tác này"}), 403
    return (
        render_template_string(
            FORBIDDEN_HTML,
            current_user=usr,
            detail=detail,
        ),
        403,
    )


def _require_roles(*roles: str, is_api: bool = False):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            usr = _current_user_record()
            want_json = is_api or request.path.startswith("/api/") or request.method != "GET"
            if usr is None:
                status = 401 if want_json else 302
                write_app_log(
                    "unauthorized_access",
                    status,
                    user="-",
                    detail=f"Unauthenticated {request.method} {request.path}",
                    level="WARN",
                )
                if want_json:
                    return jsonify({"status": "unauthorized", "detail": "Authentication required"}), 401
                flash("Vui lòng đăng nhập để truy cập chức năng này.", "error")
                return redirect(url_for("login"))
            if roles and usr["role"] not in roles:
                return _forbidden_response(
                    usr,
                    detail=f"required={','.join(roles)} actual={usr['role']}",
                    is_api=want_json,
                )
            g.current_user = usr
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def _grade_info(score: float) -> tuple[str, str]:
    if score >= 8.5:
        return "Giỏi", "badge-good"
    if score >= 7.0:
        return "Khá", "badge-mid"
    if score >= 5.0:
        return "Trung bình", "badge-avg"
    return "Yếu", "badge-low"


def _is_sqli(text: str | None) -> bool:
    if not text:
        return False
    return bool(SQLI_PATTERN.search(text))


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _parse_subject_val(val) -> tuple[float | None, str]:
    """Chuyển giá trị cột môn học sang (float_hoac_None, chuoi_hien_thi).
    Hỗ trợ an toàn khi SQLi UNION SELECT trả về chuỗi văn bản (vd: password_hash, role)."""
    if val is None:
        return None, "-"
    if isinstance(val, bool):
        return float(val), str(val)
    if isinstance(val, (int, float)):
        num = round(float(val), 2)
        return num, f"{num:.2f}"
    text = str(val)
    try:
        num = round(float(text), 2)
        return num, f"{num:.2f}"
    except ValueError:
        return None, text


def _format_student_row(r: sqlite3.Row) -> dict:
    subjects = {}
    nums: list[float] = []
    for col in ("toan", "van", "anh", "li", "hoa"):
        num, disp = _parse_subject_val(r[col])
        subjects[col] = num if num is not None else disp
        subjects[f"{col}_fmt"] = disp
        if num is not None:
            nums.append(num)

    if len(nums) == 5:
        sc: float | str = round(sum(nums) / 5.0, 2)
        score_fmt = f"{sc:.2f}"
        label, css = _grade_info(sc)
    else:
        sc = "-"
        score_fmt = "-"
        label, css = "Dữ liệu raw", "badge-avg"

    item = {
        "id": r["id"],
        "name": r["name"],
        **subjects,
        "score": sc,
        "score_fmt": score_fmt,
        "grade": label,
        "badge": css,
    }
    if "student_username" in r.keys():
        item["username"] = r["student_username"] or "-"
    return item


def _query_students_vulnerable(own_id: int, raw_id: str, raw_q: str) -> tuple[list[dict], str | None]:
    """Truy vấn cố tình dễ bị SQL Injection (dành cho kịch bản KB2 trong vai học sinh)."""
    db = get_db()
    if raw_id:
        sql = f"SELECT id, name, toan, van, anh, li, hoa FROM students WHERE (id = {own_id}) AND id = '{raw_id}'"
    elif raw_q:
        sql = f"SELECT id, name, toan, van, anh, li, hoa FROM students WHERE (id = {own_id}) AND name LIKE '%{raw_q}%'"
    else:
        rows = db.execute(
            "SELECT id, name, toan, van, anh, li, hoa FROM students WHERE id = ?",
            (own_id,),
        ).fetchall()
        return [_format_student_row(r) for r in rows], None

    try:
        rows = db.execute(sql).fetchall()
        return [_format_student_row(r) for r in rows], None
    except sqlite3.Error as exc:
        write_db_audit("QUERY_ERROR", "students", "-", detail=str(exc), level="ERROR")
        return [], f"Lỗi SQLite: {exc}"


def _query_students(raw_id: str, raw_q: str, only_student_id: int | None = None) -> tuple[list[dict], str | None]:
    """Trả về (danh_sach_hoc_sinh, thong_bao_loi_sqli)."""
    if only_student_id is not None:
        return _query_students_vulnerable(only_student_id, raw_id, raw_q)

    if _is_sqli(raw_id) or _is_sqli(raw_q):
        payload = raw_id or raw_q
        return [], f"Phát hiện chuỗi nghi vấn SQL Injection: {payload[:120]}"

    db = get_db()
    base_select = (
        "SELECT s.id, s.name, s.toan, s.van, s.anh, s.li, s.hoa, u.username AS student_username "
        "FROM students s LEFT JOIN users u ON u.student_id = s.id"
    )
    rows: list[sqlite3.Row] = []

    if raw_id:
        try:
            sid = int(raw_id)
            rows = db.execute(
                f"{base_select} WHERE s.id = ? ORDER BY s.id ASC",
                (sid,),
            ).fetchall()
        except ValueError:
            rows = []
    elif raw_q:
        like_term = f"%{_escape_like(raw_q)}%"
        if raw_q.isdigit():
            rows = db.execute(
                f"{base_select} WHERE s.id = ? OR s.name LIKE ? ESCAPE '\\' ORDER BY s.id ASC",
                (int(raw_q), like_term),
            ).fetchall()
        else:
            rows = db.execute(
                f"{base_select} WHERE s.name LIKE ? ESCAPE '\\' ORDER BY s.id ASC",
                (like_term,),
            ).fetchall()
    else:
        rows = db.execute(f"{base_select} ORDER BY s.id ASC").fetchall()

    return [_format_student_row(r) for r in rows], None


def _compute_stats() -> dict:
    db = get_db()
    row = db.execute(
        "SELECT COUNT(*) AS total, AVG((toan + van + anh + li + hoa) / 5.0) AS avg_score, "
        "MAX((toan + van + anh + li + hoa) / 5.0) AS max_score, "
        "MIN((toan + van + anh + li + hoa) / 5.0) AS min_score FROM students"
    ).fetchone()
    return {
        "total": row["total"] or 0,
        "avg_score": round(float(row["avg_score"]), 2) if row["avg_score"] is not None else 0.0,
        "max_score": round(float(row["max_score"]), 2) if row["max_score"] is not None else 0.0,
        "min_score": round(float(row["min_score"]), 2) if row["min_score"] is not None else 0.0,
    }


BASE_CSS = """
<style>
  :root {
    --bg: #f1f5f9; --surface: #ffffff; --ink: #0f172a; --muted: #64748b;
    --border: #e2e8f0; --primary: #2563eb; --primary-hover: #1d4ed8;
    --danger: #dc2626; --success: #16a34a; --warn: #d97706;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    background: var(--bg); color: var(--ink); line-height: 1.5;
  }
  header.topbar {
    background: #0f172a; color: #f8fafc; padding: 0.9rem 1.5rem;
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 1rem;
    box-shadow: 0 2px 8px rgba(15, 23, 42, 0.15);
  }
  .brand { font-weight: 700; font-size: 1.1rem; color: #fff; text-decoration: none; }
  .brand span { color: #38bdf8; }
  nav.nav-links { display: flex; align-items: center; gap: 0.75rem; flex-wrap: wrap; }
  nav.nav-links a {
    color: #cbd5e1; text-decoration: none; font-size: 0.94rem; padding: 0.35rem 0.7rem;
    border-radius: 6px; transition: background 0.15s, color 0.15s;
  }
  nav.nav-links a:hover { background: rgba(255,255,255,0.1); color: #fff; }
  nav.nav-links a.btn-nav { background: var(--primary); color: #fff; font-weight: 600; }
  .role-pill {
    display: inline-block; padding: 0.2rem 0.55rem; border-radius: 999px;
    font-size: 0.78rem; font-weight: 600; background: #1e293b; color: #38bdf8;
    border: 1px solid #334155;
  }
  .container { max-width: 1120px; margin: 1.5rem auto; padding: 0 1rem; }
  .stats-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 1rem; margin-bottom: 1.25rem;
  }
  .stat-card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 1rem 1.2rem; box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
  }
  .stat-label { font-size: 0.85rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.03em; }
  .stat-value { font-size: 1.75rem; font-weight: 700; margin-top: 0.2rem; color: #0f172a; }
  .card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 1.25rem; margin-bottom: 1.25rem; box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
  }
  .card h2, .card h3 { margin-top: 0; font-size: 1.15rem; }
  .search-form { display: flex; flex-wrap: wrap; gap: 0.6rem; align-items: center; }
  input[type="text"], input[type="password"], input[type="number"], select {
    padding: 0.55rem 0.75rem; border: 1px solid #cbd5e1; border-radius: 7px;
    font-size: 0.95rem; background: #fff; color: var(--ink);
  }
  input:focus, select:focus {
    outline: 2px solid rgba(37, 99, 235, 0.25); border-color: var(--primary);
  }
  .btn {
    display: inline-block; padding: 0.55rem 1rem; border-radius: 7px; border: none;
    font-size: 0.92rem; font-weight: 600; cursor: pointer; text-decoration: none;
    background: var(--primary); color: #fff;
  }
  .btn:hover { background: var(--primary-hover); }
  .btn-secondary { background: #475569; color: #fff; }
  .btn-secondary:hover { background: #334155; }
  .btn-danger { background: var(--danger); color: #fff; padding: 0.4rem 0.75rem; font-size: 0.85rem; }
  .btn-danger:hover { background: #b91c1c; }
  .btn-sm { padding: 0.4rem 0.75rem; font-size: 0.85rem; }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 0.95rem; }
  th, td { text-align: left; padding: 0.7rem 0.8rem; border-bottom: 1px solid var(--border); }
  th { background: #f8fafc; font-weight: 600; color: #334155; }
  tr:hover td { background: #f8fafc; }
  .badge {
    display: inline-block; padding: 0.2rem 0.6rem; border-radius: 999px;
    font-size: 0.8rem; font-weight: 600;
  }
  .badge-good { background: #dcfce7; color: #166534; }
  .badge-mid { background: #dbeafe; color: #1e40af; }
  .badge-avg { background: #fef3c7; color: #92400e; }
  .badge-low { background: #fee2e2; color: #991b1b; }
  .badge-admin { background: #fee2e2; color: #991b1b; }
  .badge-teacher { background: #dbeafe; color: #1e40af; }
  .badge-student { background: #dcfce7; color: #166534; }
  .alert {
    padding: 0.8rem 1rem; border-radius: 8px; margin-bottom: 1rem; font-weight: 500;
    border: 1px solid transparent;
  }
  .alert-error { background: #fef2f2; color: #991b1b; border-color: #fecaca; }
  .alert-success { background: #f0fdf4; color: #166534; border-color: #bbf7d0; }
  .inline-form { display: flex; gap: 0.4rem; align-items: center; flex-wrap: wrap; }
  .muted { color: var(--muted); font-size: 0.9rem; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 1.25rem; }
  code { background: #e2e8f0; padding: 0.12rem 0.35rem; border-radius: 4px; font-size: 0.88em; }
  footer { text-align: center; color: var(--muted); font-size: 0.85rem; padding: 1.5rem 1rem; }
</style>
"""

NAV_HEADER = """
  <header class="topbar">
    <a class="brand" href="/">🎓 Quản lý <span>Điểm Học sinh</span></a>
    <nav class="nav-links">
      {% if current_user %}
        <span class="role-pill">{{ current_user.username }} ({{ current_user.role_label }})</span>
        {% if current_user.role == 'student' %}
          <a href="/">Tra cứu điểm</a>
        {% else %}
          <a href="/">Bảng điểm</a>
          <a href="/api/students">API JSON</a>
          <a href="/admin" class="btn-nav">Quản lý điểm</a>
          {% if current_user.role == 'admin' %}
            <a href="/admin/users">Quản lý tài khoản</a>
          {% endif %}
        {% endif %}
        <a href="/logout">Đăng xuất</a>
      {% else %}
        <a href="/login" class="btn-nav">Đăng nhập</a>
      {% endif %}
    </nav>
  </header>
"""

PORTAL_HTML = """<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Cổng Thông tin Điểm Học sinh</title>
  """ + BASE_CSS + """
</head>
<body>
""" + NAV_HEADER + """
  <main class="container" style="max-width:480px; margin-top:2.5rem;">
    {% with msgs = get_flashed_messages(with_categories=true) %}
      {% for cat, m in msgs %}
        <div class="alert alert-{{ 'error' if cat == 'error' else 'success' }}">{{ m }}</div>
      {% endfor %}
    {% endwith %}

    {% if sqli_error %}
      <div class="alert alert-error">
        <strong>Cảnh báo bảo mật (400):</strong> Yêu cầu chứa mẫu truy vấn không hợp lệ và đã bị chặn.
      </div>
    {% endif %}

    <section class="card">
      <h2>Đăng nhập Hệ thống</h2>
      <p class="muted">Vui lòng đăng nhập bằng tài khoản được cấp để xem điểm hoặc quản lý dữ liệu học sinh.</p>
      <form method="post" action="/login">
        <div style="margin-bottom:0.9rem;">
          <label for="username" style="display:block; font-weight:600; margin-bottom:0.3rem;">Tên đăng nhập</label>
          <input id="username" type="text" name="username" required style="width:100%;" placeholder="hs01, giaovien hoặc admin">
        </div>
        <div style="margin-bottom:1.1rem;">
          <label for="password" style="display:block; font-weight:600; margin-bottom:0.3rem;">Mật khẩu</label>
          <input id="password" type="password" name="password" required style="width:100%;" placeholder="Nhập mật khẩu">
        </div>
        <button class="btn" type="submit" style="width:100%;">Đăng nhập</button>
      </form>
    </section>
  </main>
  <footer>Hệ thống Quản lý Điểm Học sinh &middot; Ubuntu Target &middot; Giám sát bởi Splunk &amp; SOAR</footer>
</body>
</html>
"""

STUDENT_SELF_HTML = """<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Tra cứu Bảng điểm Cá nhân - Học sinh</title>
  """ + BASE_CSS + """
</head>
<body>
""" + NAV_HEADER + """
  <main class="container" style="max-width:960px;">
    {% with msgs = get_flashed_messages(with_categories=true) %}
      {% for cat, m in msgs %}
        <div class="alert alert-{{ 'error' if cat == 'error' else 'success' }}">{{ m }}</div>
      {% endfor %}
    {% endwith %}

    <section class="card">
      <h2>Hồ sơ Học sinh</h2>
      <p class="muted">Bạn đang đăng nhập với quyền <strong>Học sinh</strong> — hãy sử dụng khung tra cứu bên dưới để xem bảng điểm cá nhân của bạn.</p>
      {% if student %}
        <div class="stats-grid" style="margin-top:1rem; margin-bottom:0;">
          <div class="stat-card">
            <div class="stat-label">Mã học sinh</div>
            <div class="stat-value">#{{ student.id }}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">Họ và tên</div>
            <div class="stat-value" style="font-size:1.25rem; margin-top:0.45rem;">{{ student.name }}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">Tài khoản</div>
            <div class="stat-value" style="font-size:1.25rem; margin-top:0.45rem;"><code>{{ current_user.username }}</code></div>
          </div>
        </div>
      {% else %}
        <div class="alert alert-error">Tài khoản chưa được liên kết với hồ sơ học sinh nào. Vui lòng liên hệ quản trị viên.</div>
      {% endif %}
    </section>

    <section class="card">
      <h2>Tra cứu Bảng điểm Cá nhân</h2>
      <p class="muted" style="margin-top:0;">Nhập Mã học sinh của bạn để xem chi tiết bảng điểm 5 môn và xếp loại học lực.</p>
      <form class="search-form" method="get" action="/search">
        <input type="text" name="id" value="{{ search_query }}" placeholder="Nhập Mã HS (vd: {{ student.id if student else 1 }})..." style="flex:1; min-width:220px;">
        <button class="btn" type="submit">Tra cứu</button>
        {% if student %}
          <a class="btn btn-secondary" href="/search?id={{ student.id }}">Xem điểm của tôi (#{{ student.id }})</a>
        {% endif %}
        {% if search_active %}
          <a class="btn btn-secondary" href="/">Đóng kết quả</a>
        {% endif %}
      </form>

      {% if sql_error %}
        <div class="alert alert-error" style="margin-top:1rem; margin-bottom:0;">{{ sql_error }}</div>
      {% endif %}

      {% if search_active %}
        <div class="table-wrap" style="margin-top:1rem;">
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Họ và tên</th>
                <th>Toán</th>
                <th>Văn</th>
                <th>Anh</th>
                <th>Lí</th>
                <th>Hóa</th>
                <th>ĐTB</th>
                <th>Xếp loại</th>
              </tr>
            </thead>
            <tbody>
              {% for s in search_results %}
                <tr>
                  <td><strong>#{{ s.id }}</strong></td>
                  <td style="word-break:break-all;">{{ s.name }}</td>
                  <td style="word-break:break-all;">{{ s.toan_fmt }}</td>
                  <td style="word-break:break-all;">{{ s.van_fmt }}</td>
                  <td style="word-break:break-all;">{{ s.anh_fmt }}</td>
                  <td style="word-break:break-all;">{{ s.li_fmt }}</td>
                  <td style="word-break:break-all;">{{ s.hoa_fmt }}</td>
                  <td><strong>{{ s.score_fmt }}</strong></td>
                  <td><span class="badge {{ s.badge }}">{{ s.grade }}</span></td>
                </tr>
              {% else %}
                <tr>
                  <td colspan="9" class="muted" style="text-align:center; padding:1rem;">
                    Không tìm thấy bản ghi nào phù hợp.
                  </td>
                </tr>
              {% endfor %}
            </tbody>
          </table>
        </div>
      {% endif %}
    </section>
  </main>
  <footer>Hệ thống Quản lý Điểm Học sinh &middot; Ubuntu Target &middot; Giám sát bởi Splunk &amp; SOAR</footer>
</body>
</html>
"""

STAFF_INDEX_HTML = """<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Bảng điểm Toàn trường - Quản lý Điểm Học sinh</title>
  """ + BASE_CSS + """
</head>
<body>
""" + NAV_HEADER + """
  <main class="container">
    {% with msgs = get_flashed_messages(with_categories=true) %}
      {% for cat, m in msgs %}
        <div class="alert alert-{{ 'error' if cat == 'error' else 'success' }}">{{ m }}</div>
      {% endfor %}
    {% endwith %}

    {% if sqli_error %}
      <div class="alert alert-error">
        <strong>Cảnh báo bảo mật (400):</strong> Yêu cầu chứa mẫu truy vấn không hợp lệ và đã bị chặn.
      </div>
    {% endif %}

    <section class="stats-grid">
      <div class="stat-card">
        <div class="stat-label">Tổng số học sinh</div>
        <div class="stat-value">{{ stats.total }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Điểm trung bình</div>
        <div class="stat-value">{{ "%.2f"|format(stats.avg_score) }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Điểm cao nhất</div>
        <div class="stat-value">{{ "%.2f"|format(stats.max_score) }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Điểm thấp nhất</div>
        <div class="stat-value">{{ "%.2f"|format(stats.min_score) }}</div>
      </div>
    </section>

    <section class="card">
      <h2>Tra cứu học sinh</h2>
      <form class="search-form" method="get" action="/search">
        <input type="text" name="q" value="{{ query }}" placeholder="Nhập ID hoặc họ tên học sinh..." style="flex:1; min-width:220px;">
        <button class="btn" type="submit">Tìm kiếm</button>
        {% if query or id_filter %}
          <a class="btn btn-secondary" href="/">Xem tất cả</a>
        {% endif %}
      </form>
    </section>

    <section class="card">
      <h2>Bảng điểm học sinh ({{ students|length }} kết quả)</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width:60px;">ID</th>
              <th>Họ và tên</th>
              <th style="width:95px;">Tài khoản</th>
              <th style="width:70px;">Toán</th>
              <th style="width:70px;">Văn</th>
              <th style="width:70px;">Anh</th>
              <th style="width:70px;">Lí</th>
              <th style="width:70px;">Hóa</th>
              <th style="width:75px;">ĐTB</th>
              <th style="width:120px;">Xếp loại</th>
            </tr>
          </thead>
          <tbody>
            {% for s in students %}
              <tr>
                <td><strong>#{{ s.id }}</strong></td>
                <td>{{ s.name }}</td>
                <td><code>{{ s.username }}</code></td>
                <td>{{ s.toan_fmt }}</td>
                <td>{{ s.van_fmt }}</td>
                <td>{{ s.anh_fmt }}</td>
                <td>{{ s.li_fmt }}</td>
                <td>{{ s.hoa_fmt }}</td>
                <td><strong>{{ s.score_fmt }}</strong></td>
                <td><span class="badge {{ s.badge }}">{{ s.grade }}</span></td>
              </tr>
            {% else %}
              <tr>
                <td colspan="10" class="muted" style="text-align:center; padding:1.5rem;">
                  Không tìm thấy học sinh nào phù hợp.
                </td>
              </tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
    </section>
  </main>

  <footer>Hệ thống Quản lý Điểm Học sinh &middot; Ubuntu Target &middot; Giám sát bởi Splunk &amp; SOAR</footer>
</body>
</html>
"""

LOGIN_HTML = """<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Đăng nhập - Quản lý Điểm Học sinh</title>
  """ + BASE_CSS + """
</head>
<body>
""" + NAV_HEADER + """
  <main class="container" style="max-width:460px; margin-top:3rem;">
    <section class="card">
      <h2>Đăng nhập Hệ thống</h2>
      {% if error %}
        <div class="alert alert-error">{{ error }}</div>
      {% endif %}
      {% with msgs = get_flashed_messages(with_categories=true) %}
        {% for cat, m in msgs %}
          <div class="alert alert-{{ 'error' if cat == 'error' else 'success' }}">{{ m }}</div>
        {% endfor %}
      {% endwith %}
      <form method="post" action="/login">
        <div style="margin-bottom:0.9rem;">
          <label for="username" style="display:block; font-weight:600; margin-bottom:0.3rem;">Tên đăng nhập</label>
          <input id="username" type="text" name="username" value="{{ username }}" required style="width:100%;" placeholder="hs01, giaovien hoặc admin">
        </div>
        <div style="margin-bottom:1.1rem;">
          <label for="password" style="display:block; font-weight:600; margin-bottom:0.3rem;">Mật khẩu</label>
          <input id="password" type="password" name="password" required style="width:100%;" placeholder="Nhập mật khẩu">
        </div>
        <button class="btn" type="submit" style="width:100%;">Đăng nhập</button>
      </form>
      <p class="muted" style="margin-top:1rem; margin-bottom:0;">
        Mọi lần đăng nhập được ghi nhật ký bảo mật để Splunk giám sát.
      </p>
    </section>
  </main>
</body>
</html>
"""

ADMIN_HTML = """<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Quản lý Điểm Học sinh</title>
  """ + BASE_CSS + """
</head>
<body>
""" + NAV_HEADER + """
  <main class="container">
    {% with msgs = get_flashed_messages(with_categories=true) %}
      {% for cat, m in msgs %}
        <div class="alert alert-{{ 'error' if cat == 'error' else 'success' }}">{{ m }}</div>
      {% endfor %}
    {% endwith %}

    <section class="card">
      <h2>Thêm học sinh mới</h2>
      <p class="muted" style="margin-top:0;">Hệ thống tự động tạo tài khoản đăng nhập riêng cho học sinh mới với mật khẩu mặc định <code>{{ default_pw }}</code>.</p>
      <form class="inline-form" method="post" action="/admin/students">
        <input type="text" name="name" placeholder="Họ và tên học sinh" required style="flex:1; min-width:200px;">
        <input type="number" name="toan" step="0.01" min="0" max="10" placeholder="Toán" required style="width:85px;">
        <input type="number" name="van" step="0.01" min="0" max="10" placeholder="Văn" required style="width:85px;">
        <input type="number" name="anh" step="0.01" min="0" max="10" placeholder="Anh" required style="width:85px;">
        <input type="number" name="li" step="0.01" min="0" max="10" placeholder="Lí" required style="width:85px;">
        <input type="number" name="hoa" step="0.01" min="0" max="10" placeholder="Hóa" required style="width:85px;">
        <button class="btn" type="submit">+ Thêm học sinh</button>
      </form>
    </section>

    <section class="card">
      <h2>Quản lý danh sách học sinh ({{ students|length }})</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width:55px;">ID</th>
              <th style="width:90px;">Tài khoản</th>
              <th>Họ và tên &amp; Điểm 5 môn (Toán / Văn / Anh / Lí / Hóa)</th>
              <th style="width:70px;">ĐTB</th>
              <th style="width:110px;">Xếp loại</th>
              <th style="width:80px;">Xóa</th>
            </tr>
          </thead>
          <tbody>
            {% for s in students %}
              <tr>
                <td><strong>#{{ s.id }}</strong></td>
                <td><code>{{ s.username }}</code></td>
                <td>
                  <form class="inline-form" method="post" action="/admin/students/{{ s.id }}/edit">
                    <input type="text" name="name" value="{{ s.name }}" required style="flex:1; min-width:150px;">
                    <input type="number" name="toan" step="0.01" min="0" max="10" value="{{ s.toan_fmt }}" title="Toán" required style="width:72px;">
                    <input type="number" name="van" step="0.01" min="0" max="10" value="{{ s.van_fmt }}" title="Văn" required style="width:72px;">
                    <input type="number" name="anh" step="0.01" min="0" max="10" value="{{ s.anh_fmt }}" title="Anh" required style="width:72px;">
                    <input type="number" name="li" step="0.01" min="0" max="10" value="{{ s.li_fmt }}" title="Lí" required style="width:72px;">
                    <input type="number" name="hoa" step="0.01" min="0" max="10" value="{{ s.hoa_fmt }}" title="Hóa" required style="width:72px;">
                    <button class="btn btn-sm" type="submit">Lưu</button>
                  </form>
                </td>
                <td><strong>{{ s.score_fmt }}</strong></td>
                <td><span class="badge {{ s.badge }}">{{ s.grade }}</span></td>
                <td>
                  <form method="post" action="/admin/students/{{ s.id }}/delete" onsubmit="return confirm('Xác nhận xóa học sinh #{{ s.id }} và tài khoản gắn kèm?');">
                    <button class="btn btn-danger" type="submit">Xóa</button>
                  </form>
                </td>
              </tr>
            {% else %}
              <tr><td colspan="6" class="muted">Chưa có học sinh nào trong CSDL.</td></tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
    </section>
  </main>
</body>
</html>
"""

ADMIN_USERS_HTML = """<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Quản lý Tài khoản - Quản trị viên</title>
  """ + BASE_CSS + """
</head>
<body>
""" + NAV_HEADER + """
  <main class="container">
    {% with msgs = get_flashed_messages(with_categories=true) %}
      {% for cat, m in msgs %}
        <div class="alert alert-{{ 'error' if cat == 'error' else 'success' }}">{{ m }}</div>
      {% endfor %}
    {% endwith %}

    <section class="card">
      <h2>Tạo tài khoản Hệ thống (Mọi vai trò)</h2>
      <p class="muted" style="margin-top:0;">Quản trị viên có toàn quyền tạo mới, đổi vai trò, đặt lại mật khẩu và xóa tài khoản.</p>
      <form class="inline-form" method="post" action="/admin/users">
        <input type="text" name="username" placeholder="Tên đăng nhập (vd: gv_toan)" required style="min-width:190px;">
        <input type="password" name="password" placeholder="Mật khẩu (>= 6 ký tự)" required style="min-width:190px;">
        <select name="role">
          <option value="teacher">Giáo viên (teacher)</option>
          <option value="admin">Quản trị viên (admin)</option>
          <option value="student">Học sinh (student)</option>
        </select>
        <button class="btn" type="submit">+ Tạo tài khoản</button>
      </form>
    </section>

    <section class="card">
      <h2>Danh sách Tài khoản Hệ thống ({{ users|length }})</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width:65px;">ID</th>
              <th>Tên đăng nhập</th>
              <th style="width:140px;">Vai trò</th>
              <th>Liên kết học sinh</th>
              <th>Đặt lại mật khẩu</th>
              <th style="width:95px;">Xóa</th>
            </tr>
          </thead>
          <tbody>
            {% for u in users %}
              <tr>
                <td><strong>#{{ u.id }}</strong></td>
                <td><code>{{ u.username }}</code></td>
                <td>
                  {% if u.id != current_user.id %}
                    <form class="inline-form" method="post" action="/admin/users/{{ u.id }}/role">
                      <select name="role">
                        <option value="student" {{ 'selected' if u.role == 'student' else '' }}>Học sinh</option>
                        <option value="teacher" {{ 'selected' if u.role == 'teacher' else '' }}>Giáo viên</option>
                        <option value="admin" {{ 'selected' if u.role == 'admin' else '' }}>Quản trị viên</option>
                      </select>
                      <button class="btn btn-sm" type="submit">Đổi</button>
                    </form>
                  {% else %}
                    <span class="badge badge-{{ u.role }}">{{ u.role_label }}</span>
                  {% endif %}
                </td>
                <td>
                  {% if u.student_id %}
                    #{{ u.student_id }} — {{ u.student_name or 'Đã xóa' }}
                  {% else %}
                    <span class="muted">Không gắn học sinh</span>
                  {% endif %}
                </td>
                <td>
                  <form class="inline-form" method="post" action="/admin/users/{{ u.id }}/reset-password">
                    <input type="password" name="password" placeholder="Mật khẩu mới" required style="width:150px;">
                    <button class="btn btn-sm" type="submit">Đặt lại</button>
                  </form>
                </td>
                <td>
                  {% if u.id != current_user.id %}
                    <form method="post" action="/admin/users/{{ u.id }}/delete" onsubmit="return confirm('Xác nhận xóa tài khoản {{ u.username }}?');">
                      <button class="btn btn-danger" type="submit">Xóa</button>
                    </form>
                  {% else %}
                    <span class="muted">Đang dùng</span>
                  {% endif %}
                </td>
              </tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
    </section>
  </main>
</body>
</html>
"""

FORBIDDEN_HTML = """<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>403 - Không có quyền truy cập</title>
  """ + BASE_CSS + """
</head>
<body>
""" + NAV_HEADER + """
  <main class="container" style="max-width:580px; margin-top:3rem;">
    <section class="card" style="text-align:center;">
      <h2 style="font-size:2rem; color:var(--danger); margin-bottom:0.4rem;">403 Forbidden</h2>
      <p>Tài khoản <strong>{{ current_user.username }}</strong> ({{ current_user.role_label }}) không có quyền thực hiện yêu cầu này.</p>
      <p class="muted">{{ detail }}</p>
      <a class="btn" href="/">Quay về trang chính</a>
    </section>
  </main>
</body>
</html>
"""

NOT_FOUND_HTML = """<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>404 - Không tìm thấy trang</title>
  """ + BASE_CSS + """
</head>
<body>
  <header class="topbar">
    <a class="brand" href="/">🎓 Quản lý <span>Điểm Học sinh</span></a>
  </header>
  <main class="container" style="max-width:560px; margin-top:3rem;">
    <section class="card" style="text-align:center;">
      <h2 style="font-size:2rem; color:var(--danger); margin-bottom:0.4rem;">404</h2>
      <p>Đường dẫn <code>{{ path }}</code> không tồn tại trên hệ thống.</p>
      <a class="btn" href="/">Quay về trang chủ</a>
    </section>
  </main>
</body>
</html>
"""


def _is_plain_id_mismatch(raw_id: str, raw_q: str, own_id: int) -> bool:
    return (raw_id.isdigit() and int(raw_id) != own_id) or (raw_q.isdigit() and int(raw_q) != own_id)


def _render_home_or_search(is_search_endpoint: bool = False):
    raw_id = (request.args.get("id") or "").strip()
    raw_q = (request.args.get("q") or "").strip()
    usr = _current_user_record()

    if usr is None:
        if _is_sqli(raw_id) or _is_sqli(raw_q):
            payload = raw_id or raw_q
            sqli_err = f"Phát hiện chuỗi nghi vấn SQL Injection: {payload[:120]}"
            write_app_log("sqli_attempt", 400, detail=sqli_err, level="WARN")
            return (
                render_template_string(
                    PORTAL_HTML,
                    sqli_error=sqli_err,
                    current_user=None,
                ),
                400,
            )
        if is_search_endpoint:
            write_app_log("unauthorized_access", 302, user="-", detail="Unauthenticated GET /search", level="WARN")
            flash("Vui lòng đăng nhập để tra cứu điểm học sinh.", "error")
            return redirect(url_for("login"))
        return render_template_string(PORTAL_HTML, sqli_error=None, current_user=None)

    if usr["role"] == "student":
        own_id = usr["student_id"]
        if own_id is None:
            return render_template_string(
                STUDENT_SELF_HTML,
                student=None,
                search_results=[],
                search_query="",
                search_active=False,
                sql_error=None,
                current_user=usr,
            )
        if _is_plain_id_mismatch(raw_id, raw_q, own_id):
            return _forbidden_response(
                usr,
                detail=f"student_id_mismatch requested={raw_id or raw_q} own={own_id}",
                is_api=False,
            )
        if _is_sqli(raw_id) or _is_sqli(raw_q):
            payload = raw_id or raw_q
            write_app_log(
                "sqli_attempt",
                200,
                user=usr["username"],
                detail=f"SQLi executed payload={payload[:120]}",
                level="WARN",
            )
        own_items, _ = _query_students("", "", only_student_id=own_id)
        search_active = bool(is_search_endpoint or raw_id or raw_q)
        search_results, sql_err = _query_students(raw_id, raw_q, only_student_id=own_id) if search_active else ([], None)
        return render_template_string(
            STUDENT_SELF_HTML,
            student=own_items[0] if own_items else None,
            search_results=search_results,
            search_query=raw_id or raw_q,
            search_active=search_active,
            sql_error=sql_err,
            current_user=usr,
        )

    if _is_sqli(raw_id) or _is_sqli(raw_q):
        payload = raw_id or raw_q
        sqli_err = f"Phát hiện chuỗi nghi vấn SQL Injection: {payload[:120]}"
        write_app_log("sqli_attempt", 400, detail=sqli_err, level="WARN")
        return (
            render_template_string(
                STAFF_INDEX_HTML,
                students=[],
                stats=_compute_stats(),
                query=raw_q or raw_id,
                id_filter=raw_id,
                sqli_error=sqli_err,
                current_user=usr,
            ),
            400,
        )

    students, _ = _query_students(raw_id, raw_q)
    stats = _compute_stats()
    if is_search_endpoint or raw_id or raw_q:
        write_app_log("student_search", 200, user=usr["username"], detail=f"q={raw_q or raw_id} hits={len(students)}")
    return render_template_string(
        STAFF_INDEX_HTML,
        students=students,
        stats=stats,
        query=raw_q or raw_id,
        id_filter=raw_id,
        sqli_error=None,
        current_user=usr,
    )


@app.get("/")
def index():
    return _render_home_or_search(is_search_endpoint=False)


@app.get("/search")
def search_students():
    return _render_home_or_search(is_search_endpoint=True)


@app.get("/api/students")
def api_list_students():
    raw_id = (request.args.get("id") or "").strip()
    raw_q = (request.args.get("q") or "").strip()
    usr = _current_user_record()
    if usr is None:
        if _is_sqli(raw_id) or _is_sqli(raw_q):
            payload = raw_id or raw_q
            write_app_log("sqli_attempt", 400, detail=f"Phát hiện chuỗi nghi vấn SQL Injection: {payload[:120]}", level="WARN")
            return jsonify({"status": "error", "detail": "Invalid query parameter"}), 400
        write_app_log("unauthorized_access", 401, user="-", detail="Unauthenticated GET /api/students", level="WARN")
        return jsonify({"status": "unauthorized", "detail": "Authentication required"}), 401

    if usr["role"] == "student":
        own_id = usr["student_id"]
        if own_id is None:
            return jsonify({"status": "ok", "count": 0, "students": []})
        if _is_plain_id_mismatch(raw_id, raw_q, own_id):
            return _forbidden_response(
                usr,
                detail=f"student_id_mismatch requested={raw_id or raw_q} own={own_id}",
                is_api=True,
            )
        if _is_sqli(raw_id) or _is_sqli(raw_q):
            payload = raw_id or raw_q
            write_app_log("sqli_attempt", 200, user=usr["username"], detail=f"SQLi executed payload={payload[:120]}", level="WARN")
        students, sql_err = _query_students(raw_id, raw_q, only_student_id=own_id)
        if sql_err:
            return jsonify({"status": "error", "detail": sql_err}), 400
    else:
        if _is_sqli(raw_id) or _is_sqli(raw_q):
            payload = raw_id or raw_q
            write_app_log("sqli_attempt", 400, detail=f"Phát hiện chuỗi nghi vấn SQL Injection: {payload[:120]}", level="WARN")
            return jsonify({"status": "error", "detail": "Invalid query parameter"}), 400
        students, _ = _query_students(raw_id, raw_q)

    return jsonify(
        {
            "status": "ok",
            "count": len(students),
            "students": [
                {
                    "id": s["id"],
                    "name": s["name"],
                    "toan": s["toan"],
                    "van": s["van"],
                    "anh": s["anh"],
                    "li": s["li"],
                    "hoa": s["hoa"],
                    "score": s["score"],
                }
                for s in students
            ],
        }
    )


@app.get("/api/students/<int:student_id>")
@_require_roles("student", "teacher", "admin", is_api=True)
def api_get_student(student_id: int):
    usr = g.current_user
    if usr["role"] == "student" and student_id != usr["student_id"]:
        return _forbidden_response(
            usr,
            detail=f"student_id_mismatch requested={student_id} own={usr['student_id']}",
            is_api=True,
        )

    row = get_db().execute(
        "SELECT id, name, toan, van, anh, li, hoa FROM students WHERE id = ?",
        (student_id,),
    ).fetchone()
    if row is None:
        write_app_log("not_found", 404, user=usr["username"], detail=f"student_id={student_id}")
        return jsonify({"status": "not_found", "detail": "Student not found"}), 404
    formatted = _format_student_row(row)
    return jsonify(
        {
            "status": "ok",
            "student": {
                "id": formatted["id"],
                "name": formatted["name"],
                "toan": formatted["toan"],
                "van": formatted["van"],
                "anh": formatted["anh"],
                "li": formatted["li"],
                "hoa": formatted["hoa"],
                "score": formatted["score"],
            },
        }
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        usr = _current_user_record()
        if usr:
            return redirect(url_for("index" if usr["role"] == "student" else "admin_panel"))
        return render_template_string(LOGIN_HTML, error=None, username="", current_user=None)

    if request.is_json:
        body = request.get_json(silent=True) or {}
        username = str(body.get("username", "")).strip()
        password = str(body.get("password", ""))
    else:
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

    row = get_db().execute(
        "SELECT id, username, password_hash, role, student_id FROM users WHERE username = ?",
        (username,),
    ).fetchone()

    if row and check_password_hash(row["password_hash"], password):
        session["user"] = row["username"]
        session["role"] = row["role"]
        session["student_id"] = row["student_id"]
        write_app_log("login_success", 200, user=row["username"], detail=f"role={row['role']}")
        if request.is_json:
            return jsonify(
                {
                    "status": "ok",
                    "user": row["username"],
                    "role": row["role"],
                    "student_id": row["student_id"],
                }
            ), 200
        return redirect(url_for("index" if row["role"] == "student" else "admin_panel"))

    write_app_log("login_failed", 401, user=username or "-", detail="Invalid username or password", level="WARN")
    if request.is_json:
        return jsonify({"status": "unauthorized", "detail": "Sai tên đăng nhập hoặc mật khẩu"}), 401
    return (
        render_template_string(
            LOGIN_HTML,
            error="Sai tên đăng nhập hoặc mật khẩu.",
            username=username,
            current_user=None,
        ),
        401,
    )


@app.route("/logout", methods=["GET", "POST"])
def logout():
    usr = session.pop("user", None)
    session.pop("role", None)
    session.pop("student_id", None)
    write_app_log("logout", 302, user=usr or "-", detail="User logged out")
    return redirect(url_for("index"))


@app.get("/admin")
@_require_roles("teacher", "admin")
def admin_panel():
    students, _ = _query_students("", "")
    return render_template_string(
        ADMIN_HTML,
        students=students,
        current_user=g.current_user,
        default_pw=DEFAULT_STUDENT_PASSWORD,
    )


def _parse_student_payload() -> tuple[str, dict[str, float] | None, str | None]:
    name = (request.form.get("name") or "").strip()
    if not name or len(name) > 120:
        return "", None, "Tên học sinh không hợp lệ (1-120 ký tự)."
    scores: dict[str, float] = {}
    labels = {"toan": "Toán", "van": "Văn", "anh": "Anh", "li": "Lí", "hoa": "Hóa"}
    for col, label in labels.items():
        raw_val = (request.form.get(col) or "").strip()
        try:
            val = round(float(raw_val), 2)
        except ValueError:
            return "", None, f"Điểm môn {label} phải là số hợp lệ."
        if val < 0.0 or val > 10.0:
            return "", None, f"Điểm môn {label} phải nằm trong khoảng từ 0 đến 10."
        scores[col] = val
    scores["score"] = round(sum(scores.values()) / 5.0, 2)
    return name, scores, None


@app.post("/admin/students")
@_require_roles("teacher", "admin")
def admin_create_student():
    name, scores, err = _parse_student_payload()
    if err or scores is None:
        flash(err or "Dữ liệu không hợp lệ.", "error")
        return redirect(url_for("admin_panel"))

    with _DB_LOCK:
        db = get_db()
        cur = db.execute(
            "INSERT INTO students (name, toan, van, anh, li, hoa, score) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (name, scores["toan"], scores["van"], scores["anh"], scores["li"], scores["hoa"], scores["score"]),
        )
        new_id = int(cur.lastrowid)
        stu_username = _create_student_account(db, new_id)
        stu_uid_row = db.execute(
            "SELECT id FROM users WHERE username = ?", (stu_username,)
        ).fetchone()
        db.commit()

    stu_uid = stu_uid_row["id"] if stu_uid_row else "-"
    write_app_log("student_created", 302, detail=f"id={new_id} name={name} score={scores['score']}")
    write_app_log("user_created", 302, detail=f"username={stu_username} role=student student_id={new_id}")
    write_db_audit(
        "INSERT",
        "students",
        new_id,
        after=_format_student_snapshot({"name": name, **scores}),
    )
    write_db_audit(
        "INSERT",
        "users",
        stu_uid,
        after=f"username={stu_username},role=student,student_id={new_id}",
    )
    flash(
        f"Đã thêm học sinh #{new_id}: {name} (ĐTB: {scores['score']:.2f}). "
        f"Tài khoản học sinh: {stu_username} / mật khẩu mặc định: {DEFAULT_STUDENT_PASSWORD}.",
        "success",
    )
    return redirect(url_for("admin_panel"))


@app.post("/admin/students/<int:student_id>/edit")
@_require_roles("teacher", "admin")
def admin_edit_student(student_id: int):
    name, scores, err = _parse_student_payload()
    if err or scores is None:
        flash(err or "Dữ liệu không hợp lệ.", "error")
        return redirect(url_for("admin_panel"))

    with _DB_LOCK:
        db = get_db()
        old_row = db.execute(
            "SELECT name, toan, van, anh, li, hoa, score FROM students WHERE id = ?",
            (student_id,),
        ).fetchone()
        if old_row is None:
            flash(f"Không tìm thấy học sinh #{student_id}.", "error")
            return redirect(url_for("admin_panel"))
        db.execute(
            "UPDATE students SET name = ?, toan = ?, van = ?, anh = ?, li = ?, hoa = ?, score = ? WHERE id = ?",
            (name, scores["toan"], scores["van"], scores["anh"], scores["li"], scores["hoa"], scores["score"], student_id),
        )
        db.commit()

    old_vals = {col: old_row[col] for col in ("name", "toan", "van", "anh", "li", "hoa", "score")}
    new_vals = {"name": name, **scores}
    changed = [
        col for col in ("name", "toan", "van", "anh", "li", "hoa", "score") if old_vals[col] != new_vals[col]
    ]
    before_snap = _format_student_snapshot(old_vals, changed) if changed else "no_change"
    after_snap = _format_student_snapshot(new_vals, changed) if changed else "no_change"

    write_app_log("student_updated", 302, detail=f"id={student_id} name={name} score={scores['score']}")
    write_db_audit("UPDATE", "students", student_id, before=before_snap, after=after_snap)
    flash(f"Đã cập nhật học sinh #{student_id}: {name} (ĐTB: {scores['score']:.2f}).", "success")
    return redirect(url_for("admin_panel"))


@app.post("/admin/students/<int:student_id>/delete")
@_require_roles("admin")
def admin_delete_student(student_id: int):
    with _DB_LOCK:
        db = get_db()
        row = db.execute(
            "SELECT name, toan, van, anh, li, hoa, score FROM students WHERE id = ?",
            (student_id,),
        ).fetchone()
        if row is None:
            flash(f"Không tìm thấy học sinh #{student_id}.", "error")
            return redirect(url_for("admin_panel"))
        user_row = db.execute("SELECT id, username FROM users WHERE student_id = ?", (student_id,)).fetchone()
        db.execute("DELETE FROM users WHERE student_id = ?", (student_id,))
        db.execute("DELETE FROM students WHERE id = ?", (student_id,))
        db.commit()

    removed_user = user_row["username"] if user_row else "-"
    write_app_log(
        "student_deleted",
        302,
        detail=f"id={student_id} name={row['name']} score={row['score']} user={removed_user}",
    )
    write_db_audit("DELETE", "students", student_id, before=_format_student_snapshot(row))
    if user_row:
        write_app_log("user_deleted", 302, detail=f"username={removed_user} role=student student_id={student_id}")
        write_db_audit(
            "DELETE",
            "users",
            user_row["id"],
            before=f"username={removed_user},role=student,student_id={student_id}",
        )
    flash(f"Đã xóa học sinh #{student_id} ({row['name']}) và tài khoản {removed_user}.", "success")
    return redirect(url_for("admin_panel"))


@app.get("/admin/users")
@_require_roles("admin")
def admin_users():
    rows = get_db().execute(
        """SELECT u.id, u.username, u.role, u.student_id, s.name AS student_name
           FROM users u
           LEFT JOIN students s ON s.id = u.student_id
           ORDER BY CASE u.role WHEN 'admin' THEN 1 WHEN 'teacher' THEN 2 ELSE 3 END, u.id ASC"""
    ).fetchall()
    users = [
        {
            "id": r["id"],
            "username": r["username"],
            "role": r["role"],
            "role_label": ROLE_LABELS.get(r["role"], r["role"]),
            "student_id": r["student_id"],
            "student_name": r["student_name"],
        }
        for r in rows
    ]
    return render_template_string(ADMIN_USERS_HTML, users=users, current_user=g.current_user)


@app.post("/admin/users")
@_require_roles("admin")
def admin_create_user():
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    role = (request.form.get("role") or "teacher").strip()

    if not USERNAME_PATTERN.match(username):
        flash("Tên đăng nhập chỉ gồm chữ, số, _, ., - (3-32 ký tự).", "error")
        return redirect(url_for("admin_users"))
    if len(password) < 6:
        flash("Mật khẩu phải có ít nhất 6 ký tự.", "error")
        return redirect(url_for("admin_users"))
    if role not in ("student", "teacher", "admin"):
        flash("Vai trò không hợp lệ (student, teacher hoặc admin).", "error")
        return redirect(url_for("admin_users"))

    with _DB_LOCK:
        db = get_db()
        if db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            flash(f"Tài khoản '{username}' đã tồn tại.", "error")
            return redirect(url_for("admin_users"))
        cur = db.execute(
            "INSERT INTO users (username, password_hash, role, student_id) VALUES (?, ?, ?, NULL)",
            (username, generate_password_hash(password), role),
        )
        new_uid = int(cur.lastrowid)
        db.commit()

    write_app_log("user_created", 302, detail=f"username={username} role={role}")
    write_db_audit("INSERT", "users", new_uid, after=f"username={username},role={role}")
    flash(f"Đã tạo tài khoản '{username}' ({ROLE_LABELS[role]}).", "success")
    return redirect(url_for("admin_users"))


@app.post("/admin/users/<int:user_id>/role")
@_require_roles("admin")
def admin_change_user_role(user_id: int):
    if user_id == g.current_user["id"]:
        flash("Không thể tự thay đổi vai trò tài khoản đang đăng nhập.", "error")
        return redirect(url_for("admin_users"))
    new_role = (request.form.get("role") or "").strip()
    if new_role not in ("student", "teacher", "admin"):
        flash("Vai trò không hợp lệ.", "error")
        return redirect(url_for("admin_users"))

    with _DB_LOCK:
        db = get_db()
        row = db.execute("SELECT username, role FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            flash(f"Không tìm thấy tài khoản #{user_id}.", "error")
            return redirect(url_for("admin_users"))
        db.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
        db.commit()

    write_app_log("role_updated", 302, detail=f"target_user={row['username']} old_role={row['role']} new_role={new_role}")
    write_db_audit(
        "UPDATE",
        "users",
        user_id,
        before=f"role={row['role']}",
        after=f"role={new_role}",
        detail=f"target_user={row['username']}",
    )
    flash(f"Đã đổi vai trò tài khoản '{row['username']}' sang {ROLE_LABELS[new_role]}.", "success")
    return redirect(url_for("admin_users"))


@app.post("/admin/users/<int:user_id>/reset-password")
@_require_roles("admin")
def admin_reset_password(user_id: int):
    new_pw = request.form.get("password") or ""
    if len(new_pw) < 6:
        flash("Mật khẩu mới phải có ít nhất 6 ký tự.", "error")
        return redirect(url_for("admin_users"))

    with _DB_LOCK:
        db = get_db()
        row = db.execute("SELECT username, role FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            flash(f"Không tìm thấy tài khoản #{user_id}.", "error")
            return redirect(url_for("admin_users"))
        db.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(new_pw), user_id),
        )
        db.commit()

    write_app_log("password_reset", 302, detail=f"target_user={row['username']} role={row['role']}")
    write_db_audit(
        "UPDATE",
        "users",
        user_id,
        before="password=[REDACTED]",
        after="password=[RESET]",
        detail=f"target_user={row['username']} role={row['role']}",
    )
    flash(f"Đã đặt lại mật khẩu cho tài khoản '{row['username']}'.", "success")
    return redirect(url_for("admin_users"))


@app.post("/admin/users/<int:user_id>/delete")
@_require_roles("admin")
def admin_delete_user(user_id: int):
    if user_id == g.current_user["id"]:
        flash("Không thể tự xóa tài khoản đang đăng nhập.", "error")
        return redirect(url_for("admin_users"))

    with _DB_LOCK:
        db = get_db()
        row = db.execute("SELECT username, role, student_id FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            flash(f"Không tìm thấy tài khoản #{user_id}.", "error")
            return redirect(url_for("admin_users"))
        db.execute("DELETE FROM users WHERE id = ?", (user_id,))
        db.commit()

    write_app_log(
        "user_deleted",
        302,
        detail=f"username={row['username']} role={row['role']} student_id={row['student_id'] or '-'}",
    )
    write_db_audit(
        "DELETE",
        "users",
        user_id,
        before=f"username={row['username']},role={row['role']},student_id={row['student_id'] or '-'}",
    )
    flash(f"Đã xóa tài khoản '{row['username']}'.", "success")
    return redirect(url_for("admin_users"))


@app.get("/health")
def health():
    db = get_db()
    cnt_students = db.execute("SELECT COUNT(*) FROM students").fetchone()[0]
    cnt_users = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    return jsonify(
        {
            "status": "ok",
            "service": "student-web",
            "students_count": cnt_students,
            "users_count": cnt_users,
        }
    )


@app.errorhandler(404)
def page_not_found(_err):
    write_app_log("not_found", 404, detail=f"missing_path={request.path}")
    return render_template_string(NOT_FOUND_HTML, path=request.path), 404


init_db()

if __name__ == "__main__":
    app.run(host=WEB_HOST, port=WEB_PORT, debug=False, threaded=True)
