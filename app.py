import base64
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import struct
import time
import zipfile
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import parse_qs, urlparse

from flask import (
    Flask,
    Response,
    g,
    jsonify,
    render_template,
    request,
    send_from_directory,
    session,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", os.path.join(BASE_DIR, "data"))
UPLOAD_DIR = os.path.join(DATA_DIR, "uploads")
DB_PATH = os.path.join(DATA_DIR, "contas.db")
SECRET_KEY_PATH = os.path.join(DATA_DIR, ".secret_key")

VALID_STATUSES = {"ativa", "desativada", "reposição", "erro de dados"}


def load_secret_key() -> str:
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    os.makedirs(DATA_DIR, exist_ok=True)
    if os.path.exists(SECRET_KEY_PATH):
        with open(SECRET_KEY_PATH, "r", encoding="utf-8") as f:
            key = f.read().strip()
            if key:
                return key
    key = secrets.token_hex(32)
    with open(SECRET_KEY_PATH, "w", encoding="utf-8") as f:
        f.write(key)
    try:
        os.chmod(SECRET_KEY_PATH, 0o600)
    except OSError:
        pass
    return key


app = Flask(__name__)
app.config["SECRET_KEY"] = load_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_status(value: str) -> str:
    s = (value or "").strip().lower()
    if s == "reposicao":
        return "reposição"
    if s in {"senha", "erro_de_dados", "erro dados"}:
        return "erro de dados"
    return s if s in VALID_STATUSES else "ativa"


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        os.makedirs(DATA_DIR, exist_ok=True)
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            login TEXT NOT NULL,
            password TEXT NOT NULL,
            twofa TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'ativa',
            note TEXT NOT NULL DEFAULT '',
            admin_note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    cols = [row[1] for row in conn.execute("PRAGMA table_info(accounts)").fetchall()]
    if "admin_note" not in cols:
        conn.execute("ALTER TABLE accounts ADD COLUMN admin_note TEXT NOT NULL DEFAULT ''")
    if "file_name" not in cols:
        conn.execute("ALTER TABLE accounts ADD COLUMN file_name TEXT NOT NULL DEFAULT ''")
    if "file_stored" not in cols:
        conn.execute("ALTER TABLE accounts ADD COLUMN file_stored TEXT NOT NULL DEFAULT ''")
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    conn.commit()
    conn.close()


init_db()


def get_setting(key: str):
    row = get_db().execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else None


def set_setting(key: str, value: str):
    db = get_db()
    db.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )
    db.commit()


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not (session.get("authenticated") or session.get("is_admin")):
            return jsonify({"error": "Não autenticado."}), 401
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("is_admin"):
            return jsonify({"error": "Acesso restrito ao administrador."}), 403
        return fn(*args, **kwargs)

    return wrapper


def generate_totp(secret: str, digits: int = 6, interval: int = 30):
    raw = (secret or "").strip()
    if not raw:
        return None, 0

    if raw.lower().startswith("otpauth://"):
        parsed = urlparse(raw)
        qs = parse_qs(parsed.query)
        raw = (qs.get("secret") or [""])[0].strip()

    cleaned = re.sub(r"[^A-Za-z2-7]", "", raw).upper()
    if len(cleaned) < 8:
        return None, 0

    padding = "=" * ((8 - len(cleaned) % 8) % 8)
    try:
        key = base64.b32decode(cleaned + padding, casefold=True)
    except Exception:
        return None, 0

    now = int(time.time())
    counter = now // interval
    remaining = interval - (now % interval)

    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    code = str(code_int % (10**digits)).zfill(digits)
    return code, remaining


def serialize_account(row: sqlite3.Row) -> dict:
    otp_code, otp_remaining = generate_totp(row["twofa"])
    keys = row.keys()
    file_stored = row["file_stored"] if "file_stored" in keys else ""
    file_name = row["file_name"] if "file_name" in keys else ""
    return {
        "id": row["id"],
        "login": row["login"],
        "password": row["password"],
        "twofa": row["twofa"],
        "otp": otp_code,
        "otpRemaining": otp_remaining,
        "status": row["status"],
        "note": row["note"],
        "adminNote": row["admin_note"] if "admin_note" in keys else "",
        "hasFile": bool(file_stored),
        "fileName": file_name or "",
        "createdAt": row["created_at"],
        "updatedAt": row["updated_at"],
    }


@app.route("/")
def index():
    return render_template("index.html", mode="user")


@app.route("/admin")
def admin_index():
    return render_template("index.html", mode="admin")


@app.route("/api/auth/status", methods=["GET"])
def auth_status():
    mode = request.args.get("mode", "user")
    if mode == "admin":
        has_password = get_setting("admin_password_hash") is not None
        return jsonify(
            {
                "mode": "admin",
                "hasPassword": has_password,
                "authenticated": bool(session.get("is_admin")) if has_password else False,
            }
        )
    has_password = get_setting("password_hash") is not None
    return jsonify(
        {
            "mode": "user",
            "hasPassword": has_password,
            "authenticated": bool(session.get("authenticated") or session.get("is_admin"))
            if has_password
            else False,
            "isAdmin": bool(session.get("is_admin")),
        }
    )


@app.route("/api/auth/setup", methods=["POST"])
def auth_setup():
    body = request.get_json(silent=True) or {}
    mode = body.get("mode", "user")
    key = "admin_password_hash" if mode == "admin" else "password_hash"
    if get_setting(key) is not None:
        return jsonify({"error": "Senha já configurada."}), 400
    password = str(body.get("password") or "")
    if len(password) < 4:
        return jsonify({"error": "A senha deve ter pelo menos 4 caracteres."}), 400
    set_setting(key, generate_password_hash(password))
    if mode == "admin":
        session["is_admin"] = True
        session["authenticated"] = True
    else:
        session["authenticated"] = True
    return jsonify({"ok": True})


@app.route("/api/auth/login", methods=["POST"])
def auth_login():
    body = request.get_json(silent=True) or {}
    mode = body.get("mode", "user")
    key = "admin_password_hash" if mode == "admin" else "password_hash"
    stored_hash = get_setting(key)
    if stored_hash is None:
        return jsonify({"error": "Configure a senha primeiro."}), 400
    password = str(body.get("password") or "")
    if not check_password_hash(stored_hash, password):
        return jsonify({"error": "Senha incorreta."}), 401
    if mode == "admin":
        session["is_admin"] = True
        session["authenticated"] = True
    else:
        session["authenticated"] = True
    return jsonify({"ok": True})


@app.route("/api/auth/logout", methods=["POST"])
def auth_logout():
    body = request.get_json(silent=True) or {}
    if body.get("mode") == "admin":
        session.pop("is_admin", None)
    else:
        session.clear()
    return jsonify({"ok": True})


@app.route("/api/auth/change-password", methods=["POST"])
@admin_required
def auth_change_password():
    body = request.get_json(silent=True) or {}
    target = body.get("target", "admin")
    new_password = str(body.get("password") or "")
    if len(new_password) < 4:
        return jsonify({"error": "A senha deve ter pelo menos 4 caracteres."}), 400
    key = "admin_password_hash" if target == "admin" else "password_hash"
    set_setting(key, generate_password_hash(new_password))
    return jsonify({"ok": True})


@app.route("/api/otp/<int:account_id>", methods=["GET"])
@login_required
def get_account_otp(account_id: int):
    row = get_db().execute("SELECT twofa FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if not row:
        return jsonify({"error": "Conta não encontrada."}), 404
    code, remaining = generate_totp(row["twofa"])
    if not code:
        return jsonify({"code": None, "remaining": 0, "error": "Chave 2FA inválida."}), 400
    return jsonify({"code": code, "remaining": remaining})


@app.route("/api/accounts", methods=["GET"])
@login_required
def list_accounts():
    status = request.args.get("status", "todas").strip().lower()
    q = request.args.get("q", "").strip().lower()

    db = get_db()
    rows = db.execute("SELECT * FROM accounts ORDER BY id DESC").fetchall()
    all_accounts = [serialize_account(r) for r in rows]

    counts = {"todas": len(all_accounts), "ativa": 0, "desativada": 0, "reposição": 0, "erro de dados": 0}
    for acc in all_accounts:
        s = normalize_status(acc["status"])
        counts[s] = counts.get(s, 0) + 1

    filtered = []
    for acc in all_accounts:
        if status and status != "todas" and normalize_status(acc["status"]) != normalize_status(status):
            continue
        if q:
            haystack = " ".join(
                [str(acc["id"]), f"#{acc['id']}", acc["login"], acc["twofa"], acc["note"], acc["adminNote"], acc["status"]]
            ).lower()
            if q not in haystack:
                continue
        filtered.append(acc)

    return jsonify({"accounts": filtered, "counts": counts})


@app.route("/api/accounts", methods=["POST"])
@admin_required
def create_account():
    body = request.get_json(silent=True) or {}
    login = str(body.get("login") or "").strip()
    password = str(body.get("password") or "").strip()
    twofa = str(body.get("twofa") or "").strip()
    status = normalize_status(body.get("status") or "ativa")
    note = str(body.get("note") or "").strip()

    if not login or not password:
        return jsonify({"error": "Login e senha são obrigatórios."}), 400

    now = utc_now()
    db = get_db()
    cur = db.execute(
        """
        INSERT INTO accounts (login, password, twofa, status, note, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (login, password, twofa, status, note, now, now),
    )
    db.commit()
    row = db.execute("SELECT * FROM accounts WHERE id = ?", (cur.lastrowid,)).fetchone()
    return jsonify(serialize_account(row)), 201


@app.route("/api/accounts/bulk", methods=["POST"])
@admin_required
def bulk_create_accounts():
    body = request.get_json(silent=True) or {}
    text = str(body.get("text") or "")
    status = normalize_status(body.get("status") or "ativa")
    lines = [line.strip() for line in text.splitlines() if line.strip()]

    now = utc_now()
    to_insert = []
    for line in lines:
        parts = line.split(";")
        login = parts[0].strip() if len(parts) > 0 else ""
        password = parts[1].strip() if len(parts) > 1 else ""
        twofa = parts[2].strip() if len(parts) > 2 else ""
        if not login or not password:
            continue
        to_insert.append((login, password, twofa, status, "", now, now))

    db = get_db()
    db.executemany(
        """
        INSERT INTO accounts (login, password, twofa, status, note, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        to_insert,
    )
    db.commit()
    return jsonify({"added": len(to_insert)}), 201


@app.route("/api/accounts/<int:account_id>/status", methods=["PATCH"])
@login_required
def update_account_status(account_id: int):
    db = get_db()
    row = db.execute("SELECT id FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if not row:
        return jsonify({"error": "Conta não encontrada."}), 404
    body = request.get_json(silent=True) or {}
    status = normalize_status(body.get("status") or "ativa")
    db.execute(
        "UPDATE accounts SET status = ?, updated_at = ? WHERE id = ?",
        (status, utc_now(), account_id),
    )
    db.commit()
    updated = db.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    return jsonify(serialize_account(updated))


@app.route("/api/accounts/<int:account_id>/note", methods=["PATCH"])
@app.route("/api/accounts/<int:account_id>/user-note", methods=["PATCH"])
@login_required
def update_account_note(account_id: int):
    db = get_db()
    row = db.execute("SELECT id FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if not row:
        return jsonify({"error": "Conta não encontrada."}), 404
    body = request.get_json(silent=True) or {}
    note = str(body.get("note") or "").strip()
    db.execute(
        "UPDATE accounts SET note = ?, updated_at = ? WHERE id = ?",
        (note, utc_now(), account_id),
    )
    db.commit()
    updated = db.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    return jsonify(serialize_account(updated))


@app.route("/api/accounts/<int:account_id>/admin-note", methods=["PATCH"])
@admin_required
def update_account_admin_note(account_id: int):
    db = get_db()
    row = db.execute("SELECT id FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if not row:
        return jsonify({"error": "Conta não encontrada."}), 404
    body = request.get_json(silent=True) or {}
    admin_note = str(body.get("adminNote") or "").strip()
    db.execute(
        "UPDATE accounts SET admin_note = ?, updated_at = ? WHERE id = ?",
        (admin_note, utc_now(), account_id),
    )
    db.commit()
    updated = db.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    return jsonify(serialize_account(updated))


@app.route("/api/accounts/<int:account_id>", methods=["PUT", "PATCH"])
@admin_required
def update_account(account_id: int):
    db = get_db()
    row = db.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if not row:
        return jsonify({"error": "Conta não encontrada."}), 404

    body = request.get_json(silent=True) or {}
    login = str(body.get("login", row["login"])).strip()
    password = str(body.get("password", row["password"])).strip()
    twofa = str(body.get("twofa", row["twofa"])).strip()
    status = normalize_status(body.get("status", row["status"]))
    note = str(body.get("note", row["note"])).strip()

    if not login or not password:
        return jsonify({"error": "Login e senha são obrigatórios."}), 400

    db.execute(
        """
        UPDATE accounts
        SET login = ?, password = ?, twofa = ?, status = ?, note = ?, updated_at = ?
        WHERE id = ?
        """,
        (login, password, twofa, status, note, utc_now(), account_id),
    )
    db.commit()
    updated = db.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    return jsonify(serialize_account(updated))


@app.route("/api/accounts/<int:account_id>", methods=["DELETE"])
@admin_required
def delete_account(account_id: int):
    db = get_db()
    row = db.execute("SELECT file_stored FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if not row:
        return jsonify({"error": "Conta não encontrada."}), 404
    if row["file_stored"]:
        path = os.path.join(UPLOAD_DIR, row["file_stored"])
        if os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                pass
    db.execute("DELETE FROM accounts WHERE id = ?", (account_id,))
    db.commit()
    return jsonify({"ok": True})


@app.route("/api/accounts/<int:account_id>/file", methods=["GET"])
@login_required
def download_account_file(account_id: int):
    row = get_db().execute(
        "SELECT file_name, file_stored FROM accounts WHERE id = ?", (account_id,)
    ).fetchone()
    if not row or not row["file_stored"]:
        return jsonify({"error": "Nenhum arquivo anexado."}), 404
    stored = os.path.basename(row["file_stored"])
    full_path = os.path.join(UPLOAD_DIR, stored)
    if not os.path.exists(full_path):
        return jsonify({"error": "Arquivo não encontrado no servidor."}), 404
    return send_from_directory(
        UPLOAD_DIR,
        stored,
        as_attachment=True,
        download_name=row["file_name"] or stored,
    )


@app.route("/api/accounts/<int:account_id>/file", methods=["POST"])
@admin_required
def upload_account_file(account_id: int):
    db = get_db()
    row = db.execute("SELECT id, file_stored FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if not row:
        return jsonify({"error": "Conta não encontrada."}), 404

    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Nenhum arquivo enviado."}), 400

    original_name = os.path.basename(uploaded.filename).strip()
    safe_name = secure_filename(original_name) or "arquivo"
    stored_name = f"{account_id}_{secrets.token_hex(8)}_{safe_name}"

    os.makedirs(UPLOAD_DIR, exist_ok=True)
    uploaded.save(os.path.join(UPLOAD_DIR, stored_name))

    old_stored = row["file_stored"]
    if old_stored:
        old_path = os.path.join(UPLOAD_DIR, os.path.basename(old_stored))
        if os.path.exists(old_path):
            try:
                os.remove(old_path)
            except OSError:
                pass

    db.execute(
        "UPDATE accounts SET file_name = ?, file_stored = ?, updated_at = ? WHERE id = ?",
        (original_name, stored_name, utc_now(), account_id),
    )
    db.commit()
    updated = db.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    return jsonify(serialize_account(updated))


@app.route("/api/accounts/files/bulk", methods=["POST"])
@admin_required
def bulk_upload_account_files():
    files = request.files.getlist("files")
    if not files:
        return jsonify({"error": "Nenhum arquivo enviado."}), 400

    db = get_db()
    rows = db.execute("SELECT id, login, file_stored FROM accounts").fetchall()

    by_id = {str(r["id"]): r for r in rows}
    by_login = {}
    by_prefix = {}
    by_sanitized = {}

    for r in rows:
        login_low = (r["login"] or "").strip().lower()
        if not login_low:
            continue
        by_login[login_low] = r
        sanitized = re.sub(r"[^a-z0-9]+", "_", login_low).strip("_")
        if sanitized:
            by_sanitized[sanitized] = r
        if "@" in login_low:
            prefix = login_low.split("@", 1)[0]
            if prefix:
                by_prefix.setdefault(prefix, []).append(r)

    os.makedirs(UPLOAD_DIR, exist_ok=True)
    now = utc_now()
    matched = []
    unmatched = []

    for uploaded in files:
        if not uploaded or not uploaded.filename:
            continue
        original_name = os.path.basename(uploaded.filename).strip()
        stem = os.path.splitext(original_name)[0].strip().lower()
        stem_clean = stem.lstrip("#").strip()

        target = None
        if stem_clean.isdigit() and stem_clean in by_id:
            target = by_id[stem_clean]
        elif stem in by_login:
            target = by_login[stem]
        elif re.sub(r"[^a-z0-9]+", "_", stem).strip("_") in by_sanitized:
            target = by_sanitized[re.sub(r"[^a-z0-9]+", "_", stem).strip("_")]
        elif stem in by_prefix and len(by_prefix[stem]) == 1:
            target = by_prefix[stem][0]

        if not target:
            unmatched.append(original_name)
            continue

        safe_name = secure_filename(original_name) or "arquivo"
        stored_name = f"{target['id']}_{secrets.token_hex(8)}_{safe_name}"
        uploaded.save(os.path.join(UPLOAD_DIR, stored_name))

        old_stored = target["file_stored"]
        if old_stored:
            old_path = os.path.join(UPLOAD_DIR, os.path.basename(old_stored))
            if os.path.exists(old_path):
                try:
                    os.remove(old_path)
                except OSError:
                    pass

        db.execute(
            "UPDATE accounts SET file_name = ?, file_stored = ?, updated_at = ? WHERE id = ?",
            (original_name, stored_name, now, target["id"]),
        )
        matched.append({"file": original_name, "id": target["id"], "login": target["login"]})

    db.commit()
    return jsonify({"matched": matched, "unmatched": unmatched})


@app.route("/api/accounts/<int:account_id>/file", methods=["DELETE"])
@admin_required
def delete_account_file(account_id: int):
    db = get_db()
    row = db.execute("SELECT id, file_stored FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if not row:
        return jsonify({"error": "Conta não encontrada."}), 404

    if row["file_stored"]:
        path = os.path.join(UPLOAD_DIR, os.path.basename(row["file_stored"]))
        if os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                pass

    db.execute(
        "UPDATE accounts SET file_name = '', file_stored = '', updated_at = ? WHERE id = ?",
        (utc_now(), account_id),
    )
    db.commit()
    updated = db.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    return jsonify(serialize_account(updated))


@app.route("/api/backup/export/<fmt>", methods=["GET"])
@login_required
def export_backup(fmt: str):
    if fmt != "txt" and not session.get("is_admin"):
        return jsonify({"error": "Acesso restrito ao administrador."}), 403
    status = request.args.get("status", "todas").strip().lower()
    q = request.args.get("q", "").strip().lower()

    rows = get_db().execute("SELECT * FROM accounts ORDER BY id DESC").fetchall()
    all_accounts = [serialize_account(r) for r in rows]

    accounts = []
    for acc in all_accounts:
        if status and status != "todas" and normalize_status(acc["status"]) != normalize_status(status):
            continue
        if q:
            haystack = " ".join(
                [str(acc["id"]), f"#{acc['id']}", acc["login"], acc["twofa"], acc["note"], acc["adminNote"], acc["status"]]
            ).lower()
            if q not in haystack:
                continue
        accounts.append(acc)

    date_stamp = datetime.now().strftime("%Y-%m-%d")

    if fmt == "json":
        payload = json.dumps(
            {
                "exportedAt": utc_now(),
                "total": len(accounts),
                "accounts": accounts,
            },
            ensure_ascii=False,
            indent=2,
        )
        return Response(
            payload,
            mimetype="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="backup-contas-{date_stamp}.json"'},
        )

    if fmt == "txt":
        content = "\n".join(
            f"{a['login']};{a['password']};{a['twofa'] or ''}" for a in accounts
        )
        return Response(
            content,
            mimetype="text/plain; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="backup-contas-{date_stamp}.txt"'},
        )

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf, delimiter=";")
        writer.writerow(["login", "senha", "2fa", "status", "observacao"])
        for a in accounts:
            writer.writerow([a["login"], a["password"], a["twofa"], a["status"], a["note"]])
        return Response(
            "\ufeff" + buf.getvalue(),
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="backup-contas-{date_stamp}.csv"'},
        )

    if fmt == "zip":
        mem = io.BytesIO()
        with zipfile.ZipFile(mem, "w", zipfile.ZIP_DEFLATED) as zf:
            payload = json.dumps(
                {
                    "exportedAt": utc_now(),
                    "total": len(accounts),
                    "accounts": accounts,
                },
                ensure_ascii=False,
                indent=2,
            )
            zf.writestr("backup.json", payload)

            if os.path.exists(DB_PATH):
                src = sqlite3.connect(DB_PATH)
                try:
                    tmp_path = os.path.join(DATA_DIR, f".backup_{secrets.token_hex(4)}.db")
                    dst = sqlite3.connect(tmp_path)
                    try:
                        src.backup(dst)
                    finally:
                        dst.close()
                    with open(tmp_path, "rb") as f:
                        zf.writestr("contas.db", f.read())
                finally:
                    src.close()
                    if os.path.exists(tmp_path):
                        try:
                            os.remove(tmp_path)
                        except OSError:
                            pass

            file_rows = get_db().execute(
                "SELECT id, file_name, file_stored FROM accounts WHERE file_stored != ''"
            ).fetchall()
            for r in file_rows:
                stored = os.path.basename(r["file_stored"])
                full_path = os.path.join(UPLOAD_DIR, stored)
                if os.path.exists(full_path):
                    orig = os.path.basename(r["file_name"] or stored)
                    arcname = f"uploads/{r['id']}_{orig}"
                    zf.write(full_path, arcname=arcname)

        mem.seek(0)
        return Response(
            mem.getvalue(),
            mimetype="application/zip",
            headers={"Content-Disposition": f'attachment; filename="backup-completo-{date_stamp}.zip"'},
        )

    return jsonify({"error": "Formato inválido."}), 400


@app.route("/api/backup/import", methods=["POST"])
@admin_required
def import_backup():
    body = request.get_json(silent=True)
    if body is None:
        return jsonify({"error": "JSON inválido."}), 400

    items = body if isinstance(body, list) else body.get("accounts")
    if not isinstance(items, list):
        return jsonify({"error": "Formato de backup inválido."}), 400

    now = utc_now()
    to_insert = []
    for item in items:
        if not isinstance(item, dict):
            continue
        login = str(item.get("login") or "").strip()
        password = str(item.get("password") or "").strip()
        if not login or not password:
            continue
        twofa = str(item.get("twofa") or "").strip()
        status = normalize_status(item.get("status") or "ativa")
        note = str(item.get("note") or "").strip()
        created_at = str(item.get("createdAt") or now)
        to_insert.append((login, password, twofa, status, note, created_at, now))

    db = get_db()
    db.executemany(
        """
        INSERT INTO accounts (login, password, twofa, status, note, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        to_insert,
    )
    db.commit()
    return jsonify({"added": len(to_insert)})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
