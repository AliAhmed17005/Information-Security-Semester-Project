"""Secure Document Management System - Flask application."""
import io
import os
import re
import secrets
import sqlite3
import uuid
from datetime import timedelta
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)
from werkzeug.utils import secure_filename

import audit
import authz
import crypto
import db as dbm

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
DUMMY_HASH = dbm.hash_password("dummy-password-for-constant-time")


def create_app(test_config=None):
    app = Flask(__name__)
    base = os.path.dirname(os.path.abspath(__file__))
    cfg = dict(
        DATA_DIR=os.environ.get("DMS_DATA_DIR", os.path.join(base, "data")),
        KEY_DIR=os.environ.get("DMS_KEY_DIR", os.path.join(base, "keys")),
        MAX_CONTENT_LENGTH=5 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("DMS_HTTPS") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        MAX_FAILED=5,
        LOCK_MINUTES=5,
    )
    if test_config:
        cfg.update(test_config)
    app.config.update(cfg)

    blob_dir = os.path.join(cfg["DATA_DIR"], "blobs")
    os.makedirs(blob_dir, exist_ok=True)
    app.config["DB_PATH"] = os.path.join(cfg["DATA_DIR"], "app.db")
    app.config["HEAD_PATH"] = os.path.join(cfg["DATA_DIR"], "audit_head.txt")
    app.config["BLOB_DIR"] = blob_dir
    app.secret_key = crypto.load_secret_key(app.config["KEY_DIR"])
    app.config["MASTER_KEY"] = crypto.load_master_key(app.config["KEY_DIR"])
    app.config["AUDIT_KEY"] = crypto.load_audit_key(app.config["KEY_DIR"])
    dbm.init_db(app.config["DB_PATH"])

    def blob_path(doc_id):
        return os.path.join(app.config["BLOB_DIR"], f"{doc_id}.bin")

    def write_blob(doc_id, blob):
        tmp = blob_path(doc_id) + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(blob)
        os.replace(tmp, blob_path(doc_id))

    # ---------- request lifecycle ----------
    @app.before_request
    def _before():
        g.db = dbm.connect(app.config["DB_PATH"])
        g.user = None
        uid = session.get("user_id")
        if uid:
            g.user = g.db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if g.user is None:
                session.clear()
        if request.method == "POST":  # CSRF protection
            sent = (request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")).encode()
            expected = session.get("csrf", "").encode()
            if not expected or not secrets.compare_digest(sent, expected):
                abort(400)

    @app.teardown_request
    def _teardown(exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.after_request
    def _headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.context_processor
    def _ctx():
        return {"csrf_token": session.setdefault("csrf", secrets.token_urlsafe(32)),
                "current_user": g.get("user")}

    for code, msg in [(400, "Bad request (or invalid CSRF token)"), (403, "Forbidden"),
                      (404, "Not found"), (409, "Integrity check failed"),
                      (413, "File too large (max 5 MB)")]:
        app.register_error_handler(
            code, lambda e, code=code, msg=msg: (render_template("error.html", code=code, msg=msg), code))

    # ---------- helpers ----------
    def log(action, doc_id=None, detail="", user=None):
        u = user or g.get("user")
        audit.log_event(g.db, app.config["HEAD_PATH"], action, u["id"] if u else None,
                        u["username"] if u else None, doc_id, request.remote_addr, detail,
                        audit_key=app.config["AUDIT_KEY"])

    def login_required(f):
        @wraps(f)
        def wrapper(*a, **k):
            if g.user is None:
                return redirect(url_for("login"))
            return f(*a, **k)
        return wrapper

    def admin_required(f):
        @wraps(f)
        @login_required
        def wrapper(*a, **k):
            if g.user["role"] != "admin":
                log("ACCESS_DENIED", None, f"action=admin_area path={request.path[:60]} reason=not_admin")
                abort(403)
            return f(*a, **k)
        return wrapper

    def check(doc_id, action):
        return authz.authorize(g.db, g.user, doc_id, action, lambda a, d, det: log(a, d, det))

    def load_plaintext(doc):
        """Verify ciphertext digest, decrypt + verify GCM/plaintext hash. Returns bytes or None."""
        try:
            with open(blob_path(doc["id"]), "rb") as fh:
                blob = fh.read()
            if doc["ct_sha256"] and crypto.sha256_hex(blob) != doc["ct_sha256"]:
                raise crypto.IntegrityError("ciphertext hash mismatch")
            pt = crypto.decrypt_document(app.config["MASTER_KEY"], blob, doc["wrapped_dek"], doc["id"])
            if crypto.sha256_hex(pt) != doc["sha256"]:
                raise crypto.IntegrityError("plaintext hash mismatch")
            return pt
        except (FileNotFoundError, crypto.IntegrityError) as exc:
            log("INTEGRITY_FAIL", doc["id"], f"reason={type(exc).__name__}:{str(exc)[:40]}")
            return None

    # ---------- auth ----------
    @app.route("/")
    def index():
        return redirect(url_for("documents" if g.user else "login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            pw = request.form.get("password", "")
            if not USERNAME_RE.match(username) or len(pw) < 10 or len(pw) > 128:
                flash("Username: 3-32 letters/digits/underscore. Password: 10-128 characters.")
                return render_template("register.html")
            try:
                dbm.create_user(g.db, username, pw, "user")
            except sqlite3.IntegrityError:
                flash("Username not available.")
                return render_template("register.html")
            u = g.db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            log("REGISTER", None, "", user=u)
            flash("Account created. Please log in.")
            return redirect(url_for("login"))
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "")[:64]
            pw = request.form.get("password", "")[:128]
            u = g.db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            generic = "Invalid credentials or account temporarily locked."
            if u and u["locked_until"] and u["locked_until"] > dbm.utcnow():
                log("LOGIN_LOCKED", None, "", user=u)
                flash(generic)
                return render_template("login.html")
            ok = dbm.verify_password(u["pw_hash"] if u else DUMMY_HASH, pw) and u is not None
            if not ok:
                if u:
                    fails = u["failed_attempts"] + 1
                    locked = None
                    if fails >= app.config["MAX_FAILED"]:
                        locked, fails = dbm.utcnow(minutes=app.config["LOCK_MINUTES"]), 0
                    g.db.execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
                                 (fails, locked, u["id"]))
                    log("LOGIN_FAIL", None, "known_user", user=u)
                else:
                    log("LOGIN_FAIL", None, "unknown_user")
                flash(generic)
                return render_template("login.html")
            g.db.execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?", (u["id"],))
            session.clear()  # prevent session fixation
            session["user_id"] = u["id"]
            session["csrf"] = secrets.token_urlsafe(32)
            session.permanent = True
            log("LOGIN_OK", None, "", user=u)
            return redirect(url_for("documents"))
        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        log("LOGOUT")
        session.clear()
        return redirect(url_for("login"))

    # ---------- documents ----------
    @app.route("/documents")
    @login_required
    def documents():
        q = request.args.get("q", "").strip()[:64]
        like = f"%{q}%"
        if q:
            owned = g.db.execute(
                "SELECT * FROM documents WHERE owner_id=? AND deleted=0 AND (filename LIKE ? OR id LIKE ?) ORDER BY created_at DESC",
                (g.user["id"], like, like)).fetchall()
            shared = g.db.execute(
                """SELECT d.*, a.role AS share_role, a.expires_at, u.username AS owner_name
                   FROM acl a JOIN documents d ON d.id=a.doc_id JOIN users u ON u.id=d.owner_id
                   WHERE a.user_id=? AND d.deleted=0 AND (a.expires_at IS NULL OR a.expires_at > ?)
                   AND (d.filename LIKE ? OR d.id LIKE ? OR u.username LIKE ?)""",
                (g.user["id"], dbm.utcnow(), like, like, like)).fetchall()
        else:
            owned = g.db.execute("SELECT * FROM documents WHERE owner_id=? AND deleted=0 ORDER BY created_at DESC",
                                 (g.user["id"],)).fetchall()
            shared = g.db.execute(
                """SELECT d.*, a.role AS share_role, a.expires_at, u.username AS owner_name
                   FROM acl a JOIN documents d ON d.id=a.doc_id JOIN users u ON u.id=d.owner_id
                   WHERE a.user_id=? AND d.deleted=0 AND (a.expires_at IS NULL OR a.expires_at > ?)""",
                (g.user["id"], dbm.utcnow())).fetchall()
        return render_template("documents.html", owned=owned, shared=shared, q=q)

    @app.route("/upload", methods=["GET", "POST"])
    @login_required
    def upload():
        if request.method == "POST":
            f = request.files.get("file")
            data = f.read() if f else b""
            if not f or not data:
                flash("Choose a non-empty file.")
                return render_template("upload.html")
            doc_id = str(uuid.uuid4())
            blob, wrapped, digest, ct_digest = crypto.encrypt_document(app.config["MASTER_KEY"], data, doc_id)
            write_blob(doc_id, blob)
            g.db.execute(
                "INSERT INTO documents(id,owner_id,filename,size,sha256,ct_sha256,wrapped_dek,created_at) VALUES (?,?,?,?,?,?,?,?)",
                (doc_id, g.user["id"], secure_filename(f.filename) or "file", len(data), digest, ct_digest, wrapped, dbm.utcnow()))
            log("UPLOAD", doc_id, f"size={len(data)} sha256={digest[:16]}")
            flash("Document encrypted with AES-256-GCM and stored.")
            return redirect(url_for("documents"))
        return render_template("upload.html")

    @app.route("/documents/<doc_id>/download")
    @login_required
    def download(doc_id):
        doc, role = check(doc_id, "download")
        pt = load_plaintext(doc)
        if pt is None:
            abort(409)
        log("DOWNLOAD", doc_id, f"role={role}")
        return send_file(io.BytesIO(pt), as_attachment=True, download_name=doc["filename"],
                         mimetype="application/octet-stream")

    @app.route("/documents/<doc_id>/verify", methods=["POST"])
    @login_required
    def verify(doc_id):
        doc, _ = check(doc_id, "verify")
        pt = load_plaintext(doc)
        log("VERIFY", doc_id, "ok" if pt is not None else "FAILED")
        flash("Integrity OK: document is unmodified." if pt is not None
              else "INTEGRITY FAILURE: stored document was modified or is unreadable!")
        return redirect(url_for("documents"))

    @app.route("/documents/<doc_id>/replace", methods=["POST"])
    @login_required
    def replace(doc_id):
        doc, role = check(doc_id, "replace")
        f = request.files.get("file")
        data = f.read() if f else b""
        if not data:
            flash("Choose a non-empty file.")
            return redirect(url_for("documents"))
        blob, wrapped, digest, ct_digest = crypto.encrypt_document(app.config["MASTER_KEY"], data, doc_id)  # fresh DEK
        write_blob(doc_id, blob)
        g.db.execute("UPDATE documents SET wrapped_dek=?, sha256=?, ct_sha256=?, size=? WHERE id=?",
                     (wrapped, digest, ct_digest, len(data), doc_id))
        log("REPLACE", doc_id, f"role={role} size={len(data)} sha256={digest[:16]}")
        flash("Document updated.")
        return redirect(url_for("documents"))

    @app.route("/documents/<doc_id>/delete", methods=["POST"])
    @login_required
    def delete(doc_id):
        doc, _ = check(doc_id, "delete")
        try:
            os.remove(blob_path(doc_id))
        except FileNotFoundError:
            pass
        # crypto-shredding: destroy wrapped key too
        g.db.execute("UPDATE documents SET deleted=1, wrapped_dek=NULL WHERE id=?", (doc_id,))
        g.db.execute("DELETE FROM acl WHERE doc_id=?", (doc_id,))
        log("DELETE", doc_id)
        flash("Document deleted.")
        return redirect(url_for("documents"))

    # ---------- sharing ----------
    @app.route("/documents/<doc_id>/share", methods=["GET", "POST"])
    @login_required
    def share(doc_id):
        doc, _ = check(doc_id, "share")
        if request.method == "POST":
            target = g.db.execute("SELECT id, username FROM users WHERE username=?",
                                  (request.form.get("username", ""),)).fetchone()
            role = request.form.get("role")
            hours = request.form.get("expires_hours", "").strip()
            if target is None or target["id"] == g.user["id"] or role not in ("viewer", "editor"):
                flash("Invalid share request.")
                return redirect(url_for("share", doc_id=doc_id))
            expires = None
            if hours:
                if not hours.isdigit() or not 1 <= int(hours) <= 720:
                    flash("Expiry must be 1-720 hours.")
                    return redirect(url_for("share", doc_id=doc_id))
                expires = dbm.utcnow(hours=int(hours))
            g.db.execute("INSERT OR REPLACE INTO acl(doc_id,user_id,role,expires_at,granted_by) VALUES (?,?,?,?,?)",
                         (doc_id, target["id"], role, expires, g.user["id"]))
            log("SHARE", doc_id, f"to={target['username']} role={role} expires={expires}")
            flash("Shared.")
            return redirect(url_for("share", doc_id=doc_id))
        grants = g.db.execute("SELECT a.*, u.username FROM acl a JOIN users u ON u.id=a.user_id WHERE a.doc_id=?",
                              (doc_id,)).fetchall()
        return render_template("share.html", doc=doc, grants=grants)

    @app.route("/documents/<doc_id>/revoke/<int:user_id>", methods=["POST"])
    @login_required
    def revoke(doc_id, user_id):
        check(doc_id, "revoke")
        g.db.execute("DELETE FROM acl WHERE doc_id=? AND user_id=?", (doc_id, user_id))
        log("REVOKE", doc_id, f"user_id={user_id}")
        flash("Access revoked.")
        return redirect(url_for("share", doc_id=doc_id))

    # ---------- admin (no access to document contents) ----------
    @app.route("/admin")
    @admin_required
    def admin():
        rows = g.db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200").fetchall()
        users = g.db.execute("SELECT id, username, role, failed_attempts, locked_until, created_at FROM users").fetchall()
        denials = g.db.execute(
            "SELECT username, COUNT(*) c FROM audit WHERE action='ACCESS_DENIED' GROUP BY user_id HAVING c>=3").fetchall()
        fail_ips = g.db.execute(
            "SELECT ip, COUNT(*) c FROM audit WHERE action='LOGIN_FAIL' GROUP BY ip HAVING c>=3").fetchall()
        integ = g.db.execute("SELECT COUNT(*) c FROM audit WHERE action='INTEGRITY_FAIL'").fetchone()["c"]
        log("ADMIN_VIEW_AUDIT")
        return render_template("admin.html", rows=rows, users=users, denials=denials,
                               fail_ips=fail_ips, integ=integ)

    @app.route("/admin/verify", methods=["POST"])
    @admin_required
    def admin_verify():
        ok, msg, bad = audit.verify_chain(g.db, app.config["HEAD_PATH"], audit_key=app.config["AUDIT_KEY"])
        log("AUDIT_VERIFY", None, "ok" if ok else f"FAILED bad_id={bad}")
        flash(("OK: " if ok else "TAMPERING DETECTED: ") + msg)
        return redirect(url_for("admin"))

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False)
