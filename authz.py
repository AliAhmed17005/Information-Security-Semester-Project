"""Authorization: RBAC (admin/user) + per-document DAC (owner/editor/viewer).

authorize() is called on EVERY document route. Deny by default.
Users without access get 404 (do not reveal existence); insufficient role gets 403.
Admins have NO implicit access to document contents (least privilege).
"""
from flask import abort

import db as dbm

PERMS = {
    "owner":  {"read", "download", "replace", "share", "revoke", "delete", "verify"},
    "editor": {"read", "download", "replace", "verify"},
    "viewer": {"read", "download", "verify"},
}


def role_for(conn, user, doc):
    if doc["owner_id"] == user["id"]:
        return "owner"
    row = conn.execute("SELECT role, expires_at FROM acl WHERE doc_id=? AND user_id=?",
                       (doc["id"], user["id"])).fetchone()
    if row is None:
        return None
    if row["expires_at"] and row["expires_at"] <= dbm.utcnow():
        return None  # share expired
    return row["role"]


def authorize(conn, user, doc_id, action, log):
    doc = conn.execute("SELECT * FROM documents WHERE id=? AND deleted=0", (doc_id,)).fetchone()
    role = role_for(conn, user, doc) if doc else None
    if role is None:
        log("ACCESS_DENIED", doc_id, f"action={action} reason=no_access")
        abort(404)
    if action not in PERMS[role]:
        log("ACCESS_DENIED", doc_id, f"action={action} role={role} reason=insufficient_role")
        abort(403)
    return doc, role
