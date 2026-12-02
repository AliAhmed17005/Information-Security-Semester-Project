"""Tamper-evident audit log: append-only table + SHA-256 hash chain + external head anchor."""
import hashlib
import json
import os

import db as dbm

GENESIS = "0" * 64


def _digest(prev, ts, user_id, username, action, doc_id, ip, detail):
    payload = json.dumps([prev, ts, user_id, username, action, doc_id, ip, detail],
                         separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode()).hexdigest()


def log_event(conn, head_path, action, user_id=None, username=None, doc_id=None, ip=None, detail=""):
    """Append an event. NEVER pass passwords, keys or document contents in `detail`."""
    doc_id = None if doc_id is None else str(doc_id)[:64]
    detail = str(detail)[:200]
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else GENESIS
        ts = dbm.utcnow()
        h = _digest(prev, ts, user_id, username, action, doc_id, ip, detail)
        cur = conn.execute(
            "INSERT INTO audit(ts,user_id,username,action,doc_id,ip,detail,prev_hash,hash) VALUES (?,?,?,?,?,?,?,?,?)",
            (ts, user_id, username, action, doc_id, ip, detail, prev, h))
        new_id = cur.lastrowid
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    tmp = head_path + ".tmp"
    with open(tmp, "w") as fh:
        fh.write(f"{new_id}:{h}")
    os.replace(tmp, head_path)


def verify_chain(conn, head_path):
    """Returns (ok: bool, message: str, bad_id: int|None)."""
    prev = GENESIS
    last_id, last_hash = 0, GENESIS
    for r in conn.execute("SELECT * FROM audit ORDER BY id ASC"):
        expected = _digest(r["prev_hash"], r["ts"], r["user_id"], r["username"], r["action"],
                           r["doc_id"], r["ip"], r["detail"])
        if r["prev_hash"] != prev or r["hash"] != expected:
            return False, f"Chain broken at entry #{r['id']} (record modified or earlier record removed)", r["id"]
        prev = r["hash"]
        last_id, last_hash = r["id"], r["hash"]
    if os.path.exists(head_path):
        with open(head_path) as fh:
            anchor = fh.read().strip()
        if anchor != f"{last_id}:{last_hash}":
            return False, "Head anchor mismatch: entries were truncated/removed from the end of the log", None
    return True, f"Audit chain intact ({last_id} entries verified)", None
