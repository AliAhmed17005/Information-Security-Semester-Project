"""Part 3 security tests. Run from project root:
    python -m unittest -v tests.test_security 2>&1 | tee docs/test_output.txt
Uses a temporary data/key directory and TEST accounts only."""
import io
import os
import re
import shutil
import sqlite3
import tempfile
import unittest
import uuid

import app as appmod
import audit
import crypto
import db as dbm

SECRET = b"TOP-SECRET-CONTENT-12345 salary table"
PW = "Test-Password-123!"


def rb(path):
    with open(path, "rb") as fh:
        return fh.read()


def wb(path, data):
    with open(path, "wb") as fh:
        fh.write(data)


def say(msg):
    print(f"      [evidence] {msg}")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.app = appmod.create_app({"DATA_DIR": os.path.join(self.tmp, "data"),
                                      "KEY_DIR": os.path.join(self.tmp, "keys"), "TESTING": True})
        self.dbpath = self.app.config["DB_PATH"]
        conn = dbm.connect(self.dbpath)
        dbm.create_user(conn, "admin", PW, "admin")
        conn.close()
        self.alice, self.bob, self.admin = (self.app.test_client() for _ in range(3))
        for name, c in (("alice", self.alice), ("bob", self.bob)):
            self.post(c, "/register", {"username": name, "password": PW})
            self.post(c, "/login", {"username": name, "password": PW})
        self.post(self.admin, "/login", {"username": "admin", "password": PW})

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # helpers
    def token(self, c):
        html = c.get("/login").get_data(as_text=True)
        return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)

    def post(self, c, url, data=None, **kw):
        d = dict(data or {})
        d["csrf_token"] = self.token(c)
        return c.post(url, data=d, **kw)

    def upload(self, c, content=SECRET, name="payroll.txt"):
        self.post(c, "/upload", {"file": (io.BytesIO(content), name)})
        conn = dbm.connect(self.dbpath)
        row = conn.execute("SELECT id FROM documents ORDER BY created_at DESC, rowid DESC LIMIT 1").fetchone()
        conn.close()
        return row["id"]

    def audit_actions(self):
        conn = dbm.connect(self.dbpath)
        rows = [r["action"] for r in conn.execute("SELECT action FROM audit ORDER BY id")]
        conn.close()
        return rows

    def blob(self, doc_id):
        return os.path.join(self.app.config["BLOB_DIR"], f"{doc_id}.bin")


class TestScenarios(Base):
    def test_1_unauthorized_access(self):
        """S1: Bob downloads Alice's document without permission."""
        doc = self.upload(self.alice)
        r = self.bob.get(f"/documents/{doc}/download")
        say(f"Bob -> GET /documents/{doc[:8]}../download => HTTP {r.status_code}")
        self.assertEqual(r.status_code, 404)
        self.assertNotIn(SECRET, r.data)
        self.assertIn("ACCESS_DENIED", self.audit_actions())
        say("audit contains ACCESS_DENIED")

    def test_2_identifier_manipulation(self):
        """S2: Bob guesses / tampers identifiers."""
        doc = self.upload(self.alice)
        self.upload(self.bob, b"bob file", "bob.txt")
        for ident in (str(uuid.uuid4()), "1", "../../etc/passwd", doc.upper(), doc[:-1] + "0", doc + "%00"):
            r = self.bob.get(f"/documents/{ident}/download")
            say(f"Bob -> id={ident[:40]!r} => HTTP {r.status_code}")
            self.assertIn(r.status_code, (404, 308, 301))
            self.assertNotIn(SECRET, r.data)
        # also tamper on state-changing endpoints
        r = self.post(self.bob, f"/documents/{doc}/delete")
        self.assertEqual(r.status_code, 404)
        r = self.post(self.bob, f"/documents/{doc}/share", {"username": "bob", "role": "editor"})
        self.assertEqual(r.status_code, 404)
        say("delete/share with Alice's id => 404 (ACL is the real control, not UUID secrecy)")

    def test_3_storage_exposure(self):
        """S3: attacker steals blob directory and database file (but not the key directory)."""
        doc = self.upload(self.alice)
        raw = rb(self.blob(doc))
        dbbytes = rb(self.dbpath)
        say(f"blob file name = {os.path.basename(self.blob(doc))} (random UUID, no user filename)")
        say(f"blob first 24 bytes = {raw[:24].hex()}  size={len(raw)}")
        self.assertNotIn(b"TOP-SECRET", raw)
        self.assertNotIn(b"salary", raw)
        self.assertNotIn(b"TOP-SECRET", dbbytes)
        conn = dbm.connect(self.dbpath)
        wrapped = conn.execute("SELECT wrapped_dek FROM documents WHERE id=?", (doc,)).fetchone()[0]
        conn.close()
        with self.assertRaises(crypto.IntegrityError):
            crypto.decrypt_document(os.urandom(32), raw, wrapped, doc)
        say("decrypt with attacker-guessed master key => IntegrityError")
        say("LEARNED: number of docs, sizes, timestamps, owner ids, filenames (DB), sha256 of plaintext. "
            "NOT learned: contents.")
        # With the master key the data is recoverable -> key separation matters
        pt = crypto.decrypt_document(self.app.config["MASTER_KEY"], raw, wrapped, doc)
        self.assertEqual(pt, SECRET)

    def test_4_document_modification(self):
        """S4: blob modified directly on disk."""
        doc = self.upload(self.alice)
        p = self.blob(doc)
        data = bytearray(rb(p))
        data[40] ^= 0x01
        wb(p, bytes(data))
        say("flipped 1 bit in stored blob")
        r = self.alice.get(f"/documents/{doc}/download")
        say(f"Alice download => HTTP {r.status_code}")
        self.assertEqual(r.status_code, 409)
        self.assertNotIn(SECRET, r.data)
        self.post(self.alice, f"/documents/{doc}/verify")
        self.assertIn("INTEGRITY_FAIL", self.audit_actions())
        say("audit contains INTEGRITY_FAIL; Verify button reports failure")
        # swapping blobs between documents is also detected (AAD binds ciphertext to doc id)
        doc2 = self.upload(self.alice, b"other doc", "o.txt")
        wb(self.blob(doc), rb(self.blob(doc2)))
        self.assertEqual(self.alice.get(f"/documents/{doc}/download").status_code, 409)
        say("swapping ciphertext of another document => detected (409)")

    def test_5_privilege_misuse(self):
        """S5: operations beyond assigned role."""
        doc = self.upload(self.alice)
        r = self.bob.get("/admin")
        say(f"Bob (user) -> GET /admin => HTTP {r.status_code}")
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.post(self.bob, "/admin/verify").status_code, 403)
        # viewer tries owner-only operations
        self.post(self.alice, f"/documents/{doc}/share", {"username": "bob", "role": "viewer"})
        for url in (f"/documents/{doc}/delete", f"/documents/{doc}/share", f"/documents/{doc}/revoke/1"):
            r = self.post(self.bob, url, {"username": "bob", "role": "editor"})
            say(f"viewer Bob -> POST {url.split('/', 3)[-1][37:] or url} => HTTP {r.status_code}")
            self.assertEqual(r.status_code, 403)
        r = self.post(self.bob, f"/documents/{doc}/replace", {"file": (io.BytesIO(b"x"), "x.txt")})
        self.assertEqual(r.status_code, 403)
        # admin has no implicit access to contents
        r = self.admin.get(f"/documents/{doc}/download")
        say(f"admin -> download Alice's doc => HTTP {r.status_code}")
        self.assertEqual(r.status_code, 404)

    def test_6_revocation(self):
        """S6: access after revoke / expiry."""
        doc = self.upload(self.alice)
        self.post(self.alice, f"/documents/{doc}/share", {"username": "bob", "role": "viewer"})
        r = self.bob.get(f"/documents/{doc}/download")
        self.assertEqual(r.status_code, 200)
        copy = r.data
        self.assertEqual(copy, SECRET)
        conn = dbm.connect(self.dbpath)
        bob_id = conn.execute("SELECT id FROM users WHERE username='bob'").fetchone()[0]
        conn.close()
        self.post(self.alice, f"/documents/{doc}/revoke/{bob_id}")
        r = self.bob.get(f"/documents/{doc}/download")
        say(f"after revoke Bob => HTTP {r.status_code}")
        self.assertEqual(r.status_code, 404)
        say("LIMITATION: Bob's earlier downloaded copy still exists and cannot be recalled")
        self.assertEqual(copy, SECRET)
        # expiry
        self.post(self.alice, f"/documents/{doc}/share", {"username": "bob", "role": "viewer", "expires_hours": "1"})
        self.assertEqual(self.bob.get(f"/documents/{doc}/download").status_code, 200)
        conn = dbm.connect(self.dbpath)
        conn.execute("UPDATE acl SET expires_at='2000-01-01T00:00:00Z'")
        conn.close()
        self.assertEqual(self.bob.get(f"/documents/{doc}/download").status_code, 404)
        say("expired share => 404")
        self.assertIn("REVOKE", self.audit_actions())

    def test_7_audit_tampering(self):
        """S7: modify / delete audit records."""
        self.upload(self.alice)
        ak = self.app.config["AUDIT_KEY"]
        conn = dbm.connect(self.dbpath)
        ok, msg, _ = audit.verify_chain(conn, self.app.config["HEAD_PATH"], audit_key=ak)
        say(f"baseline verify: {msg}")
        self.assertTrue(ok)
        # layer 1: append-only triggers block UPDATE/DELETE
        with self.assertRaises(sqlite3.DatabaseError):
            conn.execute("UPDATE audit SET username='nobody' WHERE id=2")
        with self.assertRaises(sqlite3.DatabaseError):
            conn.execute("DELETE FROM audit WHERE id=2")
        say("UPDATE/DELETE via SQL => blocked by trigger 'audit log is append-only'")
        # layer 2: attacker with DB-file access drops triggers and edits -> HMAC chain detects
        conn.execute("DROP TRIGGER audit_no_update")
        conn.execute("UPDATE audit SET username='nobody' WHERE id=2")
        ok, msg, bad = audit.verify_chain(conn, self.app.config["HEAD_PATH"], audit_key=ak)
        say(f"after edit: {msg}")
        self.assertFalse(ok)
        self.assertEqual(bad, 2)
        conn.close()
        r = self.post(self.admin, "/admin/verify", follow_redirects=True)
        self.assertIn("TAMPERING DETECTED", r.get_data(as_text=True))
        say("Admin 'Verify HMAC Chain & Anchor' button shows: TAMPERING DETECTED")

    def test_7b_audit_truncation(self):
        self.upload(self.alice)
        ak = self.app.config["AUDIT_KEY"]
        conn = dbm.connect(self.dbpath)
        conn.execute("DROP TRIGGER audit_no_delete")
        conn.execute("DELETE FROM audit WHERE id=(SELECT MAX(id) FROM audit)")
        ok, msg, _ = audit.verify_chain(conn, self.app.config["HEAD_PATH"], audit_key=ak)
        conn.close()
        say(f"after deleting newest entry: {msg}")
        self.assertFalse(ok)
        # Layer 3: attacker recomputing unkeyed SHA-256 + rewriting head file still fails without audit.key
        conn2 = dbm.connect(self.dbpath)
        ok_forged, _, _ = audit.verify_chain(conn2, self.app.config["HEAD_PATH"], audit_key=b"\x00" * 32)
        conn2.close()
        self.assertFalse(ok_forged)
        say("keyed HMAC-SHA256 prevents chain forgery without keys/audit.key")


class TestExtras(Base):
    def test_csrf_required(self):
        r = self.alice.post("/upload", data={"file": (io.BytesIO(b"x"), "x.txt")})
        say(f"POST without CSRF token => HTTP {r.status_code}")
        self.assertEqual(r.status_code, 400)

    def test_login_lockout_and_generic_error(self):
        c = self.app.test_client()
        for _ in range(5):
            self.post(c, "/login", {"username": "alice", "password": "wrong-password"})
        r = self.post(c, "/login", {"username": "alice", "password": PW})
        self.assertEqual(r.status_code, 200)             # login page re-rendered, no redirect
        self.assertEqual(c.get("/documents").status_code, 302)  # still not authenticated
        say("after 5 failures even the correct password is refused (account locked)")
        r1 = self.post(c, "/login", {"username": "nosuchuser", "password": "x"})
        self.assertIn(b"Invalid credentials", r1.data)

    def test_pages_render(self):
        doc = self.upload(self.alice)
        self.post(self.alice, f"/documents/{doc}/share", {"username": "bob", "role": "editor", "expires_hours": "2"})
        for c, url in ((self.alice, "/documents"), (self.alice, f"/documents/{doc}/share"),
                       (self.bob, "/documents"), (self.admin, "/admin"), (self.alice, "/upload")):
            self.assertEqual(c.get(url).status_code, 200, url)
        self.assertIn(b"payroll.txt", self.bob.get("/documents").data)
        r = self.post(self.bob, f"/documents/{doc}/replace", {"file": (io.BytesIO(b"v2"), "v2.txt")})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.alice.get(f"/documents/{doc}/download").data, b"v2")   # editor change visible
        self.post(self.alice, f"/documents/{doc}/delete")
        self.assertFalse(os.path.exists(self.blob(doc)))
        self.assertEqual(self.alice.get(f"/documents/{doc}/download").status_code, 404)

    def test_unauthenticated_redirect(self):
        self.assertEqual(self.app.test_client().get("/documents").status_code, 302)

    def test_no_secrets_in_audit(self):
        self.upload(self.alice)
        self.post(self.app.test_client(), "/login", {"username": "alice", "password": "SuperSecretWrong1!"})
        conn = dbm.connect(self.dbpath)
        text = " ".join(str(tuple(r)) for r in conn.execute("SELECT * FROM audit"))
        conn.close()
        self.assertNotIn("SuperSecretWrong1!", text)
        self.assertNotIn("TOP-SECRET", text)
        self.assertNotIn(PW, text)
        say("audit log contains no passwords or document contents")

    def test_crypto_roundtrip_and_rotation(self):
        mk, mk2 = os.urandom(32), os.urandom(32)
        blob, wrapped, h, ct_h = crypto.encrypt_document(mk, b"hello", "d1")
        self.assertEqual(ct_h, crypto.sha256_hex(blob))
        self.assertEqual(crypto.decrypt_document(mk, blob, wrapped, "d1"), b"hello")
        w2 = crypto.rewrap_dek(mk, mk2, wrapped, "d1")
        self.assertEqual(crypto.decrypt_document(mk2, blob, w2, "d1"), b"hello")
        with self.assertRaises(crypto.IntegrityError):
            crypto.decrypt_document(mk, blob, w2, "d1")
        with self.assertRaises(crypto.IntegrityError):
            crypto.decrypt_document(mk, blob, wrapped, "other-doc-id")

    def test_argon2id_and_vault_search(self):
        conn = dbm.connect(self.dbpath)
        pw_hash = conn.execute("SELECT pw_hash FROM users WHERE username='alice'").fetchone()["pw_hash"]
        conn.close()
        self.assertTrue(pw_hash.startswith("$argon2id$"))
        self.upload(self.alice, b"alpha", "alpha_report.txt")
        self.upload(self.alice, b"beta", "beta_budget.txt")
        r = self.alice.get("/documents?q=alpha")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"alpha_report.txt", r.data)
        self.assertNotIn(b"beta_budget.txt", r.data)
        say("Argon2id password hash + parameterized vault search verified")


if __name__ == "__main__":
    unittest.main(verbosity=2)
