"""Master-key rotation: re-wrap every DEK under a new master key. Blobs are untouched.
Usage: python rotate_key.py   (uses keys/master.key; app must be stopped)"""
import base64, os, shutil
import crypto, db as dbm
import app as appmod

a = appmod.create_app()
key_path = os.path.join(a.config["KEY_DIR"], "master.key")
old = a.config["MASTER_KEY"]
new = os.urandom(32)
conn = dbm.connect(a.config["DB_PATH"])
conn.execute("BEGIN IMMEDIATE")
n = 0
for d in conn.execute("SELECT id, wrapped_dek FROM documents WHERE deleted=0").fetchall():
    conn.execute("UPDATE documents SET wrapped_dek=? WHERE id=?",
                 (crypto.rewrap_dek(old, new, d["wrapped_dek"], d["id"]), d["id"]))
    n += 1
shutil.copy(key_path, key_path + ".old")
with open(key_path, "wb") as fh:
    fh.write(base64.b64encode(new))
conn.execute("COMMIT")
print(f"Re-wrapped {n} document keys. Old key saved as master.key.old - destroy it once verified.")
