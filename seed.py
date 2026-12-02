"""Create demo accounts (TEST DATA ONLY - not real secrets)."""
import sys
import app as appmod
import db as dbm

DEMO = [("admin", "Admin-Demo-Pass-1!", "admin"),
        ("alice", "Alice-Demo-Pass-1!", "user"),
        ("bob", "Bob-Demo-Pass-123!", "user"),
        ("carol", "Carol-Demo-Pass-1!", "user")]

a = appmod.create_app()
conn = dbm.connect(a.config["DB_PATH"])
for name, pw, role in DEMO:
    try:
        dbm.create_user(conn, name, pw, role)
        print(f"created {role:5} {name} / {pw}")
    except Exception:
        print(f"exists  {name}")
