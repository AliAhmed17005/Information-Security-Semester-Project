# SecureDocs – Secure Document Management System (CS3002 Semester Project)

**Team Members (FAST-NUCES Chiniot–Faisalabad):**
- **Ali Ahmed** (`22F-0505`)
- **Muhammad Umer** (`22F-3089`)

**Repository:** https://github.com/AliAhmed17005/Information-Security-Semester-Project

Flask + SQLite prototype with envelope encryption (AES-256-GCM), per-document access control,
expiring/revocable sharing and a tamper-evident hash-chained audit log.

## Setup (Windows / Linux / macOS)
```bash
python -m venv venv
venv\Scripts\activate          # Windows   (Linux/macOS: source venv/bin/activate)
pip install -r requirements.txt
python seed.py                 # creates DEMO accounts (test data only)
python app.py                  # http://127.0.0.1:5000
```
Demo accounts (test data, not real secrets): `admin / Admin-Demo-Pass-1!`, `alice / Alice-Demo-Pass-1!`,
`bob / Bob-Demo-Pass-123!`, `carol / Carol-Demo-Pass-1!`.

Keys are auto-generated into `keys/` on first run (dev). In production set `DMS_MASTER_KEY` / `DMS_SECRET_KEY`
(see `.env.example`) and keep keys on a different volume than `data/`.

## Run security tests (Part 3 evidence)
```bash
python -m unittest -v tests.test_security 2>&1 | tee docs/test_output.txt
```
On Windows PowerShell: `python -m unittest -v tests.test_security *> docs\test_output.txt`

## Key rotation
`python rotate_key.py` (app stopped) re-wraps every document key under a new master key.

## Layout
| File | Purpose |
|---|---|
| app.py | routes, sessions, CSRF, security headers |
| crypto.py | AES-256-GCM envelope encryption (`cryptography` library) |
| authz.py | `authorize()` – RBAC + document ACL, called on every document route |
| audit.py | hash-chained append-only audit log + verification |
| db.py | schema, append-only triggers |
| tests/test_security.py | the 7 required attack scenarios + extras |
| docs/diagrams/ | architecture, envelope crypto lifecycle & access-control diagrams |
| docs/screenshots/ | live application & security testing screenshots |
| docs/22F-0505_22F-3089_IS_Project.* | complete project report (DOCX & PDF) |

## Libraries / references
Flask (BSD-3), Werkzeug (scrypt password hashing), `cryptography` (AES-GCM), SQLite, unittest.
Concepts: NIST SP 800-38D (GCM), NIST SP 800-57 (key management), OWASP ASVS and Cheat Sheets (sessions, CSRF, password storage, logging).
