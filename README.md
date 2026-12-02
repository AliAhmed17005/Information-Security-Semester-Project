# SecureDocs – Secure Document Management System (CS3002 Semester Project)

**Team Members (FAST-NUCES Chiniot–Faisalabad):**
- **Ali Ahmed** (`22F-0505`)
- **Muhammad Umer** (`22F-3089`)

**Repository:** https://github.com/AliAhmed17005/Information-Security-Semester-Project

Flask + SQLite vault with **AES-256-GCM envelope encryption**, **dual SHA-256 seals** (ciphertext + plaintext), **Argon2id password hashing**, **RBAC + per-document ACL** (expiring & immediately revocable), and a **tamper-evident HMAC-SHA256 hash-chained audit ledger**.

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

Keys are auto-generated into `keys/` on first run (dev). In production set `DMS_MASTER_KEY`,
`DMS_SECRET_KEY`, and `DMS_AUDIT_KEY` (see `.env.example`) and keep keys on a different volume than `data/`.

## Run security tests (Part 3 evidence)
```bash
python -m unittest -v tests.test_security 2>&1 | tee docs/test_output.txt
```
On Windows PowerShell: `cmd /c "venv\Scripts\python.exe -m unittest -v tests.test_security > docs\test_output.txt 2>&1"`

## Key rotation
`python rotate_key.py` (app stopped) re-wraps every document key under a new master key.

## Layout
| File | Purpose |
|---|---|
| `app.py` | routes, vault search, sessions, CSRF, lockout, security headers |
| `crypto.py` | AES-256-GCM envelope encryption & dual SHA-256 (`cryptography`) |
| `authz.py` | `authorize()` – RBAC + document ACL, called on every document route |
| `audit.py` | keyed HMAC-SHA256 hash-chained append-only audit log + verification |
| `db.py` | schema, Argon2id hashing (`argon2-cffi`), append-only triggers |
| `tests/test_security.py` | 15 tests covering Scenarios S1–S7 + extras |
| `docs/diagrams/` | architecture, ER schema, envelope crypto lifecycle & access-control diagrams |
| `docs/screenshots/` | live application & security testing screenshots |
| `docs/22F-0505_22F-3089_IS_Project.*` | complete project report (DOCX & PDF) |

## Libraries / references
Flask (BSD-3), `argon2-cffi` (Argon2id, RFC 9106), `cryptography` (AES-GCM), Werkzeug, SQLite, unittest.
Concepts: NIST SP 800-38D (GCM), NIST SP 800-57 (key management), RFC 2104 (HMAC), OWASP ASVS & Cheat Sheets.
