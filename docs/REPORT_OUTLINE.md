# Report outline – write in YOUR OWN WORDS (facts below come from the implementation)
File name: Roll#01_Roll#02_IS_Project.docx   (use your real roll numbers)

## 0. Title page, group members, references (cite Flask, cryptography, Werkzeug, NIST SP 800-38D / 800-57, OWASP)

## 1. System architecture diagram (draw in draw.io / PowerPoint)
Browser -> Flask app (auth, CSRF, authorize(), crypto, audit) -> {SQLite DB: users/documents/acl/audit}, {blobs/: ciphertext only}, {keys/: master.key + session.key, separate trust zone}.
Upload flow: file -> server memory -> AES-GCM encrypt -> blob file; wrapped DEK + metadata -> DB; audit event.
Trust boundaries: (1) browser<->server (needs HTTPS), (2) app<->storage (DB+blobs untrusted at rest), (3) app<->key store.

## 2. Threat model (table: Asset | Threat (STRIDE) | Mitigation | Residual risk)
Assets: document contents, DEKs/master key, credentials, ACL, audit log.
Threats: unauthorized access, IDOR, stolen disk/DB, blob tampering, privilege escalation, CSRF, session fixation,
brute force, audit tampering, curious admin, share-link leakage, compromised server (out of scope -> say so).

## 3. Database & storage design
users(pw_hash scrypt, role, lockout) | documents(uuid, owner, filename, size, sha256, wrapped_dek) | acl(doc,user,role,expiry) | audit(chain).
Blobs: random UUID file name, ciphertext only. Keys: separate directory / env var.
Attacker gets blobs -> ciphertext + sizes. Gets DB -> metadata + wrapped keys (useless without master key).
Known leak: filename/size/timestamps in DB (limitation; fix = encrypt metadata).

## 4. Cryptographic design
AES-256-GCM (confidentiality + integrity), random per-document DEK, DEK wrapped under master KEK, AAD = document id (blocks ciphertext swapping),
SHA-256 of plaintext for user-visible verification, scrypt for passwords (memory-hard, salted), CSPRNG for keys/nonces.
Lifecycle: generate -> wrap -> store -> unwrap in memory -> rotate (rotate_key.py) -> destroy (delete = crypto-shredding: wrapped DEK nulled).
Trust assumption: the SERVER is trusted (not end-to-end encrypted). Client vs server: TLS client<->server; document crypto on server.
Discuss alternatives (RSA/hybrid per-user wrapping, signatures, client-side encryption) and why not chosen (time, key recovery, complexity).
Lost/compromised credentials: password reset (documents unaffected because keys are not derived from passwords - trade-off);
compromised master key -> rotate + re-encrypt if blobs were also stolen.

## 5. Access-control design
Global RBAC: admin / user. Per-document DAC: owner / editor / viewer (see authz.PERMS table).
Every document route calls authorize(); deny by default; 404 = no access (no existence leak), 403 = insufficient role.
Admin: manage users + read audit, NO implicit document access (least privilege).
Sessions: signed HttpOnly SameSite cookie, 30 min, CSRF token, session.clear() on login (fixation).
Alternatives: pure RBAC, ABAC (too heavy), ACL-only.

## 6. Security testing report
One subsection per scenario S1-S7: Threat & asset | Steps | Expected | Actual | Evidence | Limitation.
Evidence = lines from docs/test_output.txt + screenshots (admin audit page, tamper-detected message, 404 pages, hex view of a blob file).
Extras: CSRF, lockout, no secrets in logs, crypto round-trip/rotation.

## 7. Design decision records (>= 5): Problem | Alternatives | Decision & justification | IS concepts | Limitations
DR1 Storage & protection: encrypt-before-store, separate blobs/DB/keys (alt: plaintext + FS permissions, DB BLOBs, client-side encryption).
DR2 Crypto & keys: envelope AES-256-GCM (alt: AES-CBC+HMAC, RSA per user, Fernet, password-derived keys).
DR3 AuthN/AuthZ: scrypt + lockout + RBAC/DAC (alt: ABAC, JWT, OAuth, bcrypt/argon2).
DR4 Sharing & revocation: in-app ACL with expiry, no public links (alt: signed URLs, per-user key wrapping).
DR5 Audit: append-only triggers + hash chain + head anchor, no sensitive data logged (alt: plain log file, syslog/SIEM, blockchain).

## 8. Limitations & future work
No E2EE; TLS not enforced in dev; one master key in a file; head anchor is local; no MFA; filenames visible in DB; downloaded copies cannot be recalled.
