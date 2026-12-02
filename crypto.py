"""Cryptographic module. Uses ONLY the `cryptography` library (no custom crypto).

Envelope encryption:
  * Each document gets a fresh random 256-bit DEK (data-encryption key).
  * Document is encrypted with AES-256-GCM (authenticated encryption);
    AAD binds the ciphertext to its document id.
  * The DEK is wrapped (AES-256-GCM) under a master key (KEK) that is kept
    OUTSIDE the database and blob directory.
"""
import base64
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"DMS1"


class IntegrityError(Exception):
    """Raised when authentication of ciphertext fails (tampering / wrong key)."""


def _load_or_create(key_dir, filename, env_name):
    env = os.environ.get(env_name)
    if env:
        key = base64.b64decode(env)
    else:
        path = os.path.join(key_dir, filename)
        if os.path.exists(path):
            with open(path, "rb") as fh:
                key = base64.b64decode(fh.read())
        else:
            os.makedirs(key_dir, exist_ok=True)
            key = os.urandom(32)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(base64.b64encode(key))
    if len(key) != 32:
        raise ValueError(f"{filename}: key must be 32 bytes")
    return key


def load_master_key(key_dir):
    return _load_or_create(key_dir, "master.key", "DMS_MASTER_KEY")


def load_secret_key(key_dir):
    return _load_or_create(key_dir, "session.key", "DMS_SECRET_KEY")


def load_audit_key(key_dir):
    return _load_or_create(key_dir, "audit.key", "DMS_AUDIT_KEY")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encrypt_document(master_key: bytes, plaintext: bytes, doc_id: str):
    """Returns (blob, wrapped_dek, plaintext_sha256_hex, ciphertext_sha256_hex)."""
    dek = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ct = AESGCM(dek).encrypt(nonce, plaintext, b"doc:" + doc_id.encode())
    blob = MAGIC + nonce + ct
    wrap_nonce = os.urandom(12)
    wrapped = wrap_nonce + AESGCM(master_key).encrypt(wrap_nonce, dek, b"dek:" + doc_id.encode())
    return blob, wrapped, sha256_hex(plaintext), sha256_hex(blob)


def decrypt_document(master_key: bytes, blob: bytes, wrapped_dek: bytes, doc_id: str) -> bytes:
    try:
        if wrapped_dek is None or not blob.startswith(MAGIC) or len(blob) < 4 + 12 + 16:
            raise IntegrityError("malformed blob or missing key")
        dek = AESGCM(master_key).decrypt(wrapped_dek[:12], wrapped_dek[12:], b"dek:" + doc_id.encode())
        nonce, ct = blob[4:16], blob[16:]
        return AESGCM(dek).decrypt(nonce, ct, b"doc:" + doc_id.encode())
    except InvalidTag as exc:
        raise IntegrityError("authentication failed") from exc


def rewrap_dek(old_master: bytes, new_master: bytes, wrapped_dek: bytes, doc_id: str) -> bytes:
    """Key rotation: re-encrypt a DEK under a new master key (blobs untouched)."""
    aad = b"dek:" + doc_id.encode()
    try:
        dek = AESGCM(old_master).decrypt(wrapped_dek[:12], wrapped_dek[12:], aad)
    except InvalidTag as exc:
        raise IntegrityError("cannot unwrap DEK") from exc
    nonce = os.urandom(12)
    return nonce + AESGCM(new_master).encrypt(nonce, dek, aad)
