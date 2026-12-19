# =============================================================================
# Net-monit V14.0
# Copyright (c) 2024-2026 Abdullah. All rights reserved.
# Contact: abuabdullah.be@outlook.com
# Unauthorised copying, modification or distribution of this software
# is strictly prohibited without prior written permission from the author.
# =============================================================================
"""
crypto.py -- Net-monit V14.0
Protects every stored credential: device passwords (PowerShell / SSH / shared-folder), SMTP password, SMS/call gateway
passwords.

TWO DIFFERENT KINDS OF SECRET (they need different tools -- a hash is NOT an option for the first kind)
  1. Secrets Net-monit must be able to USE again (it logs in to a server for you): these need REVERSIBLE, AUTHENTICATED
     ENCRYPTION. A hash cannot be turned back into a password, so a hashed SSH password would make SSH impossible.
     -> this module. Admin chooses the cipher (Admin > Credential security).
  2. Secrets Net-monit only has to CHECK (the admin/user access tokens): these are stored as a salted, slow HASH
     (Argon2id / scrypt / PBKDF2) -> monitor/auth.py. Admin chooses the hash there as well.

Storage format
  "ENC2:<cipher-id>:<urlsafe-base64(nonce || ciphertext+tag)>"   (V12.7+, the cipher id is authenticated as AAD)
  "ENC:<base64(fernet-token)>"                                   (V11.3 - V12.6, still readable, upgraded on re-save)

Key handling
  data/secret.key is the per-installation master key (32 random bytes, Fernet-key file format, created on first run).
  Each cipher gets its own key derived with HKDF-SHA256 (info = "netmonit/cred/<cipher-id>"), so changing the cipher never
  reuses key material. Honest limit: the master key sits on the same machine as the data. Anyone who can read BOTH
  data/secret.key and config.yaml can decrypt. Protect the install folder with NTFS permissions (Administrators + the
  service account only) and back the key up separately.
"""
import base64
import json
import logging
import os
import threading
from pathlib import Path

log = logging.getLogger("monitor.crypto")
_warned_undecryptable = set()

_DATA_DIR = Path(__file__).resolve().parent.parent / "data"
_KEY_PATH = _DATA_DIR / "secret.key"
_SETTINGS_PATH = _DATA_DIR / "security.json"
_lock = threading.Lock()
_master = None
_fernet = None
_settings_cache = None

# --------------------------------------------------------------------------------------------------------------------
# Cipher registry
# --------------------------------------------------------------------------------------------------------------------
CIPHERS = {
    "aes-256-gcm": {
        "label": "AES-256-GCM", "recommended": True,
        "desc": "NIST-approved authenticated encryption, 256-bit key, hardware-accelerated on all modern CPUs. Best default."},
    "chacha20-poly1305": {
        "label": "ChaCha20-Poly1305",
        "desc": "IETF authenticated cipher, 256-bit key. Equally strong as AES-GCM; faster on CPUs without AES instructions."},
    "aes-256-gcm-siv": {
        "label": "AES-256-GCM-SIV",
        "desc": "Nonce-misuse-resistant variant of AES-GCM (RFC 8452). Slightly slower, safest if a random nonce were ever repeated."},
    "fernet": {
        "label": "Fernet (AES-128-CBC + HMAC-SHA256) - legacy",
        "desc": "What V11.3 - V12.6 used. Still secure but 128-bit; kept only for compatibility. Not recommended."},
}
DEFAULT_CIPHER = "aes-256-gcm"


def _aead_cls(cid):
    from cryptography.hazmat.primitives.ciphers import aead
    if cid == "aes-256-gcm":
        return aead.AESGCM
    if cid == "chacha20-poly1305":
        return aead.ChaCha20Poly1305
    if cid == "aes-256-gcm-siv":
        return aead.AESGCMSIV
    return None


def cipher_available(cid):
    if cid not in CIPHERS:
        return False
    try:
        if cid == "fernet":
            from cryptography.fernet import Fernet  # noqa: F401
            return True
        cls = _aead_cls(cid)
        k = os.urandom(32)
        n = os.urandom(12)
        cls(k).decrypt(n, cls(k).encrypt(n, b"x", b"a"), b"a")      # real round trip (GCM-SIV needs OpenSSL 3)
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------------------------------------------------
# Master key + settings
# --------------------------------------------------------------------------------------------------------------------
def _load_master():
    """32 raw bytes of master key; creates data/secret.key on first run. None if `cryptography` is missing."""
    global _master, _fernet
    if _master is not None:
        return _master
    try:
        from cryptography.fernet import Fernet
    except ImportError:
        return None
    with _lock:
        if _master is not None:
            return _master
        _KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
        if _KEY_PATH.exists():
            key = _KEY_PATH.read_bytes().strip()
        else:
            key = Fernet.generate_key()
            _KEY_PATH.write_bytes(key)
            try:
                _KEY_PATH.chmod(0o600)
            except OSError:
                pass
        _fernet = Fernet(key)
        _master = base64.urlsafe_b64decode(key)
        return _master


def _derive(cid):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"netmonit/cred/" + cid.encode()).derive(_load_master())


def get_settings():
    global _settings_cache
    if _settings_cache is None:
        data = {}
        try:
            data = json.loads(_SETTINGS_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
        _settings_cache = data if isinstance(data, dict) else {}
    return dict(_settings_cache)


def set_setting(key, value):
    global _settings_cache
    data = get_settings()
    data[key] = value
    _DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp = str(_SETTINGS_PATH) + ".tmp"
    Path(tmp).write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, _SETTINGS_PATH)
    _settings_cache = data


def get_cipher():
    cid = get_settings().get("cipher") or DEFAULT_CIPHER
    return cid if cid in CIPHERS and cipher_available(cid) else ("fernet" if cipher_available("fernet") else DEFAULT_CIPHER)


def set_cipher(cid):
    if cid not in CIPHERS:
        raise ValueError("Unknown cipher")
    if not cipher_available(cid):
        raise ValueError(f"{CIPHERS[cid]['label']} is not available in this Python/OpenSSL build")
    set_setting("cipher", cid)


# --------------------------------------------------------------------------------------------------------------------
# encrypt / decrypt
# --------------------------------------------------------------------------------------------------------------------
def is_encrypted(value) -> bool:
    return bool(value) and isinstance(value, str) and (value.startswith("ENC2:") or value.startswith("ENC:"))


def scheme_of(value) -> str:
    """'plain' | 'fernet' (legacy ENC:) | cipher id of ENC2."""
    if not value or not isinstance(value, str):
        return "plain"
    if value.startswith("ENC2:"):
        return value.split(":", 2)[1] if value.count(":") >= 2 else "unknown"
    if value.startswith("ENC:"):
        return "fernet"
    return "plain"


def encrypt(plaintext: str, cipher: str = None) -> str:
    """Encrypt with the admin-selected cipher (or `cipher`). Already-encrypted input is returned unchanged."""
    if not plaintext:
        return plaintext
    if is_encrypted(plaintext):
        return plaintext
    if _load_master() is None:
        return plaintext                                  # `cryptography` not installed -> cannot encrypt
    cid = cipher or get_cipher()
    if cid == "fernet":
        token = _fernet.encrypt(plaintext.encode())
        return "ENC:" + base64.urlsafe_b64encode(token).decode()
    cls = _aead_cls(cid)
    key = _derive(cid)
    nonce = os.urandom(12)
    ct = cls(key).encrypt(nonce, plaintext.encode("utf-8"), ("netmonit/" + cid).encode())
    return "ENC2:" + cid + ":" + base64.urlsafe_b64encode(nonce + ct).decode()


def decrypt(value: str) -> str:
    """Decrypt ENC2:/ENC: values. Plain text is returned as-is; an undecryptable value is returned unchanged + warned."""
    if not value or not is_encrypted(value):
        return value
    if _load_master() is None:
        return value
    try:
        if value.startswith("ENC:"):
            return _fernet.decrypt(base64.urlsafe_b64decode(value[4:])).decode()
        _, cid, b64 = value.split(":", 2)
        raw = base64.urlsafe_b64decode(b64)
        cls = _aead_cls(cid)
        return cls(_derive(cid)).decrypt(raw[:12], raw[12:], ("netmonit/" + cid).encode()).decode("utf-8")
    except Exception:
        fingerprint = value[:24]
        if fingerprint not in _warned_undecryptable:
            _warned_undecryptable.add(fingerprint)
            log.warning(
                "Could not decrypt a stored credential -- this usually means config.yaml (or just this device's entry) was "
                "copied in from a DIFFERENT Net-monit installation. Each install has its own data/secret.key, so credentials "
                "encrypted elsewhere can never be decrypted here. Fix: re-enter this device's password in the UI.")
        return value


def key_info() -> dict:
    """For the admin panel. Never returns key material."""
    exists = _KEY_PATH.exists()
    return {"path": str(_KEY_PATH), "exists": exists, "bytes": _KEY_PATH.stat().st_size if exists else 0}


# --------------------------------------------------------------------------------------------------------------------
# Credential fields per device method
# --------------------------------------------------------------------------------------------------------------------
CRED_FIELDS = {
    "powershell": [("powershell", "password")],
    "ssh":        [("ssh", "password")],
    "disk_usage": [("disk", "password")],
    "snmp":       [],
    "ping":       [],
}
# services_watch / tasks_watch reuse the ssh/powershell blocks whatever the PRIMARY method is, so they are always checked.
_ALWAYS_CHECK_SECTIONS = [("ssh", "password"), ("powershell", "password")]


def _cred_fields_for(method: str) -> list:
    fields = list(CRED_FIELDS.get(method, []))
    for sec_field in _ALWAYS_CHECK_SECTIONS:
        if sec_field not in fields:
            fields.append(sec_field)
    return fields


def encrypt_device_creds(device: dict) -> dict:
    d = dict(device)
    for section, field in _cred_fields_for(d.get("method", "")):
        if section in d and isinstance(d[section], dict):
            sec = dict(d[section])
            if sec.get(field):
                sec[field] = encrypt(sec[field])
            d[section] = sec
    return d


def decrypt_device_creds(device: dict) -> dict:
    d = dict(device)
    for section, field in _cred_fields_for(d.get("method", "")):
        if section in d and isinstance(d[section], dict):
            sec = dict(d[section])
            if sec.get(field):
                sec[field] = decrypt(sec[field])
            d[section] = sec
    return d


def iter_device_secrets(device: dict):
    """Yield (section, field, value) for every credential value present on a device."""
    for section, field in _cred_fields_for(device.get("method", "")):
        sec = device.get(section)
        if isinstance(sec, dict) and sec.get(field):
            yield section, field, sec[field]
