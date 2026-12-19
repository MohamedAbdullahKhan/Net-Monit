# =============================================================================
# Net-monit V14.0
# Copyright (c) 2024-2026 Abdullah | Abdullah-InfoXtek.com
# Contact: abuabdullah.be@outlook.com
# =============================================================================
"""
license.py  --  Net-monit V11.3 Licensing Engine (asymmetric signatures)

V11.0 change: licence keys are ED25519 SIGNATURES. This file contains only the PUBLIC key, so it can
CHECK a key but can never CREATE one. Before V11.0 a shared HMAC secret lived in this file and in the
generator, so anyone who could read this file could issue themselves a key. That secret no longer exists
anywhere in the product. The PRIVATE key exists only in the owner-only License Key Generator.

Key format:   NM1-XXXXX-XXXXX-...-XXX   (127 characters with dashes, 106 without: "NM1" + 103 Crockford-base32 characters, in
              groups of five; case, dashes, spaces and look-alike letters I/L/O are forgiven on entry)
Signed bytes: b"NETMONIT-LICENSE-V1|" + UPPER(device_id) + b"|" + UPPER(activation_code)
Signature:    Ed25519 over those bytes (64 bytes) -> base32 as above.

Keys from V10.9 and earlier (XXXXX-XXXXX, HMAC) are NOT accepted: they can be forged by anyone who has
ever seen the old secret. Such an install shows "key from an older version -- request a new key".

Trial: 30 days. After expiry without a valid key: restricted mode.
"""

import hashlib, os, platform, socket, time, uuid, json, logging, re, base64

log = logging.getLogger("netmonit.license")

# ============================================================
# PUBLIC verification key (raw 32-byte Ed25519 key, base64). Safe to publish; it cannot sign.
# Replace it with `LicenseKeyGenerator.py --rotate-keys --app-dir <this app>` (never edit by hand).
# ============================================================
_PUBLIC_KEY_B64 = "BFbxVQJa7uh/ynI9vCmqqm8zzgCvcrCyU48eJohwHN8="  # LICENSE-PUBLIC-KEY

_MSG_PREFIX = b"NETMONIT-LICENSE-V1|"
_KEY_PREFIX = "NM1"
_CROCKFORD  = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_KEY_CHARS  = 103                       # ceil(512 bits / 5)

STATE_VALID   = "valid"
STATE_TRIAL   = "trial"
STATE_EXPIRED = "expired"
STATE_INVALID = "invalid"


# ============================================================
# DEVICE FINGERPRINTING
# ============================================================

def _safe(fn, default=""):
    try:
        return str(fn())
    except Exception:
        return default


def _get_mac(mac_int=None):
    if mac_int is None:
        mac_int = uuid.getnode()
    if (mac_int >> 40) & 1:
        return "000000000000"
    return "%012x" % mac_int


def _get_cpu_id():
    if platform.system() == "Windows":
        try:
            import subprocess
            out = subprocess.check_output(
                ["wmic", "cpu", "get", "ProcessorId"], timeout=4
            ).decode(errors="ignore")
            for line in out.splitlines():
                line = line.strip()
                if line and line != "ProcessorId":
                    return line
        except Exception:
            pass
    if platform.system() == "Linux":
        try:
            with open("/proc/cpuinfo") as f:
                for line in f:
                    if "Serial" in line or "Hardware" in line:
                        return line.split(":")[-1].strip()
            with open("/proc/cpuinfo") as f:
                for line in f:
                    if "model name" in line:
                        return line.split(":")[-1].strip()
        except Exception:
            pass
    return platform.processor() or "unknown-cpu"


def get_device_id(mac_int=None, cpu_id=None) -> str:
    """16-char uppercase hex: hostname + MAC + OS + CPU. (The arguments exist so the licence check can try the other
    values this same machine can legitimately produce -- see LicenseManager.)"""
    parts = [
        _safe(socket.gethostname),
        _get_mac(mac_int),
        platform.system(),
        platform.machine(),
        cpu_id if cpu_id is not None else _get_cpu_id(),
    ]
    raw = "|".join(parts).encode("utf-8")
    return hashlib.sha256(raw).hexdigest().upper()[:16]


def get_activation_code(mac_int=None) -> str:
    """16-char uppercase hex: Python version + install path + node UUID."""
    install_path = _safe(lambda: os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..")
    ))
    parts = [
        platform.python_version(),
        install_path,
        str(uuid.UUID(int=uuid.getnode() if mac_int is None else mac_int)),
        platform.node(),
    ]
    raw = "|".join(parts).encode("utf-8")
    return hashlib.sha256(raw).hexdigest().upper()[:16]


# ============================================================
# V12.9: STABLE IDENTITY
# Why: Device ID / Activation Code used to be RE-COMPUTED from uuid.getnode() (a network-card MAC that Windows may report
# differently from one process to the next on a multi-adapter server, and a RANDOM number when no adapter is ready at boot) and
# from `wmic` (4 s timeout). The page showed one pair, "Activate" quietly computed another, and a stored, correct key flipped
# between Valid and Invalid after restarts. Now: the identity is PINNED the first time it is known to match the key (or at first
# run), and later checks prove it is still the same machine with facts that do not flap (machine id, host name, any adapter MAC).
# ============================================================
def _h(x) -> str:
    return hashlib.sha256(("netmonit-bind|" + str(x)).encode("utf-8")).hexdigest()[:24]


def _machine_id() -> str:
    try:
        if platform.system() == "Windows":
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                return str(winreg.QueryValueEx(k, "MachineGuid")[0])
        for pth in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            if os.path.exists(pth):
                return open(pth).read().strip()
    except Exception:
        pass
    return ""


def _all_macs():
    """Every adapter MAC on this machine as ints (physical-looking only), plus whatever uuid.getnode() says."""
    macs = []
    try:
        import psutil
        for _n, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                v = str(getattr(a, "address", "") or "")
                if re.fullmatch(r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", v):
                    m = int(re.sub(r"[:-]", "", v), 16)
                    if m and not (m >> 40) & 1 and m not in macs:
                        macs.append(m)
    except Exception:
        pass
    try:
        g = uuid.getnode()
        if g not in macs:
            macs.append(g)
    except Exception:
        pass
    return macs


def _binding_now() -> dict:
    return {"host": _h(_safe(socket.gethostname).lower()), "mach": _h(_machine_id()) if _machine_id() else "",
            "macs": sorted({_h(_get_mac(m)) for m in _all_macs() if _get_mac(m) != "000000000000"})}


def _continuity_ok(saved: dict) -> bool:
    """Is this still the machine the licence was pinned on? Passes if ANY of machine id / host name / an adapter MAC still matches
    (so a renamed server, a replaced NIC or a new Windows build does not lose the licence), fails on a copied database."""
    if not saved:
        return True
    now = _binding_now()
    if saved.get("mach") and now["mach"]:
        return saved["mach"] == now["mach"]          # the strongest fact; if both exist it decides
    return saved.get("host") == now["host"] or bool(set(saved.get("macs") or []) & set(now["macs"]))


def _candidate_pairs():
    """Every (device_id, activation_code) this machine can currently produce: the normal one plus each adapter MAC and both CPU-id
    sources (wmic present/absent)."""
    cpu_vals = []
    for c in (_get_cpu_id(), platform.processor() or "unknown-cpu", "unknown-cpu"):
        if c not in cpu_vals:
            cpu_vals.append(c)
    out = [(get_device_id(), get_activation_code())]
    for m in _all_macs():
        for c in cpu_vals:
            pair = (get_device_id(m, c), get_activation_code(m))
            if pair not in out:
                out.append(pair)
    return out


# ============================================================
# KEY CHECK  (verification only -- there is deliberately no signing code in this file)
# ============================================================

def _normalise_key_text(key: str) -> str:
    """Upper-case, drop everything that is not a letter/digit, forgive Crockford look-alikes."""
    k = re.sub(r"[^0-9A-Za-z]", "", str(key or "")).upper()
    return k.replace("I", "1").replace("L", "1").replace("O", "0")


def is_legacy_key_format(key: str) -> bool:
    """True for the pre-V11.0 'XXXXX-XXXXX' keys (10 characters, no NM1 prefix)."""
    return bool(re.fullmatch(r"[0-9A-Za-z]{5}-?[0-9A-Za-z]{5}", str(key or "").strip()))


def parse_license_key(key: str):
    """key text -> the 64 signature bytes, or None if it is not a well-formed V11 key."""
    k = _normalise_key_text(key)
    if not k.startswith(_KEY_PREFIX):
        return None
    body = k[len(_KEY_PREFIX):]
    if len(body) != _KEY_CHARS or any(c not in _CROCKFORD for c in body):
        return None
    n = 0
    for c in body:
        n = n * 32 + _CROCKFORD.index(c)
    if n >= 1 << 512:                      # canonical form only: the 3 spare top bits must be zero
        return None
    return n.to_bytes(64, "big")


def _public_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(_PUBLIC_KEY_B64))


def _signed_message(device_id: str, activation_code: str) -> bytes:
    return _MSG_PREFIX + device_id.strip().upper().encode("utf-8") + b"|" + activation_code.strip().upper().encode("utf-8")


def validate_license_key(key: str, device_id: str, activation_code: str) -> bool:
    sig = parse_license_key(key)
    if sig is None:
        return False
    try:
        _public_key().verify(sig, _signed_message(device_id, activation_code))
        return True
    except Exception:                      # InvalidSignature, or a bad/missing public key: never "valid"
        return False


# ============================================================
# LICENSE MANAGER
# ============================================================

TRIAL_DAYS = 30


class LicenseManager:
    def __init__(self):
        self._state           = None
        self._record          = None
        self._device_id       = None
        self._activation_code = None
        self._pinned          = False

    # -- pin storage (system_settings, JSON) ---------------------------------------------------------------
    @staticmethod
    def _read_pin():
        from . import database as db
        try:
            d = json.loads(db.get_system_setting("license_pin") or "{}")
            return d if d.get("device_id") and d.get("activation_code") else None
        except Exception:
            return None

    @staticmethod
    def _write_pin(device_id, activation_code):
        from . import database as db
        db.set_system_setting("license_pin", json.dumps(
            {"device_id": device_id, "activation_code": activation_code, "binding": _binding_now(), "pinned_at": time.time()}))

    def _load(self):
        from . import database as db
        fresh_d, fresh_a = get_device_id(), get_activation_code()
        self._record = db.get_license_record()
        if self._record is None:
            db.set_license_record(device_id=fresh_d, activation_code=fresh_a, license_key="", trial_start=time.time(), activated=0)
            self._record = db.get_license_record()
        r, pin = self._record, self._read_pin()
        self._pinned = False
        # identity shown on the page = the pinned pair, else the pair stored at first run (both are STABLE across restarts)
        shown = (pin["device_id"], pin["activation_code"]) if pin else (r.get("device_id") or fresh_d, r.get("activation_code") or fresh_a)
        self._device_id, self._activation_code = shown

        if r.get("activated") and r.get("license_key"):
            key = r["license_key"]
            if pin and validate_license_key(key, shown[0], shown[1]):
                if _continuity_ok(pin.get("binding")):
                    self._state, self._pinned = STATE_VALID, True
                else:
                    log.warning("License is pinned to another machine (machine id / host name / adapters all differ): not valid here")
                    self._state = STATE_INVALID
            else:
                # Not pinned yet (installs from V11.x - V12.10) or the pin does not fit the key: look for the pair the key was made
                # for among the stored pair and everything this machine can produce today. First match is pinned for good.
                found = None
                seen = set()
                for pair in [shown, (r.get("device_id"), r.get("activation_code")), (fresh_d, fresh_a)] + _candidate_pairs():
                    if not pair[0] or not pair[1] or pair in seen:
                        continue
                    seen.add(pair)
                    if validate_license_key(key, pair[0], pair[1]):
                        found = pair
                        break
                if found:
                    self._write_pin(*found)
                    self._device_id, self._activation_code = found
                    self._state, self._pinned = STATE_VALID, True
                    log.info("License identity pinned (device_id=%s)", found[0])
                else:
                    self._state = STATE_INVALID
        else:
            trial_start  = r.get("trial_start", time.time())
            elapsed_days = (time.time() - trial_start) / 86400
            self._state = STATE_TRIAL if elapsed_days <= TRIAL_DAYS else STATE_EXPIRED
        log.info("License state: %s  device_id=%s pinned=%s", self._state, self._device_id, self._pinned)
        return self._state

    def refresh(self):
        self._load()

    @property
    def state(self) -> str:
        if self._state is None:
            self._load()
        return self._state

    @property
    def device_id(self) -> str:
        if self._device_id is None:
            self._load()
        return self._device_id

    @property
    def activation_code(self) -> str:
        if self._activation_code is None:
            self._load()
        return self._activation_code

    @property
    def trial_days_remaining(self) -> int:
        if self._record is None:
            self._load()
        ts      = self._record.get("trial_start", time.time())
        elapsed = (time.time() - ts) / 86400
        return max(0, int(TRIAL_DAYS - elapsed))

    @property
    def trial_start_date(self) -> str:
        if self._record is None:
            self._load()
        import datetime
        return datetime.datetime.fromtimestamp(
            self._record.get("trial_start", time.time())
        ).strftime("%Y-%m-%d")

    @property
    def is_full_access(self) -> bool:
        return self.state in (STATE_VALID, STATE_TRIAL)

    @property
    def is_restricted(self) -> bool:
        return self.state in (STATE_EXPIRED, STATE_INVALID)

    def activate(self, license_key: str) -> dict:
        """Tries, in this order: the pair the page shows (what the vendor was given), the stored pair, today's computed pair, every
        variant this machine can produce. The one that matches is pinned, so it can never drift again."""
        from . import database as db
        if self._device_id is None:
            self._load()
        fresh = (get_device_id(), get_activation_code())
        pin = self._read_pin()
        order = [(self._device_id, self._activation_code)]
        if pin:
            order.append((pin["device_id"], pin["activation_code"]))
        if self._record:
            order.append((self._record.get("device_id"), self._record.get("activation_code")))
        order.append(fresh)
        order += _candidate_pairs()
        seen = set()
        for pair in order:
            if not pair[0] or not pair[1] or pair in seen:
                continue
            seen.add(pair)
            if validate_license_key(license_key, pair[0], pair[1]):
                db.set_license_activated(_normalise_key_text(license_key))
                self._write_pin(*pair)
                self._record = db.get_license_record()
                self._device_id, self._activation_code = pair
                self._state, self._pinned = STATE_VALID, True
                log.info("License activated for device %s (identity pinned)", pair[0])
                return {"ok": True, "message": "License activated successfully. Full access granted."}
        log.warning("Invalid key attempt (%d characters entered)", len(str(license_key or "")))
        if is_legacy_key_format(license_key):
            return {"ok": False, "legacy": True, "message":
                    "This is an old-format key (XXXXX-XXXXX) from before V11.0. Those keys are no longer accepted. "
                    "Ask your vendor for a new license key: send them the Device ID and Activation Code shown on this page."}
        return {"ok": False, "message":
                "Invalid license key. Check that you pasted the WHOLE key (it starts with NM1- and is about 127 characters with dashes) "
                "and that it was made for THIS Device ID and Activation Code (the two values on this page)."}

    def get_status_dict(self) -> dict:
        return {
            "state":                self.state,
            "device_id":            self.device_id,
            "activation_code":      self.activation_code,
            "trial_days_remaining": self.trial_days_remaining,
            "trial_start":          self.trial_start_date,
            "is_full_access":       self.is_full_access,
            "is_restricted":        self.is_restricted,
            "trial_total_days":     TRIAL_DAYS,
            "identity_pinned":      self._pinned,
            "key_legacy":           bool(self._record and self._record.get("activated")
                                         and is_legacy_key_format(self._record.get("license_key", ""))),
        }


license_manager = LicenseManager()
