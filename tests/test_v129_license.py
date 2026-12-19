"""V12.9 licence-identity tests (throw-away test key pair -- the real private key is never used or shipped)."""
import importlib.util, importlib.machinery  # noqa: F401
import os, sys, base64, time, random
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _tmpenv
_tmpenv.make_copy()
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from monitor import license as L, database as db
ok = fails = 0
def check(name, cond, extra=""):
    global ok, fails
    if cond: ok += 1; print("  PASS", name)
    else: fails += 1; print("  FAIL", name, extra)

priv = Ed25519PrivateKey.generate()
L._PUBLIC_KEY_B64 = base64.b64encode(priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
def make_key(dev, act):
    sig = priv.sign(L._signed_message(dev, act)); n = int.from_bytes(sig, "big"); body = ""
    for _ in range(L._KEY_CHARS): body = L._CROCKFORD[n % 32] + body; n //= 32
    k = "NM1" + body; return "-".join(k[i:i + 5] for i in range(0, len(k), 5))

db.init_db()
MAC = {"cur": 0x00155D010203}
L.uuid.getnode = lambda: MAC["cur"]
ADAPTERS = {"list": [0x00155D010203]}
L._all_macs = lambda: list(ADAPTERS["list"])
def reset():
    c = db.get_connection()
    with c:
        c.execute("DELETE FROM license_record")
    c.close()
    db.set_system_setting("license_pin", "")
    return L.LicenseManager()

print("1. New install: identity is pinned and survives a changed network adapter")
m = reset(); dev, act = m.device_id, m.activation_code
key = make_key(dev, act)
check("activate with a key made for the displayed values", m.activate(key)["ok"] and m.state == L.STATE_VALID)
MAC["cur"] = 0x00155D0A0B0C                       # adapter order changed / other NIC reported
m2 = L.LicenseManager()
check("after the adapter value changes (new process) the licence is STILL valid", m2.state == L.STATE_VALID)
check("and the displayed Device ID / Activation Code did not change", (m2.device_id, m2.activation_code) == (dev, act))
MAC["cur"] = random.getrandbits(48) | (1 << 40)    # uuid.getnode() random fallback (multicast bit set)
check("even with uuid.getnode()'s random fallback", L.LicenseManager().state == L.STATE_VALID)

print("2. Copy protection")
orig_b = L._binding_now
L._binding_now = lambda: {"host": "other", "mach": "other-machine", "macs": ["zzz"]}
check("database copied to a different machine -> NOT valid", L.LicenseManager().state == L.STATE_INVALID)
L._binding_now = orig_b
L._binding_now = lambda: dict(orig_b(), host="renamed-host")
check("same machine, host renamed (machine id unknown here) -> macs still match -> valid", L.LicenseManager().state == L.STATE_VALID)
L._binding_now = orig_b

print("3. Existing install (V11.x-V12.8): activated record, no pin yet")
MAC["cur"] = 0x00155D010203
m = reset(); A = (m.device_id, m.activation_code); key = make_key(*A)
db.set_license_activated(key)                          # simulate an old activation (no pin written)
MAC["cur"] = random.getrandbits(48) | (1 << 40)        # today the fingerprint is different (this is the reported 'coming and going')
m3 = L.LicenseManager()
check("record pair still matches the key -> Valid and now pinned", m3.state == L.STATE_VALID and m3._pinned and m3.device_id == A[0])
check("page values are the stable stored values, not today's random ones", (m3.device_id, m3.activation_code) == A)

print("4. Key made for an older value that is still one of this machine's adapters")
MAC["cur"] = 0x00155D010203
m = reset(); stored = (m.device_id, m.activation_code)
other_mac = 0x00155D99AA01
keyB = make_key(L.get_device_id(other_mac), L.get_activation_code(other_mac))
db.set_license_activated(keyB)
ADAPTERS["list"] = [0x00155D010203, other_mac]
check("recovered through the adapter variants and pinned", L.LicenseManager().state == L.STATE_VALID)
ADAPTERS["list"] = [0x00155D010203]

print("5. Key that cannot be matched")
m = reset(); m.state; db.set_license_activated(make_key("AAAAAAAAAAAAAAAA", "BBBBBBBBBBBBBBBB"))
a1 = L.LicenseManager(); a2 = L.LicenseManager()
check("Invalid, and the displayed pair is the same on every restart (so the vendor can issue a key for it)", a1.state == L.STATE_INVALID and (a1.device_id, a1.activation_code) == (a2.device_id, a2.activation_code))
newkey = make_key(a1.device_id, a1.activation_code)
check("a key made for the displayed values activates", a1.activate(newkey)["ok"] and L.LicenseManager().state == L.STATE_VALID)

print("6. Activation uses the displayed pair even if today's computation differs")
MAC["cur"] = 0x00155D010203
m = reset(); shown = (m.device_id, m.activation_code); key = make_key(*shown)
MAC["cur"] = 0x00155D777777                            # computation now yields something else
check("activate() succeeds (this is exactly the failure in the screenshot)", m.activate(key)["ok"])
check("wrong key is still rejected", not reset().activate(make_key("1111111111111111", "2222222222222222"))["ok"])

print("7. Trial logic untouched")
m = reset(); check("fresh install = trial, 30 days", m.state == L.STATE_TRIAL and m.trial_days_remaining >= 29)
c = db.get_connection()
with c: c.execute("UPDATE license_record SET trial_start=?", (time.time() - 40 * 86400,))
c.close(); check("after 40 days without a key = expired", L.LicenseManager().state == L.STATE_EXPIRED)
print(f"\n{ok} passed, {fails} failed"); sys.exit(1 if fails else 0)
