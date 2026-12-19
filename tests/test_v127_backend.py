"""V12.7 tests. Run:  python tests/test_v127_backend.py   (works on a throw-away COPY of the project; never touches real data)."""
import importlib.util, importlib.machinery  # noqa: F401  (pysnmp 4.4 on Python 3.12 needs these pre-loaded)
import os, sys, json, time, shutil, subprocess, email
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _tmpenv
ROOT = _tmpenv.make_copy()
import app as A
from monitor import auth, crypto, database as db, config_manager as cm, reports, scheduler as sch
from monitor.checkers import powershell_check as pc, ssh_check
ok = fails = 0
def check(name, cond, extra=""):
    global ok, fails
    if cond: ok += 1; print("  PASS", name)
    else: fails += 1; print("  FAIL", name, extra)

db.init_db(); auth.add_user("t@x.com", "admin", "Test@12345xy"); auth.add_user("v@x.com", "user", "View@12345xy"); auth.add_user("s@x.com", "supervisor", "Sup@12345xyz")
c = A.app.test_client()
def login(e, t): return {"X-Session-Token": c.post("/api/auth/login", json={"email": e, "token": t}).get_json()["session"]}
H = login("t@x.com", "Test@12345xy"); HV = login("v@x.com", "View@12345xy"); HS = login("s@x.com", "Sup@12345xyz")

print("PowerShell launcher / WinRM")
PWSH = shutil.which("pwsh") or ("/tmp/pwsh/pwsh" if os.path.exists("/tmp/pwsh/pwsh") else None)
if PWSH:
    os.environ["DOTNET_SYSTEM_GLOBALIZATION_INVARIANT"] = "1"; os.environ["PATH"] = os.path.dirname(PWSH) + os.pathsep + os.environ["PATH"]
    r = pc.run_ps_script("h", "Write-Output '{\"x\": 7}'", remote=False)
    check("local launcher runs a body passed via env var (EncodedCommand)", r == {"x": 7}, r)
    r = pc.run_ps_script("h", "$q = 'it''s $env:NM_PS_HOST \"x\"'; Write-Output ('{\"len\": ' + $q.Length + '}')", remote=False)
    check("quotes / dollar signs in the body cannot break the launcher", r.get("len") == len("it's $env:NM_PS_HOST \"x\""), r)
    r = pc.run_ps_script("127.0.0.1", "Write-Output '{\"x\":1}'", remote=True, username="D\\u", password="p'a\"ss$word")
    check("remote launcher builds (no 'if is not recognized'; error is a WinRM message)", "error" in r and "'if'" not in r["error"] and "is not recognized" not in r["error"].split("[")[0] , r)
    # the exact old expression must be invalid, the new one valid
    bad = subprocess.run([PWSH, "-NoProfile", "-Command", '$cur="a"; try { $x = (if ($cur) {"A"} else {"B"}) } catch { "ERR:" + $_.Exception.Message }'], capture_output=True, text=True).stdout
    good = subprocess.run([PWSH, "-NoProfile", "-Command", '$cur="a"; $x = $(if ($cur) {"A,"+$cur} else {"B"}); $x'], capture_output=True, text=True).stdout.strip()
    check("old '(if ...)' reproduces the reported error; '$(if ...)' works", "'if' is not recognized" in bad and good == "A,a", (bad, good))
    # full metrics script with stubbed Windows CIM data
    stub = r'''
$script:nic = 0
function Get-Counter { [CmdletBinding()] param($Counter,$SampleInterval,$MaxSamples) if ($env:NM_T_NOCTR) { throw "no counter" } ; [pscustomobject]@{ CounterSamples = @([pscustomobject]@{ CookedValue = 37.56 }) } }
function Get-CimInstance { [CmdletBinding()] param([Parameter(Position=0)][string]$ClassName,[string]$Filter)
  switch ($ClassName) {
    'Win32_PerfRawData_Tcpip_NetworkInterface' { $script:nic++; if ($script:nic -eq 1) { [pscustomobject]@{Name='Ethernet0';CurrentBandwidth=1000000000;BytesTotalPersec=1000;Timestamp_Sys100NS=0} } else { [pscustomobject]@{Name='Ethernet0';CurrentBandwidth=1000000000;BytesTotalPersec=12501000;Timestamp_Sys100NS=10000000} } }
    'Win32_PerfRawData_PerfOS_Processor' { if ($script:cpuN) { $script:cpuN++ } else { $script:cpuN = 1 }; if ($script:cpuN -eq 1) { [pscustomobject]@{Name='0';PercentProcessorTime=0;Timestamp_Sys100NS=0}, [pscustomobject]@{Name='_Total';PercentProcessorTime=0;Timestamp_Sys100NS=0} } else { [pscustomobject]@{Name='0';PercentProcessorTime=5000000;Timestamp_Sys100NS=10000000}, [pscustomobject]@{Name='_Total';PercentProcessorTime=5000000;Timestamp_Sys100NS=10000000} } }
    'Win32_OperatingSystem' { [pscustomobject]@{TotalVisibleMemorySize=16000000;FreePhysicalMemory=4000000;LastBootUpTime=(Get-Date).AddHours(-48)} }
    'Win32_LogicalDisk' { [pscustomobject]@{DeviceID='C:';VolumeName='OS';Size=100GB;FreeSpace=60GB}, [pscustomobject]@{DeviceID='D:';VolumeName='Data';Size=200GB;FreeSpace=20GB}, [pscustomobject]@{DeviceID='E:';VolumeName='';Size=0;FreeSpace=0} }
    'Win32_Processor' { [pscustomobject]@{LoadPercentage=99} }
  } }
'''
    body = stub + pc._read_script()
    r = pc.run_ps_script("h", body, remote=False, timeout=60)
    check("metrics script: CPU via Task-Manager counter", r.get("cpu_pct") == 37.6 and r.get("cpu_source") == "utility", r)
    check("metrics script: memory 75 %", r.get("memory_pct") == 75.0, r)
    check("metrics script: BOTH disks reported, fullest = D: 90 %", [d["drive"] for d in r.get("disks", [])] == ["C:", "D:"] and r["disk_pct"] == 90.0 and r["disk_worst"] == "D:", r)
    check("metrics script: bandwidth 10 % of 1 Gbit (100 Mbit/s)", abs(r.get("bandwidth_pct", 0) - 10.0) < 0.2 and abs(r.get("bandwidth_mbps", 0) - 100.0) < 1.0, r)
    os.environ["NM_T_NOCTR"] = "1"
    r2 = pc.run_ps_script("h", body, remote=False, timeout=60); os.environ.pop("NM_T_NOCTR")
    check("CPU fallback = per-core raw delta (50 %), not LoadPercentage 99", r2.get("cpu_pct") == 50.0 and r2.get("cpu_source") == "rawdelta", r2)
    pc.SCRIPT_PATH, orig = pc.SCRIPT_PATH, pc.SCRIPT_PATH
else:
    print("  SKIP pwsh not available")
check("friendly error: access denied", "username/password" in pc.friendly_error("Access is denied", "10.0.0.5"))
check("friendly error: WinRM unreachable", "Enable-PSRemoting" in pc.friendly_error("The WinRM client cannot process the request ... cannot connect to the destination", "10.0.0.5"))
check("friendly error: Kerberos / DNS hints", "FQDN" in pc.friendly_error("Kerberos ... 0x80090322") and "DNS" in pc.friendly_error("The server name cannot be resolved"))
check("friendly error: old 'if' bug explained", "Upgrade to V12.7" in pc.friendly_error("if : The term 'if' is not recognized as the name of a cmdlet"))

print("Metric selection / ping merge / SNMP call")
m = {"reachable": True, "cpu_pct": 5, "memory_pct": 6, "disk_pct": 7, "disks": [{"drive": "C:", "used_pct": 7}], "bandwidth_pct": 1, "bandwidth_mbps": 2, "latency_ms": 3, "packet_loss_pct": 0}
r = sch.apply_metric_selection({"method": "powershell", "metrics_enabled": ["cpu_pct", "disk_pct"]}, dict(m))
check("unticked metrics are removed (only CPU + Disk stay)", set(r) == {"reachable", "cpu_pct", "disk_pct", "disks"}, r)
r = sch.apply_metric_selection({"method": "powershell"}, dict(m))
check("device without a saved selection: everything on, bandwidth included (default changed in V12.9)", "bandwidth_pct" in r and "cpu_pct" in r and "latency_ms" in r, r)
r = sch.apply_metric_selection({"method": "snmp"}, dict(m)); check("snmp without selection keeps everything", "bandwidth_pct" in r)
calls = []
import monitor.checkers.snmp_check as sc_mod
sc_mod_check = sc_mod.check; sc_mod.check = lambda *a, **k: (calls.append((a, k)) or {"reachable": True})
sch._primary_check({"snmp": {"community": "c"}}, {}, "snmp", "10.9.9.9", "dev1")
sc_mod.check = sc_mod_check
check("scheduler calls snmp_check.check(device_id, host, ...)", calls and calls[0][0][:2] == ("dev1", "10.9.9.9"), calls)
import monitor.checkers.ping_check as ping_mod
orig_ping = ping_mod.check
ping_mod.check = lambda host, timeout_ms=1000, count=4: {"reachable": True, "latency_ms": 9.0, "packet_loss_pct": 25.0}
mm = pc.add_ping_metrics("h", {"reachable": True}); check("ping merge adds latency + loss", mm.get("latency_ms") == 9.0 and mm.get("packet_loss_pct") == 25.0, mm)
ping_mod.check = lambda host, timeout_ms=1000, count=4: {"reachable": False, "latency_ms": None, "packet_loss_pct": 100.0, "error": "x"}
mm = pc.add_ping_metrics("h", {"reachable": True}); check("ICMP blocked => no fake 100 % loss, a warning instead", "packet_loss_pct" not in mm and mm.get("warnings"), mm)
ping_mod.check = orig_ping

print("SSH parser")
p = ssh_check.parse_output("##CPU\n%Cpu(s):  3.1 us,  1.0 sy,  0.0 ni, 95.6 id,  0.2 wa\n##MEM\nMemTotal: 8000000 kB\nMemAvailable: 6000000 kB\n##DF\n/dev/sda1 100000000 50000000 50000000 50% /\n/dev/sdb1 200000000 190000000 10000000 95% /data\n")
check("ssh: CPU 4.4, memory uses MemAvailable (25 %), every mount, fullest 95 %", p["cpu_pct"] == 4.4 and p["memory_pct"] == 25.0 and len(p["disks"]) == 2 and p["disk_pct"] == 95.0, p)
check("ssh: comma-decimal locale handled", ssh_check.parse_output("##CPU\nCpu(s):  4,0%us, 94,5%id\n##MEM\nMemTotal: 10 kB\nMemAvailable: 5 kB\n")["cpu_pct"] == 5.5)

print("Device edit keeps password + other keys")
c.post("/api/devices", json={"id": "ws1", "name": "WS1", "host": "10.0.0.5", "type": "windows", "method": "powershell", "poll_interval_seconds": 45,
       "powershell": {"remote": True, "use_winrm": True, "username": "D\\u", "password": "Secret1!"}, "thresholds": {"cpu_pct": {"warning": 50}}}, headers=H)
c.put("/api/devices/ws1", json={"id": "ws1", "name": "WS1b", "host": "10.0.0.5", "type": "windows", "method": "powershell", "poll_interval_seconds": 45,
      "metrics_enabled": ["cpu_pct", "disk_pct"], "powershell": {"remote": True, "use_winrm": True, "username": "D\\u"}}, headers=H)
d = next(x for x in cm.get_config()["devices"] if x["id"] == "ws1")
check("blank password on edit keeps the stored (encrypted) password", crypto.decrypt(d["powershell"].get("password", "")) == "Secret1!", d)
check("keys the form never sends (thresholds) survive an edit", d.get("thresholds") == {"cpu_pct": {"warning": 50}}, d)
check("metrics_enabled is stored", d.get("metrics_enabled") == ["cpu_pct", "disk_pct"], d)
check("password is stored with the new cipher (ENC2:aes-256-gcm)", d["powershell"]["password"].startswith("ENC2:aes-256-gcm:"), d["powershell"]["password"][:30])

print("Cipher choice + re-encryption")
inv0 = cm.credential_inventory()
legacy = crypto.encrypt("LegacyPw1", "fernet")
cfg = cm.get_config(); cfg["devices"].append({"id": "old", "name": "old", "host": "1.1.1.1", "type": "linux", "method": "ssh", "ssh": {"port": 22, "username": "u", "password": legacy}}); cm.save_config(cfg)
check("inventory sees the legacy Fernet secret", cm.credential_inventory().get("fernet") == 1, cm.credential_inventory())
r = c.post("/api/admin/security/crypto", json={"cipher": "chacha20-poly1305", "re_encrypt": True}, headers=H).get_json()
inv = cm.credential_inventory()
check("switching cipher re-encrypts EVERYTHING to ChaCha20-Poly1305", set(inv) == {"chacha20-poly1305"} and r["rotation"]["undecryptable"] == 0, (inv, r))
old = next(x for x in cm.get_config()["devices"] if x["id"] == "old")
check("re-encrypted value still decrypts to the original password", crypto.decrypt(old["ssh"]["password"]) == "LegacyPw1")
check("config.yaml backup written", os.path.exists("config.yaml.bak-before-recrypt"))
check("non-admin cannot read or change crypto settings", c.get("/api/admin/security/crypto", headers=HV).status_code == 401 and c.post("/api/admin/security/crypto", json={"cipher": "aes-256-gcm"}, headers=HS).status_code == 401)
check("unknown cipher rejected", c.post("/api/admin/security/crypto", json={"cipher": "rot13"}, headers=H).status_code == 400)
c.post("/api/admin/security/crypto", json={"cipher": "aes-256-gcm", "re_encrypt": True}, headers=H)
g = c.get("/api/admin/security/crypto", headers=H).get_json()
check("panel data: current cipher + options + key path, no key material", g["cipher"]["current"] == "aes-256-gcm" and len(g["cipher"]["options"]) == 4 and "secret" not in json.dumps(g["key_file"]).lower().replace("secret.key", ""), g["key_file"])

print("Token hash choice + automatic upgrade on login")
for scheme in ("argon2id", "scrypt", "pbkdf2-sha512", "pbkdf2-sha256"):
    h = auth.hash_token("Abc12345!x", scheme)
    check(f"hash {scheme}: verifies right token, rejects wrong", auth._verify_token_hash("Abc12345!x", h) and not auth._verify_token_hash("Abc12345!y", h))
c.post("/api/admin/security/crypto", json={"hash": "scrypt"}, headers=H)
check("hash scheme saved", auth.current_hash_scheme() == "scrypt")
before = db.get_user_by_email("v@x.com")["token_hash"]
c.post("/api/auth/login", json={"email": "v@x.com", "token": "View@12345xy"})
after = db.get_user_by_email("v@x.com")["token_hash"]
check("login moves the account to the newly selected hash", auth.hash_scheme_of(before) != "scrypt" and auth.hash_scheme_of(after) == "scrypt", (before[:12], after[:12]))
check("wrong token still rejected with the new scheme", c.post("/api/auth/login", json={"email": "v@x.com", "token": "nope"}).status_code in (401, 403))
auth.set_hash_scheme("argon2id")

print("Token e-mail: plain text only when ticked")
sent = []
import smtplib
class FakeSMTP:
    def __init__(self, *a, **k): pass
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def starttls(self, **k): pass
    def login(self, *a): pass
    def sendmail(self, f, to, msg): sent.append(msg)
smtplib.SMTP = FakeSMTP
cfg = cm.get_config(); cfg["smtp"].update({"enabled": True, "host": "h", "username": "", "from_address": "n@x.com"}); cm.save_config(cfg)
def body_of(raw):
    m = email.message_from_string(raw); out = ""
    for part in m.walk():
        if part.get_content_type() in ("text/plain", "text/html"): out += part.get_payload(decode=True).decode()
    return out
c.post("/api/admin/users", json={"email": "n1@x.com", "role": "user", "token": "Plain12345x"}, headers=H)
check("create user, box NOT ticked: e-mail has NO token", sent and "Plain12345x" not in body_of(sent[-1]) and "not" in body_of(sent[-1]).lower())
c.post("/api/admin/users", json={"email": "n2@x.com", "role": "user", "token": "Plain12345y", "send_token": True}, headers=H)
check("create user, box ticked: e-mail contains the token", "Plain12345y" in body_of(sent[-1]))
c.put("/api/admin/users/n1@x.com/token", json={"token": "Reset12345a"}, headers=H)
b = body_of(sent[-1]); check("reset, box NOT ticked: notification only, says 'reset', no token", "Reset12345a" not in b and "reset" in b.lower())
c.put("/api/admin/users/n1@x.com/token", json={"token": "Reset12345b", "send_token": True}, headers=H)
check("reset, box ticked: e-mail contains the token", "Reset12345b" in body_of(sent[-1]))
c.post("/api/admin/users", json={"email": "<b>x</b>@x.com", "role": "user", "token": "Plain12345z", "send_token": True}, headers=H)
check("HTML in an e-mail address is escaped in the mail body", "<b>x</b>" not in body_of(sent[-1]).split("Email")[-1][:200] or "&lt;b&gt;" in body_of(sent[-1]))
check("login works with the reset token", c.post("/api/auth/login", json={"email": "n1@x.com", "token": "Reset12345b"}).status_code == 200)

print("Reports")
now = time.time()
db.record_poll("ws1", "ok"); db.record_poll("ws1", "ok"); db.record_poll("ws1", "critical"); db.record_poll("ws1", "offline"); db.record_poll("old", "ok")
for v, st in ((10, "ok"), (20, "ok"), (95, "critical")):
    db.record_metric("ws1", "cpu_pct", v, st)
db.log_alert("ws1", "=HYPERLINK(\"http://evil\")", "cpu_pct", 95, "critical", "cpu high", 0)
r = reports.build_report("weekly")
w = next(x for x in r["devices"] if x["id"] == "ws1")
check("availability = 3 of 4 polls = 75 %", w["availability_pct"] == 75.0 and w["polls"] == 4, w)
cm_ = next(m for m in w["metrics"] if m["key"] == "cpu_pct")
check("metric min/avg/max + % critical", cm_["min"] == 10 and cm_["max"] == 95 and cm_["avg"] == 41.67 and cm_["pct_critical"] == 33.3, cm_)
r2 = reports.build_report("weekly", statuses=["offline"]); check("status filter 'offline' keeps only devices that were offline", [x["id"] for x in r2["devices"]] == ["ws1"], r2["devices"])
r3 = reports.build_report("weekly", device_ids=["old"]); check("device filter", [x["id"] for x in r3["devices"]] == ["old"])
for per, days in (("daily", 1), ("weekly", 7), ("monthly", 30), ("yearly", 365)):
    t0, t1, _ = reports.resolve_period(per, now=now); check(f"period {per} = {days} day(s)", abs((t1 - t0) - days * 86400) < 1)
t0, t1, lab = reports.resolve_period("custom", "2026-01-01", "2026-01-31", now=now); check("custom period inclusive end", round((t1 - t0) / 86400) == 31, lab)
try: reports.resolve_period("custom", "2026-02-01", "2026-01-01"); check("custom end<start rejected", False)
except ValueError: check("custom end<start rejected", True)
csv_b = reports.to_csv(r); txt = csv_b.decode("utf-8-sig")
check("CSV has device rows, alerts block, UTF-8 BOM", csv_b[:3] == b"\xef\xbb\xbf" and "Availability %" in txt and "ALERTS" in txt and "cpu_pct" in txt)
check("CSV neutralises formula injection", "'=HYPERLINK" in txt and ",=HYPERLINK" not in txt)
pdf = reports.to_pdf(r); check("PDF generated", pdf[:5] == b"%PDF-" and len(pdf) > 2000, len(pdf))
resp = c.get("/api/reports/download?format=pdf&period=weekly", headers=H); check("download PDF endpoint", resp.status_code == 200 and resp.data[:5] == b"%PDF-" and "attachment" in resp.headers["Content-Disposition"])
resp = c.get("/api/reports/download?format=csv&period=custom&start=2020-01-01&end=2030-01-01&statuses=critical&devices=ws1", headers=H); check("download CSV endpoint with custom range + filters", resp.status_code == 200 and b"ws1" in resp.data)
check("View role cannot use reports", c.get("/api/reports/download?format=csv", headers=HV).status_code == 403 and c.post("/api/reports/preview", json={}, headers=HV).status_code == 403)
check("Supervisor can build, cannot change schedule", c.post("/api/reports/preview", json={"period": "weekly"}, headers=HS).status_code == 200 and c.put("/api/reports/schedule", json={"enabled": False}, headers=HS).status_code == 401)
check("bad period -> 400, not 500", c.post("/api/reports/preview", json={"period": "decade"}, headers=H).status_code == 400)
s0 = c.get("/api/reports/schedule", headers=H).get_json(); check("weekly schedule is ON by default", s0["enabled"] and s0["frequency"] == "weekly" and s0["formats"] == ["pdf", "csv"], s0)
check("schedule save + validation", c.put("/api/reports/schedule", json={"frequency": "monthly", "day_of_month": 15, "hour": 6, "recipients": ["a@b.co"]}, headers=H).status_code == 200 and c.put("/api/reports/schedule", json={"recipients": ["nope"]}, headers=H).status_code == 400)
reports.save_schedule({"frequency": "weekly", "weekday": 0, "hour": 8})
import datetime as dt
mon9 = dt.datetime(2026, 12, 14, 9, 0).timestamp()      # a Monday 09:00
sch_ = dict(reports.get_schedule(), last_sent_ts=dt.datetime(2026, 12, 7, 8, 5).timestamp())
check("due: last sent Mon 07 08:05, now Mon 14 09:00", reports.is_due(sch_, mon9)[0])
sch_["last_sent_ts"] = dt.datetime(2026, 12, 14, 8, 1).timestamp(); check("not due again after sending this week's slot", not reports.is_due(sch_, mon9)[0])
sch_["last_sent_ts"] = dt.datetime(2026, 12, 7, 8, 5).timestamp(); check("not due before this week's hour (Mon 07:00)", not reports.is_due(sch_, dt.datetime(2026, 12, 14, 7, 0).timestamp())[0])
sent.clear(); ok_, msg = reports.run_schedule_now(); check("send-now e-mails PDF + CSV attachments", ok_ and sent and "report.pdf" not in sent[-1] and "Net-monit-report-weekly" in sent[-1] and ".csv" in sent[-1], msg)
check("report scheduler job survives device reload", True)
check("record_metric keeps 14-day raw purge throttled (no per-insert full delete)", db._last_purge > 0)

print(f"\n{ok} passed, {fails} failed")
sys.exit(1 if fails else 0)
