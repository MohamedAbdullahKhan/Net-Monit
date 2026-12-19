"""V12.9 tests. Run:  python tests/test_v129_backend.py  (throw-away project copy; real pwsh used when available)."""
import importlib.util, importlib.machinery  # noqa: F401
import os, sys, json, time, shutil, socket, threading
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _tmpenv
ROOT = _tmpenv.make_copy()
import app as A
from monitor import auth, database as db, config_manager as cm, reports
from monitor.checkers import powershell_check as pc, disk_usage_check as du
ok = fails = 0
def check(name, cond, extra=""):
    global ok, fails
    if cond: ok += 1; print("  PASS", name)
    else: fails += 1; print("  FAIL", name, extra)

PWSH = shutil.which("pwsh") or ("/tmp/pwsh/pwsh" if os.path.exists("/tmp/pwsh/pwsh") else None)
if PWSH:
    os.environ["DOTNET_SYSTEM_GLOBALIZATION_INVARIANT"] = "1"; os.environ["PATH"] = os.path.dirname(PWSH) + os.pathsep + os.environ["PATH"]
B = "Write-Output '{\"a\":1}'"

print("WinRM pre-flight and clear errors")
r = pc.run_ps_script("srv.example.local", B, remote=True, username="D\\u", password="")
check("empty stored password -> clear message, not 'Cannot bind argument ... empty string'", "No password is saved" in r.get("error", ""), r)
r = pc.run_ps_script("no-such-host.invalid", B, remote=True, username="D\\u", password="x")
check("unresolvable name -> DNS message", r.get("error", "").startswith("DNS:"), r)
r = pc.run_ps_script("127.0.0.1", B, remote=True, username="D\\u", password="x")
check("closed port -> exact TCP message", "TCP port 5985" in r.get("error", "") and "refused" in r.get("error", ""), r)
s6 = socket.socket(); s6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s6.bind(("127.0.0.1", 5986)); s6.listen(5)
threading.Thread(target=lambda: [s6.accept()[0].close() for _ in range(5)], daemon=True).start()
msg = pc.preflight("127.0.0.1")
check("5985 closed but 5986 open -> tells to use HTTPS", msg and "HTTPS" in msg and "5986" in msg, msg)
check("HTTPS port reachable -> pre-flight passes", pc.preflight("127.0.0.1", ssl=True) is None)
s6.close()
check("conn_args reads use_ssl / port / skip_cert_check", pc.conn_args({"use_ssl": True, "port": 5986, "skip_cert_check": True}) == {"ssl": True, "port": 5986, "skip_ca": True})
if PWSH:
    s5 = socket.socket(); s5.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s5.bind(("127.0.0.1", 5985)); s5.listen(5)
    threading.Thread(target=lambda: [s5.accept()[0].close() for _ in range(5)], daemon=True).start()
    r = pc.run_ps_script("127.0.0.1", B, remote=True, username="D\\u", password="x", timeout=60)
    check("launcher reaches Invoke-Command (no parameter-binding error)", "empty string" not in r.get("error", "") and "parameter" not in r.get("error", "").lower().replace("parameter set", ""), r)
    s5.close()

m = pc.unreachable_message("APP-DB2.x.local", "10.1.2.3", ["10.1.2.3"], 5985, False, [445], None)
check("timeout + other ports up -> says the server IS up and the firewall blocks WinRM", "IS up" in m and "445" in m and "Windows Remote Management" in m, m)
m = pc.unreachable_message("APP-DB2.x.local", "10.1.2.3", ["10.1.2.3", "fe80::1"], 5985, False, [], None)
check("timeout + nothing answers -> server off / wrong DNS address / blocked, names the IP", "switched off" in m and "10.1.2.3" in m and "DNS name points" in m, m)
m = pc.unreachable_message("h", "10.1.2.3", ["10.1.2.3"], 5985, True, [], None)
check("refused -> WinRM not enabled", "WinRM is not enabled" in m)
m = pc.unreachable_message("h", "10.1.2.3", ["10.1.2.3"], 5985, False, [], 5986)
check("5986 open -> use HTTPS", "HTTPS" in m and "5986" in m)

print("Shared-drive checker")
stub = r'''
function Get-CimInstance { [CmdletBinding()] param([Parameter(Position=0)][string]$ClassName,[string]$Filter)
  if ($Filter -match "D:") { [pscustomobject]@{DeviceID='D:';Size=[uint64](0.97TB);FreeSpace=[uint64](404GB)} }
  elseif ($Filter -match "C:") { [pscustomobject]@{DeviceID='C:';Size=[uint64](99.3GB);FreeSpace=[uint64](53.6GB)} }
  elseif ($Filter -match "Z:") { [pscustomobject]@{DeviceID='Z:';Size=[uint64]0;FreeSpace=[uint64]0} } }
'''
if PWSH:
    for path, pct_exp in (("C:", 46.0), ("D:\\", 59.5)):
        r = pc.run_ps_script("h", stub + du._windows_ps_snippet(path), remote=False, timeout=60)
        check(f"drive {path}: real used % ({pct_exp}) from CIM, with total and free", abs(r.get("disk_pct", -1) - pct_exp) < 0.6 and r.get("total_gb", 0) > 90 and r.get("free_gb", 0) > 50, r)
    r = pc.run_ps_script("h", stub + du._windows_ps_snippet("Z:"), remote=False, timeout=60)
    check("size 0 is an ERROR, never a fake '0.0 %'", "0 bytes" in r.get("error", ""), r)
    r = pc.run_ps_script("h", stub + du._windows_ps_snippet("Q:"), remote=False, timeout=60)
    check("missing drive -> clear error", "does not exist" in r.get("error", ""), r)
d0 = du._decorate({"reachable": True, "disk_pct": 0.0, "free_gb": 0.0, "total_gb": 0.0}, "D:")
check("python guard: total 0 -> unreachable with message", d0["reachable"] is False and "0" in d0["error"], d0)
d1 = du._decorate({"reachable": True, "disk_pct": 46.0, "free_gb": 53.6, "total_gb": 99.3}, "C:")
check("disk result carries used/free GB, free % and a disks[] entry", d1["used_gb"] == 45.7 and d1["free_pct"] == 54.0 and d1["disks"][0]["size_gb"] == 99.3, d1)
shutil_ps = du._windows_ps_snippet("\\\\fs01\\Share'Dir")
check("UNC path with a quote is escaped inside the script", "\\\\fs01\\Share''Dir" in shutil_ps)

print("Reports: disk capacity + per-disk history")
db.init_db(); auth.add_user("t@x.com", "admin", "Test@12345xy")
c = A.app.test_client(); H = {"X-Session-Token": c.post("/api/auth/login", json={"email": "t@x.com", "token": "Test@12345xy"}).get_json()["session"]}
cfg = cm.get_config(); cfg["devices"].append({"id": "fs1", "name": "FS1", "host": "10.0.0.9", "type": "windows", "method": "disk_usage", "disk": {"os": "windows", "path": "D:"}}); cm.save_config(cfg)
conn = db.get_connection()
with conn:
    conn.execute("INSERT OR REPLACE INTO device_status (device_id,name,type,method,host,status,last_checked,last_error,metrics_json) VALUES (?,?,?,?,?,?,?,?,?)",
                 ("fs1", "FS1", "windows", "disk_usage", "10.0.0.9", "ok", time.time(), "", json.dumps({"disks": [{"drive": "C:", "size_gb": 99.3, "free_gb": 53.6, "used_pct": 46.0}, {"drive": "D:", "size_gb": 993.0, "free_gb": 404.0, "used_pct": 59.3}]})))
db.record_poll("fs1", "ok"); db.record_metric("fs1", "disk_used_pct:D:", 59.3, "ok"); db.record_metric("fs1", "bandwidth_pct", 12.5, "ok")
conn.close()
rep = reports.build_report("weekly")
fs = next(x for x in rep["devices"] if x["id"] == "fs1")
check("report has total / used / free GB and % for every disk", len(fs["disks"]) == 2 and fs["disks"][1]["total_gb"] == 993.0 and fs["disks"][1]["used_gb"] == 589.0 and fs["disks"][1]["free_pct"] == 40.7, fs["disks"])
labels = {m["label"] for m in fs["metrics"]}
check("per-disk history and bandwidth appear in the metric statistics", "Disk D: used" in labels and "Bandwidth" in labels, labels)
csv_txt = reports.to_csv(rep).decode("utf-8-sig")
check("CSV has the DISK CAPACITY block", "DISK CAPACITY" in csv_txt and "993.0" in csv_txt and "589.0" in csv_txt)
check("PDF still builds with the disk table", reports.to_pdf(rep)[:5] == b"%PDF-")

print("Scheduler default selection")
from monitor import scheduler as sch
check("PowerShell devices without a saved list now include bandwidth", "bandwidth_pct" in sch.selected_metrics({"method": "powershell"}))

print("Admin security page data")
g = c.get("/api/admin/security/crypto", headers=H).get_json()
check("api still returns options + inventory for the redesigned page", g["cipher"]["options"] and "stored_secrets" in g and "token_hashes" in g)

print(f"\n{ok} passed, {fails} failed")
sys.exit(1 if fails else 0)
