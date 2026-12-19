"""V14.0: the Alerts window's payload through the REAL endpoint, the real SQLite row and the real alert engine (no fakes for storage).
Run: python tests/test_v140_endpoint.py  (throw-away project copy)"""
import os, sys, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _tmpenv
ROOT = _tmpenv.make_copy()
import app as A
from monitor import auth, database as db, alerts, config_manager as cm
ok = fails = 0
def check(name, cond, extra=""):
    global ok, fails
    if cond: ok += 1; print("  PASS", name)
    else: fails += 1; print("  FAIL", name, extra)

db.init_db(); auth.add_user("t@x.com", "admin", "Test@12345xy"); auth.add_user("v@x.com", "user", "View@12345xy")
c = A.app.test_client()
def login(e, t): return {"X-Session-Token": c.post("/api/auth/login", json={"email": e, "token": t}).get_json()["session"]}
H = login("t@x.com", "Test@12345xy"); HV = login("v@x.com", "View@12345xy")

payload = {
  "notifications_enabled": 1, "notify_emails": ["ops@corp.com"], "escalation_emails_l1": [], "escalation_emails_l2": ["lead@corp.com"], "escalation_emails_l3": ["cto@corp.com"],
  "escalation_after_sec_l1": 60, "escalation_after_sec_l2": 600, "escalation_after_sec_l3": 3600, "escalation_levels": 3,
  "alert_trigger_mode": "sustained", "alert_notify_mode": "immediate", "notify_cooldown_sec": 300,
  "sms_numbers_l1": [], "sms_numbers_l2": ["+971500000009"], "sms_numbers_l3": [], "call_numbers_l1": [], "call_numbers_l2": [], "call_numbers_l3": ["+971 50 111 2233"],
  "thresholds": {
    "cpu_pct": {"enabled": True, "warning": 70, "critical": 90, "policy": {"trigger": "immediate", "repeat_min": 15, "steps": [
        {"after_sec": 0, "emails": ["noc@corp.com"], "sms": ["+971500000001"], "call": []}, {"after_sec": 300, "emails": ["boss@corp.com", "bad address"], "sms": [], "call": ["12"]}], "junk": 1}},
    "availability": {"policy": {"notify": False}},
    "disk_pct": {"critical": 95, "wait_sec": 120}}}
print("endpoint")
r = c.post("/api/devices/dev1/notify", json=payload, headers=H)
check("POST accepted", r.status_code == 200 and r.get_json().get("ok"), r.get_data(as_text=True))
got = c.get("/api/devices/dev1/notify", headers=H).get_json()
pol = got["thresholds"]["cpu_pct"]["policy"]
check("policy round-trips through SQLite", pol["trigger"] == "immediate" and pol["repeat_min"] == 15 and len(pol["steps"]) == 2, pol)
check("junk keys, invalid e-mail and invalid phone are cleaned server-side", "junk" not in pol and pol["steps"][1]["emails"] == ["boss@corp.com"] and pol["steps"][1]["call"] == [], pol)
check("offline policy notify=false stored", got["thresholds"]["availability"]["policy"] == {"notify": False})
check("old wait_sec kept", got["thresholds"]["disk_pct"]["wait_sec"] == 120)
check("device-level levels/times/numbers stored", got["escalation_levels"] == 3 and got["escalation_after_sec_l3"] == 3600 and got["call_numbers_l3"] == ["+971 50 111 2233"] and got["sms_numbers_l2"] == ["+971500000009"])
bad = json.loads(json.dumps(payload)); bad["thresholds"]["cpu_pct"]["policy"]["steps"][1]["after_sec"] = -5
r = c.post("/api/devices/dev1/notify", json=bad, headers=H)
check("bad step time -> HTTP 400 with a message naming the metric", r.status_code == 400 and "CPU usage" in r.get_json()["error"], r.get_data(as_text=True))
check("rejected save left the stored row untouched", c.get("/api/devices/dev1/notify", headers=H).get_json()["thresholds"]["cpu_pct"]["policy"]["steps"][1]["after_sec"] == 300)
check("non-admin cannot read or write", c.post("/api/devices/dev1/notify", json=payload, headers=HV).status_code == 401 and c.get("/api/devices/dev1/notify", headers=HV).status_code == 401)

print("engine reads the saved row")
sent, sms = [], []
class M:
    @staticmethod
    def send_alert_email(smtp, n, h, metric, v, st, threshold=None, recovered_from=None, device_notify=None):
        sent.append((metric, st, (device_notify or {}).get("notify_emails"), (device_notify or {}).get("escalation_level_fired"))); return True, ""
class G:
    @staticmethod
    def send_sms(n, t): sms.append(n); return True, ""
    send_call = send_sms
alerts.email_notifier, alerts.messaging_gateway = M, G
dn = db.get_device_notify("dev1")
dev = {"id": "dev1", "name": "SRV", "host": "10.0.0.5"}
ms = {"cpu_pct": ("critical", 97, {"critical": 90, "warning": 70, "policy": dn["thresholds"]["cpu_pct"]["policy"]}),
      "availability": ("offline", 0, None)}
alerts.process_alerts(dev, ms, {}, 30, device_notify=dn)
check("CPU alerts AT ONCE (immediate) to its own step-1 list + SMS", ("cpu_pct", "critical", ["noc@corp.com"], 1) in sent and sms == ["+971500000001"], (sent, sms))
check("offline stays silent (policy notify=false)", not any(s[0] == "availability" for s in sent), sent)
check("alert state is stored in SQLite", db.get_alert_state("dev1", "cpu_pct")["current_state"] == "critical")
print(f"\n{ok} passed, {fails} failed"); sys.exit(1 if fails else 0)
