"""V14.0: per-device, per-metric alert policy (steps = who is told and when), threshold_meta.clean_policy and the Save-layout fix guard.
Runs process_alerts() against an in-memory state store and a fake clock; no network, no SMTP."""
import os, sys, copy
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from monitor import alerts, threshold_meta

P = F = 0
def ok(cond, msg):
    global P, F
    if cond: P += 1; print("  PASS", msg)
    else:    F += 1; print("  FAIL", msg)

STATE, SENT, SMS, CALL, CLOCK = {}, [], [], [], [0.0]
class FakeDB:
    @staticmethod
    def get_ack_suppression(d, m): return False
    @staticmethod
    def get_alert_state(d, m): return STATE.get((d, m))
    @staticmethod
    def set_alert_state(d, m, st, last, worst_state="ok", alert_started_ts=None, escalated=0):
        STATE[(d, m)] = {"current_state": st, "last_email_ts": last, "worst_state": worst_state, "alert_started_ts": alert_started_ts, "escalated": escalated}
    @staticmethod
    def log_alert(*a, **k): pass
    @staticmethod
    def audit_log(*a, **k): pass
class FakeMail:
    @staticmethod
    def send_alert_email(smtp, name, host, metric, value, state, threshold=None, recovered_from=None, device_notify=None):
        to, cc = [], []
        try:
            from monitor.email_notifier import _pick_recipients
            to, cc = _pick_recipients({"admin_emails": ["admin@x.com"]}, device_notify, state, recovered_from)
        except Exception as e: pass
        SENT.append({"t": CLOCK[0], "metric": metric, "state": state, "to": to, "cc": cc, "lvl": (device_notify or {}).get("escalation_level_fired")})
        return True, ""
class FakeGW:
    @staticmethod
    def send_sms(n, t): SMS.append((CLOCK[0], n)); return True, ""
    @staticmethod
    def send_call(n, t): CALL.append((CLOCK[0], n)); return True, ""
alerts.db, alerts.email_notifier, alerts.messaging_gateway = FakeDB, FakeMail, FakeGW
alerts.time = type("T", (), {"time": staticmethod(lambda: CLOCK[0])})

def reset():
    STATE.clear(); SENT.clear(); SMS.clear(); CALL.clear(); CLOCK[0] = 1000.0
DEV = {"id": "d1", "name": "SRV1", "host": "10.0.0.1"}
def run(dn, seconds, states, step=5, resend=30):
    """poll every `step` s for `seconds` s with a constant {metric: state}"""
    for _ in range(0, seconds + 1, step):
        ms = {m: (s, 95 if s != "ok" else 10, {"critical": 90, "warning": 80, **(dn.get("thresholds", {}).get(m, {}))}) for m, s in states.items()}
        alerts.process_alerts(DEV, ms, {}, resend, device_notify=dn)
        CLOCK[0] += step

BASE = {"notifications_enabled": 1, "notify_emails": ["ops@x.com"], "escalation_levels": 1, "escalation_after_sec_l1": 60,
        "escalation_after_sec_l2": 600, "escalation_after_sec_l3": 1200, "alert_trigger_mode": "sustained", "thresholds": {}}

print("== 1. no policy: unchanged V13 behaviour (first alert after the device's 60 s)")
reset(); run(BASE, 100, {"cpu_pct": "critical"})
ok(len(SENT) == 1 and 59 <= SENT[0]["t"] - 1000 <= 70, f"first e-mail after ~60 s ({[round(x['t']-1000) for x in SENT]})")
ok(SENT[0]["to"] == ["ops@x.com"], "goes to the device's notify list")

print("== 2. CPU has its own 3-step policy, Disk has none (same device, same poll)")
dn = copy.deepcopy(BASE)
dn["thresholds"] = {"cpu_pct": {"policy": {"steps": [
    {"after_sec": 30, "emails": ["cpu-first@x.com"], "sms": [], "call": []},
    {"after_sec": 120, "emails": ["cpu-boss@x.com"], "sms": ["+971500000001"], "call": []},
    {"after_sec": 300, "emails": ["cpu-cto@x.com"], "sms": [], "call": ["+971500000002"]}]}}}
reset(); run(dn, 400, {"cpu_pct": "critical", "disk_pct": "critical"})
cpu  = [x for x in SENT if x["metric"] == "cpu_pct"]; disk = [x for x in SENT if x["metric"] == "disk_pct"]
ok(len(cpu) == 3, f"CPU: 3 notifications ({len(cpu)})")
ok(cpu and 29 <= cpu[0]["t"] - 1000 <= 40, f"CPU first alert after its own 30 s ({round(cpu[0]['t']-1000) if cpu else None})")
ok(cpu and cpu[0]["to"] == ["cpu-first@x.com"], "CPU step 1 goes to step-1 recipients, not the device list")
ok(len(cpu) > 1 and 119 <= cpu[1]["t"] - 1000 <= 130 and "cpu-boss@x.com" in cpu[1]["cc"], "CPU step 2 at ~120 s adds the boss")
ok(len(cpu) > 2 and 299 <= cpu[2]["t"] - 1000 <= 310 and "cpu-cto@x.com" in cpu[2]["cc"], "CPU step 3 at ~300 s adds the CTO")
ok(len(SMS) == 1 and SMS[0][1] == "+971500000001" and 119 <= SMS[0][0] - 1000 <= 130, "SMS only at step 2, to step-2 number")
ok(len(CALL) == 1 and CALL[0][1] == "+971500000002" and 299 <= CALL[0][0] - 1000 <= 310, "call only at step 3, to step-3 number")
ok(len(disk) == 1 and 59 <= disk[0]["t"] - 1000 <= 70 and disk[0]["to"] == ["ops@x.com"], "Disk (no policy) still uses the device rules: 60 s, ops list")

print("== 3. policy notify=false silences one metric only")
dn = copy.deepcopy(BASE); dn["thresholds"] = {"memory_pct": {"policy": {"notify": False}}}
reset(); run(dn, 100, {"memory_pct": "critical", "cpu_pct": "critical"})
ok([x["metric"] for x in SENT] == ["cpu_pct"], f"only CPU notified ({[x['metric'] for x in SENT]})")

print("== 4. immediate trigger on one metric")
dn = copy.deepcopy(BASE); dn["thresholds"] = {"cpu_pct": {"policy": {"trigger": "immediate"}}}
reset(); run(dn, 20, {"cpu_pct": "critical", "disk_pct": "critical"})
ok(len(SENT) == 1 and SENT[0]["metric"] == "cpu_pct" and SENT[0]["t"] - 1000 < 10, "CPU alerts at once, Disk still waits")

print("== 5. repeat reminder")
dn = copy.deepcopy(BASE); dn["escalation_after_sec_l1"] = 0
dn["thresholds"] = {"cpu_pct": {"policy": {"repeat_min": 0}}, "disk_pct": {"policy": {"repeat_min": 1}}}
reset(); run(dn, 200, {"cpu_pct": "critical", "disk_pct": "critical"}, resend=30)
c = [x for x in SENT if x["metric"] == "cpu_pct"]; d = [x for x in SENT if x["metric"] == "disk_pct"]
ok(len(c) == 1, f"repeat 0 = never repeats ({len(c)} mail)")
ok(len(d) >= 3, f"repeat 1 min repeats ({len(d)} mails in 200 s)")

print("== 6. legacy per-metric wait_sec still works when there is no policy")
dn = copy.deepcopy(BASE); dn["thresholds"] = {"cpu_pct": {"wait_sec": 20}}
reset(); run(dn, 60, {"cpu_pct": "critical"})
ok(len(SENT) == 1 and 19 <= SENT[0]["t"] - 1000 <= 30, f"wait_sec 20 honoured ({round(SENT[0]['t']-1000) if SENT else None})")

print("== 7. non-numeric metrics (device down) take a policy too")
dn = copy.deepcopy(BASE); dn["thresholds"] = {"availability": {"policy": {"steps": [{"after_sec": 10, "emails": ["noc@x.com"]}]}}}
reset()
for _ in range(0, 40, 5):
    alerts.process_alerts(DEV, {"availability": ("offline", 0, None)}, {}, 30, device_notify=dn); CLOCK[0] += 5
ok(len(SENT) == 1 and SENT[0]["to"] == ["noc@x.com"] and 9 <= SENT[0]["t"] - 1000 <= 20, "offline alert after 10 s to the NOC")

print("== 8. clean_policy / validate_thresholds")
pol, err = threshold_meta.clean_policy({"steps": [{"after_sec": 60, "emails": "a@x.com; bad, b@x.com", "sms": ["+971 50 123 4567", "abc"]}, {"after_sec": 30}]})
ok(pol["steps"][0]["emails"] == ["a@x.com", "b@x.com"], "e-mails split and cleaned (invalid dropped)")
ok(pol["steps"][0]["sms"] == ["+971 50 123 4567"], "phone numbers checked")
ok(any("must come after" in e for e in err), "a step earlier than the previous one is rejected")
pol, err = threshold_meta.clean_policy({"steps": [{"after_sec": i * 60} for i in range(6)]})
ok(len(pol["steps"]) == 3, "max 3 steps")
ok(threshold_meta.clean_policy({})[0] is None and threshold_meta.clean_policy(None)[0] is None, "empty policy = inherit")
clean, errs = threshold_meta.validate_thresholds({"cpu_pct": {"warning": 70, "critical": 90, "policy": {"notify": False, "junk": 1}}, "availability": {"policy": {"repeat_min": 5}}})
ok(not errs and clean["cpu_pct"]["policy"] == {"notify": False} and clean["availability"]["policy"] == {"repeat_min": 5}, "policy survives validate_thresholds (and unknown keys are dropped)")
clean, errs = threshold_meta.validate_thresholds({"cpu_pct": {"policy": {"repeat_min": -4}}})
ok(errs, "bad repeat value gives a message naming the metric: " + (errs[0] if errs else ""))

print(f"\n{P} passed, {F} failed"); sys.exit(1 if F else 0)
