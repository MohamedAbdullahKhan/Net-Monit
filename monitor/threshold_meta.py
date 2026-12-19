# =============================================================================
# Net-monit V11.3 -- Threshold metric catalogue (single source of truth)
# Copyright (c) 2024-2026 Abdullah | InfoXtek.com
# =============================================================================
"""
threshold_meta.py

ONE place that says which metrics exist, what they mean, which monitoring method produces them, which
direction is "bad", the allowed range and the recommended warning/critical values.

Used by:
  * monitor/alerts.py          -> DEFAULT_THRESHOLDS, the list of evaluated metrics, alert wording
  * app.py                     -> GET /api/threshold-meta (the Settings and Devices pages render from it)
                                  and server-side validation of every threshold save
  * monitor/email_notifier.py  -> human metric names and units in alert emails

Before V11.3 the Settings screens kept their own copies of the six DEVICE metrics, had no entry for
sites (method "url") and fell back to showing device metrics (CPU, memory, disk ...) for a website.
Add a metric HERE and every screen, the alert engine and the validation pick it up.

Fields per metric
  label, unit          shown in the UI and in alert text ("Response time", "ms")
  group                "device" | "site"
  lower_is_worse       True when a SMALLER value is the bad one (SSL days left). Default False.
  min, max             allowed range for a threshold value (UI hint + server validation)
  warning, critical    recommended / built-in default values
  good                 one sentence: what a healthy value looks like
  hint                 one sentence: what the metric means and what a bad value usually points to
"""

METRICS = {
    # ---------------------------------------------------------------- device metrics (unchanged values)
    "latency_ms": dict(
        label="Latency", unit="ms", group="device", min=1, max=10000, warning=100, critical=300,
        good="under 50 ms on a LAN, under 150 ms across a WAN",
        hint="Ping round-trip time to the device. High = congested link, overloaded device or a long path."),
    "packet_loss_pct": dict(
        label="Packet loss", unit="%", group="device", min=0, max=100, warning=5, critical=20,
        good="0 %",
        hint="Share of ping packets that got no reply. Anything above 0 on a wired link deserves a look."),
    "cpu_pct": dict(
        label="CPU usage", unit="%", group="device", min=1, max=100, warning=75, critical=90,
        good="under 60 % on average",
        hint="Processor load. Sustained high load = a runaway process or an under-sized machine."),
    "memory_pct": dict(
        label="Memory usage", unit="%", group="device", min=1, max=100, warning=80, critical=95,
        good="under 70 %",
        hint="RAM in use. Near 100 % the system starts swapping and slows down or kills processes."),
    "disk_pct": dict(
        label="Disk usage", unit="%", group="device", min=1, max=100, warning=80, critical=95,
        good="under 75 %",
        hint="Space used on the monitored disk or share. A full disk stops databases, logs and updates."),
    "bandwidth_pct": dict(
        label="Bandwidth usage", unit="%", group="device", min=1, max=100, warning=70, critical=90,
        good="under 60 % of the link speed",
        hint="Interface utilisation. Sustained high values mean the link is close to saturation."),
    # ---------------------------------------------------------------- site (website / URL) metrics
    "response_ms": dict(
        label="Response time", unit="ms", group="site", min=1, max=60000, warning=1000, critical=5000,
        good="under 500 ms",
        hint="Time until the site starts answering (DNS + connect + TLS + server think time, redirects included). "
             "High = slow or overloaded server, heavy page, or a poor network path."),
    "ssl_days_left": dict(
        label="SSL certificate expires in", unit="days", group="site", lower_is_worse=True,
        min=1, max=825, warning=30, critical=7,
        good="more than 30 days",
        hint="Days until the site's certificate expires. ALERTS WHEN THE VALUE FALLS BELOW the threshold. "
             "At 0 the certificate is expired and browsers block the site."),
    "ssl_handshake_ms": dict(
        label="SSL handshake time", unit="ms", group="site", min=1, max=30000, warning=500, critical=1500,
        good="under 300 ms",
        hint="Time to negotiate the encrypted connection after it opens. High = distant or overloaded server/proxy, "
             "or very heavy TLS settings."),
    "dns_ms": dict(
        label="DNS lookup time", unit="ms", group="site", min=1, max=10000, warning=300, critical=1000,
        good="under 100 ms",
        hint="Time to turn the site name into an IP address. High = slow or failing DNS server."),
    "connect_ms": dict(
        label="TCP connect time", unit="ms", group="site", min=1, max=30000, warning=300, critical=1000,
        good="under 100 ms in the same region, under 300 ms overseas",
        hint="Time to open the network connection to the server. Pure network distance/congestion; "
             "high with a fast server = a network path problem."),
}

# Metrics offered per monitoring method (the screens show ONLY these). Unknown method -> device metrics.
DEVICE_METRICS = [k for k, m in METRICS.items() if m["group"] == "device"]
SITE_METRICS = [k for k, m in METRICS.items() if m["group"] == "site"]
METHOD_METRICS = {
    "ping":       ["latency_ms", "packet_loss_pct"],
    "snmp":       ["latency_ms", "packet_loss_pct", "cpu_pct", "bandwidth_pct"],
    "powershell": ["latency_ms", "packet_loss_pct", "cpu_pct", "memory_pct", "disk_pct", "bandwidth_pct"],
    "ssh":        ["latency_ms", "packet_loss_pct", "cpu_pct", "memory_pct", "disk_pct"],
    "disk_usage": ["disk_pct", "latency_ms"],
    "url":        ["response_ms", "ssl_days_left", "ssl_handshake_ms", "dns_ms", "connect_ms"],
}
ALL_KEYS = list(METRICS.keys())

# V11.3 patch 04: device TYPES (what the thing is) and METHODS (how it is checked), for filters and scoped thresholds.
DEVICE_TYPES = [
    ("network", "Network device"), ("router", "Router"), ("switch", "Switch"), ("firewall", "Firewall"),
    ("wireless", "Wireless AP"), ("windows", "Windows server"), ("linux", "Linux server"), ("vmware", "VMware host"),
    ("nas", "NAS / Storage"), ("printer", "Printer"), ("ups", "UPS"), ("camera", "IP Camera"), ("other", "Other"),
]
TYPE_LABELS = dict(DEVICE_TYPES)
METHOD_LABELS = {"ping": "Ping (ICMP)", "snmp": "SNMP", "powershell": "PowerShell (Windows)", "ssh": "SSH (Linux)",
                 "disk_usage": "Shared folders / disks", "url": "Websites"}
SCOPE_KINDS = ("type", "method")


# What a TYPE of device is normally checked with, used only when no device of that type exists yet.
TYPE_DEFAULT_METHODS = {
    "network": ["ping", "snmp"], "router": ["ping", "snmp"], "switch": ["ping", "snmp"], "firewall": ["ping", "snmp"],
    "wireless": ["ping", "snmp"], "windows": ["powershell"], "linux": ["ssh"], "vmware": ["ping", "snmp"],
    "nas": ["ping", "disk_usage"], "printer": ["ping"], "ups": ["ping", "snmp"], "camera": ["ping"], "other": ["ping"],
}


def type_metrics(type_id, methods_in_use=None):
    """Metrics worth offering for a TYPE: exactly those its devices can report, i.e. the union of the metrics of the
    methods those devices are checked with (a firewall checked only by ping -> latency + packet loss; a Linux server
    checked by SSH -> latency, loss, CPU, memory, disk). With no device of that type yet, the usual methods for the type
    are assumed. Websites (method url) never count. Catalogue order."""
    methods = [m for m in (methods_in_use or []) if m != "url"] or TYPE_DEFAULT_METHODS.get(type_id, ["ping"])
    got = []
    for m in methods:
        for k in METHOD_METRICS.get(m, []):
            if k not in got:
                got.append(k)
    return [k for k in DEVICE_METRICS if k in got] or list(DEVICE_METRICS)


def scope_metrics(kind, key):
    """Metrics a scoped threshold table offers: a METHOD scope only the metrics that method produces; a TYPE scope
    all device metrics (what is measured depends on how each device of that type is checked)."""
    if kind == "method":
        return list(METHOD_METRICS.get(key, DEVICE_METRICS))
    return list(DEVICE_METRICS)



def default_thresholds() -> dict:
    """{metric: {warning, critical[, lower_is_worse]}} -- what alerts.DEFAULT_THRESHOLDS is built from."""
    out = {}
    for k, m in METRICS.items():
        d = {"warning": m["warning"], "critical": m["critical"]}
        if m.get("lower_is_worse"):
            d["lower_is_worse"] = True
        out[k] = d
    return out


def metrics_for_method(method: str) -> list:
    return list(METHOD_METRICS.get(method or "", DEVICE_METRICS))


def label(metric: str) -> str:
    m = METRICS.get(metric)
    return m["label"] if m else metric.replace("_", " ")


def unit(metric: str) -> str:
    m = METRICS.get(metric)
    return m["unit"] if m else ""


def label_with_unit(metric: str) -> str:
    m = METRICS.get(metric)
    return f"{m['label']} ({m['unit']})" if m else metric.replace("_", " ")


def _num(v):
    try:
        f = float(v)
    except (TypeError, ValueError):
        return v
    return int(f) if f == int(f) else round(f, 1)


def format_threshold(metric: str, value) -> str:
    """'1000 ms' for higher-is-worse, 'below 30 days' for lower-is-worse. '' when value is None."""
    if value is None:
        return ""
    m = METRICS.get(metric) or {}
    u = f" {m['unit']}" if m.get("unit") else ""
    pre = "below " if m.get("lower_is_worse") else ""
    return f"{pre}{_num(value)}{u}"


def format_value(metric: str, value) -> str:
    m = METRICS.get(metric) or {}
    u = f" {m['unit']}" if m.get("unit") else ""
    return f"{_num(value)}{u}"


def public_catalogue() -> dict:
    """What GET /api/threshold-meta returns."""
    return {"metrics": METRICS, "methods": METHOD_METRICS,
            "device_metrics": DEVICE_METRICS, "site_metrics": SITE_METRICS}


# V14.0: per-metric alert POLICY (stored inside thresholds[metric]["policy"], so it follows the same per-device storage).
#   {"notify": bool|None,           alerts for this metric on/off (None = follow the device)
#    "trigger": "immediate"|"sustained"|None,
#    "repeat_min": int|None,        re-send reminder every N minutes while still bad (None = global resend interval)
#    "steps": [ {"after_sec": int, "emails": [..], "sms": [..], "call": [..]}, ... up to 3 ] }
# steps[0] is the first alert (fires after the confirm time), steps[1]/[2] are escalations counted from the start of the problem.
MAX_STEPS = 3
_PHONE_OK = set("+0123456789 -()")


def _clean_list(v, kind):
    if isinstance(v, str):
        v = [x for x in v.replace(";", ",").replace("\n", ",").split(",")]
    out = []
    for x in (v if isinstance(v, list) else []):
        x = str(x).strip()
        if not x or x in out:
            continue
        if kind == "email":
            if "@" in x and " " not in x and len(x) <= 254:
                out.append(x)
        elif all(ch in _PHONE_OK for ch in x) and sum(ch.isdigit() for ch in x) >= 5 and len(x) <= 24:
            out.append(x)
    return out


def clean_policy(pol):
    """-> (cleaned_policy_or_None, errors). Unknown keys are dropped; an empty policy means 'inherit everything'."""
    if pol in (None, "", {}):
        return None, []
    if not isinstance(pol, dict):
        return None, ["Alert policy must be an object."]
    errors, out = [], {}
    if pol.get("notify") is not None:
        out["notify"] = bool(pol["notify"])
    if pol.get("trigger") in ("immediate", "sustained"):
        out["trigger"] = pol["trigger"]
    if pol.get("repeat_min") not in (None, ""):
        try:
            rm = int(pol["repeat_min"])
            if rm < 0 or rm > 10080:
                raise ValueError
            out["repeat_min"] = rm
        except (TypeError, ValueError):
            errors.append("Repeat reminder must be 0 to 10080 minutes.")
    steps = pol.get("steps")
    if isinstance(steps, list) and steps:
        clean, last = [], -1
        for i, st in enumerate(steps[:MAX_STEPS]):
            if not isinstance(st, dict):
                continue
            try:
                after = int(st.get("after_sec", 0))
                if after < 0 or after > 7 * 86400:
                    raise ValueError
            except (TypeError, ValueError):
                errors.append(f"Step {i + 1}: time must be 0 or more seconds (max 7 days).")
                continue
            if after < last:
                errors.append(f"Step {i + 1}: must come after step {i} ({after}s is earlier than {last}s).")
            last = max(last, after)
            clean.append({"after_sec": after, "emails": _clean_list(st.get("emails"), "email"),
                          "sms": _clean_list(st.get("sms"), "phone"), "call": _clean_list(st.get("call"), "phone")})
        if clean:
            out["steps"] = clean
    return (out or None), errors


def validate_thresholds(thresholds) -> tuple:
    """
    Check a {metric: {enabled, warning, critical, wait_sec}} dict from the UI.
    Returns (cleaned, errors). Unknown metric keys are passed through untouched (older configs may hold them).
    A value is rejected when it is not a number, is outside the metric's allowed range, or the warning is on
    the wrong side of the critical for that metric's direction.
    """
    errors = []
    if thresholds is None:
        return {}, errors
    if not isinstance(thresholds, dict):
        return {}, ["Thresholds must be an object of metric settings."]
    cleaned = {}
    for key, row in thresholds.items():
        if key not in METRICS or not isinstance(row, dict):
            if isinstance(row, dict) and "policy" in row:           # availability / services_down / tasks_failed
                row = dict(row); pol, perr = clean_policy(row.get("policy")); errors.extend(perr)
                if pol: row["policy"] = pol
                else:   row.pop("policy", None)
            cleaned[key] = row
            continue
        m = METRICS[key]
        out = dict(row)
        vals = {}
        for fld in ("warning", "critical"):
            if row.get(fld) in (None, ""):
                out.pop(fld, None)
                continue
            try:
                f = float(row[fld])
                if f != f or f in (float("inf"), float("-inf")):
                    raise ValueError
            except (TypeError, ValueError):
                errors.append(f"{m['label']}: {fld} must be a number.")
                continue
            if f < m["min"] or f > m["max"]:
                errors.append(f"{m['label']}: {fld} {_num(f)} is outside the allowed range "
                              f"{m['min']} to {m['max']} {m['unit']}.")
                continue
            vals[fld] = f
            out[fld] = int(f) if f == int(f) else f
        if "warning" in vals and "critical" in vals:
            w, c = vals["warning"], vals["critical"]
            if m.get("lower_is_worse"):
                if w < c:
                    errors.append(f"{m['label']}: warning ({_num(w)}) must be higher than critical ({_num(c)}) "
                                  f"because this metric alerts when the value falls BELOW the threshold.")
            elif w > c:
                errors.append(f"{m['label']}: warning ({_num(w)}) must be lower than critical ({_num(c)}).")
        if row.get("wait_sec") not in (None, ""):
            try:
                if int(row["wait_sec"]) < 0:
                    raise ValueError
            except (TypeError, ValueError):
                errors.append(f"{m['label']}: wait (sec) must be 0 or more.")
        if "policy" in row:
            pol, perr = clean_policy(row.get("policy"))
            errors.extend(f"{m['label']}: {e}" for e in perr)
            if pol: out["policy"] = pol
            else:   out.pop("policy", None)
        cleaned[key] = out
    return cleaned, errors
