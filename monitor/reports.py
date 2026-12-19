# =============================================================================
# Net-monit V14.0
# Copyright (c) 2024-2026 Abdullah. All rights reserved.
# Contact: abuabdullah.be@outlook.com
# Unauthorised copying, modification or distribution of this software
# is strictly prohibited without prior written permission from the author.
# =============================================================================
"""
reports.py -- Net-monit V14.0
Weekly / monthly / yearly / custom-period reports, per device or for any set of devices, filtered by status, as CSV or PDF,
downloadable on the Reports page and e-mailed on a schedule (weekly by default).

DATA: metric_hourly + poll_hourly (hourly roll-ups kept 400 days, written on every poll since V12.7) and alert_log.
The raw metric_history table keeps only 14 days, so it can NOT serve a monthly/yearly report -- that is why the roll-ups exist.
Honest limit: history starts when V12.7 is first started (metric_hourly is back-filled from the last 14 days of raw samples;
poll_hourly / availability starts at the upgrade). The report says so in 'data since'.
"""
import csv
import datetime as _dt
import io
import json
import logging
import re
import time
from xml.sax.saxutils import escape as _esc

from . import database as db

log = logging.getLogger("monitor.reports")

PERIOD_DAYS = {"daily": 1, "weekly": 7, "monthly": 30, "yearly": 365}
STATUSES = ("ok", "warning", "critical", "offline")
STATUS_LABEL = {"ok": "Healthy", "warning": "Warning", "critical": "Critical", "offline": "Offline", "unknown": "Unknown"}
METRIC_LABEL = {
    "cpu_pct": ("CPU", "%"), "memory_pct": ("Memory", "%"), "disk_pct": ("Disk (fullest)", "%"),
    "bandwidth_pct": ("Bandwidth", "%"), "latency_ms": ("Latency", "ms"), "packet_loss_pct": ("Packet loss", "%"),
    "response_ms": ("Response time", "ms"), "ssl_days_left": ("SSL days left", "d"), "uptime_days": ("Uptime", "d"),
    "services_down": ("Services down", ""), "tasks_failed": ("Tasks failed", ""), "availability": ("Availability", ""),
}


# --------------------------------------------------------------------------------------------------------------------
# period handling
# --------------------------------------------------------------------------------------------------------------------
def _parse_day(s):
    return _dt.datetime.strptime(str(s)[:10], "%Y-%m-%d")


def resolve_period(period="weekly", start=None, end=None, now=None):
    """-> (t0, t1, label). weekly = last 7 days, monthly = last 30, yearly = last 365, daily = last 24 h,
    custom = start..end (inclusive dates, YYYY-MM-DD)."""
    now = now or time.time()
    if period == "custom":
        if not start or not end:
            raise ValueError("Custom period needs a start and an end date")
        a, b = _parse_day(start), _parse_day(end) + _dt.timedelta(days=1)
        t0, t1 = a.timestamp(), min(b.timestamp(), now)
        if t1 <= t0:
            raise ValueError("The end date must be on or after the start date")
        return t0, t1, f"{a:%Y-%m-%d} to {(b - _dt.timedelta(days=1)):%Y-%m-%d}"
    days = PERIOD_DAYS.get(period)
    if not days:
        raise ValueError("Unknown period: %s" % period)
    t0 = now - days * 86400
    label = {"daily": "Last 24 hours", "weekly": "Last 7 days", "monthly": "Last 30 days", "yearly": "Last 365 days"}[period]
    return t0, now, f"{label} ({_dt.datetime.fromtimestamp(t0):%Y-%m-%d} to {_dt.datetime.fromtimestamp(now):%Y-%m-%d})"


# --------------------------------------------------------------------------------------------------------------------
# build
# --------------------------------------------------------------------------------------------------------------------
def build_report(period="weekly", start=None, end=None, device_ids=None, statuses=None, status_mode="period", cfg=None):
    from . import config_manager
    cfg = cfg or config_manager.get_config()
    t0, t1, label = resolve_period(period, start, end)
    statuses = [s for s in (statuses or []) if s in STATUSES]
    want_ids = set(device_ids or [])
    cur = {r["device_id"]: r for r in db.get_all_device_status()}

    devs = []
    for d in cfg.get("devices", []) or []:
        if want_ids and d["id"] not in want_ids:
            continue
        devs.append(d)

    h0, h1 = int(t0 // 3600) * 3600, int(t1)
    conn = db.get_connection()
    try:
        polls = {r[0]: r[1:] for r in conn.execute(
            "SELECT device_id, SUM(n), SUM(n_ok), SUM(n_warn), SUM(n_crit), SUM(n_off) FROM poll_hourly "
            "WHERE hour_ts>=? AND hour_ts<? GROUP BY device_id", (h0, h1))}
        mstats = {}
        for r in conn.execute(
                "SELECT device_id, metric, SUM(n), SUM(sum_v), MIN(min_v), MAX(max_v), SUM(n_warn), SUM(n_crit) FROM metric_hourly "
                "WHERE hour_ts>=? AND hour_ts<? GROUP BY device_id, metric", (h0, h1)):
            mstats.setdefault(r[0], []).append(r[1:])
        first = conn.execute("SELECT MIN(hour_ts) FROM poll_hourly").fetchone()[0]
        first_m = conn.execute("SELECT MIN(hour_ts) FROM metric_hourly").fetchone()[0]
        alerts = [dict(r) for r in conn.execute(
            "SELECT ts, device_id, device_name, metric, value, state, message FROM alert_log WHERE ts>=? AND ts<? ORDER BY ts DESC LIMIT 5000",
            (t0, t1))]
    finally:
        conn.close()

    rows = []
    for d in devs:
        did = d["id"]
        p = polls.get(did)
        n, n_ok, n_w, n_c, n_off = (int(x or 0) for x in p) if p else (0, 0, 0, 0, 0)
        cs = (cur.get(did) or {}).get("status", "unknown")
        if statuses:
            if status_mode == "current":
                if cs not in statuses:
                    continue
            else:
                counts = {"ok": n_ok, "warning": n_w, "critical": n_c, "offline": n_off}
                if not any(counts[s] > 0 for s in statuses):
                    continue
        metrics = []
        for (metric, mn, sm, lo, hi, nw, nc) in sorted(mstats.get(did, []), key=lambda x: x[0]):
            mn = int(mn or 0)
            if mn <= 0:
                continue
            if metric.startswith("disk_used_pct:"):
                lab, unit = "Disk " + metric.split(":", 1)[1] + " used", "%"
            else:
                lab, unit = METRIC_LABEL.get(metric, (metric.replace("_", " "), ""))
            metrics.append({"key": metric, "label": lab, "unit": unit, "samples": mn,
                            "min": round(lo, 2), "avg": round(sm / mn, 2), "max": round(hi, 2),
                            "pct_warning": round(100.0 * (nw or 0) / mn, 1), "pct_critical": round(100.0 * (nc or 0) / mn, 1)})
        disks = []
        try:
            snap = json.loads((cur.get(did) or {}).get("metrics_json") or "{}")
            for dk in (snap.get("disks") or []):
                size, free, up = dk.get("size_gb"), dk.get("free_gb"), dk.get("used_pct")
                if size and free is not None:
                    disks.append({"drive": dk.get("drive"), "label": dk.get("label") or "", "total_gb": round(float(size), 1),
                                  "free_gb": round(float(free), 1), "used_gb": round(float(size) - float(free), 1),
                                  "used_pct": round(float(up if up is not None else (1 - float(free) / float(size)) * 100), 1),
                                  "free_pct": round(float(free) / float(size) * 100, 1)})
        except Exception:
            disks = []
        rows.append({
            "disks": disks,
            "id": did, "name": d.get("name", did), "type": d.get("type", ""), "method": d.get("method", ""), "host": d.get("host", ""),
            "current_status": cs, "polls": n, "ok": n_ok, "warning": n_w, "critical": n_c, "offline": n_off,
            "availability_pct": round(100.0 * (n - n_off) / n, 2) if n else None, "metrics": metrics})

    keep = {r["id"] for r in rows}
    alerts = [a for a in alerts if (not (want_ids or statuses) or a["device_id"] in keep)]
    for a in alerts:
        a["time"] = _dt.datetime.fromtimestamp(a["ts"]).strftime("%Y-%m-%d %H:%M:%S")
    av = [r["availability_pct"] for r in rows if r["availability_pct"] is not None]
    by_state = {s: sum(1 for r in rows if r["current_status"] == s) for s in STATUSES}
    org = (cfg.get("organisation") or {}).get("name", "")
    return {
        "title": "Net-monit report", "organisation": org, "period": period, "label": label,
        "start": t0, "end": t1, "generated": _dt.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "filters": {"devices": sorted(want_ids) if want_ids else "all", "statuses": statuses or "all", "status_mode": status_mode},
        "data_since": _dt.datetime.fromtimestamp(first).strftime("%Y-%m-%d %H:%M") if first else None,
        "metric_data_since": _dt.datetime.fromtimestamp(first_m).strftime("%Y-%m-%d %H:%M") if first_m else None,
        "partial": bool(first and first > t0 + 3600),
        "summary": {"devices": len(rows), "avg_availability_pct": round(sum(av) / len(av), 2) if av else None,
                    "alerts": len(alerts), "alerts_critical": sum(1 for a in alerts if a["state"] == "critical"),
                    "alerts_warning": sum(1 for a in alerts if a["state"] == "warning"), "current": by_state},
        "devices": rows, "alerts": alerts,
    }


# --------------------------------------------------------------------------------------------------------------------
# CSV
# --------------------------------------------------------------------------------------------------------------------
def _safe(v):
    """Neutralise spreadsheet formula injection (a device name such as =HYPERLINK(...) must not run in Excel)."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


def to_csv(rep) -> bytes:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Net-monit report", rep.get("organisation", "")])
    w.writerow(["Period", rep["label"]])
    w.writerow(["Generated", rep["generated"]])
    w.writerow(["Devices", rep["filters"]["devices"] if rep["filters"]["devices"] == "all" else ";".join(rep["filters"]["devices"])])
    w.writerow(["Status filter", rep["filters"]["statuses"] if rep["filters"]["statuses"] == "all" else ";".join(rep["filters"]["statuses"])])
    if rep.get("partial"):
        w.writerow(["Note", "History starts %s (V12.7 started recording then); earlier time in this period has no data." % rep["data_since"]])
    w.writerow([])
    w.writerow(["Device ID", "Name", "Type", "Method", "Host", "Current status", "Polls", "Availability %", "Healthy polls",
                "Warning polls", "Critical polls", "Offline polls", "Metric", "Samples", "Min", "Avg", "Max", "% samples warning", "% samples critical"])
    for r in rep["devices"]:
        base = [r["id"], r["name"], r["type"], r["method"], r["host"], STATUS_LABEL.get(r["current_status"], r["current_status"]),
                r["polls"], "" if r["availability_pct"] is None else r["availability_pct"], r["ok"], r["warning"], r["critical"], r["offline"]]
        base = [_safe(x) for x in base]
        if not r["metrics"]:
            w.writerow(base + [""] * 7)
        for m in r["metrics"]:
            w.writerow(base + [f"{m['label']} ({m['unit']})" if m["unit"] else m["label"], m["samples"], m["min"], m["avg"], m["max"],
                               m["pct_warning"], m["pct_critical"]])
    w.writerow([])
    w.writerow(["DISK CAPACITY (latest reading)"])
    w.writerow(["Device", "Drive / path", "Label", "Total GB", "Used GB", "Used %", "Free GB", "Free %"])
    for r in rep["devices"]:
        for dk in r.get("disks", []):
            w.writerow([_safe(r["name"]), _safe(str(dk["drive"])), _safe(dk["label"]), dk["total_gb"], dk["used_gb"], dk["used_pct"], dk["free_gb"], dk["free_pct"]])
    w.writerow([])
    w.writerow(["ALERTS"])
    w.writerow(["Time", "Device", "Metric", "State", "Value", "Message"])
    for a in rep["alerts"]:
        w.writerow([a["time"], _safe(a["device_name"]), a["metric"], a["state"], "" if a["value"] is None else round(a["value"], 2), _safe(a["message"] or "")])
    return b"\xef\xbb\xbf" + out.getvalue().encode("utf-8")          # BOM: Excel opens UTF-8 correctly


# --------------------------------------------------------------------------------------------------------------------
# PDF (reportlab)
# --------------------------------------------------------------------------------------------------------------------
def to_pdf(rep) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle, KeepTogether

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=12 * mm, rightMargin=12 * mm, topMargin=14 * mm, bottomMargin=14 * mm,
                            title="Net-monit report", author="Net-monit")
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], fontSize=20, leading=24, alignment=0, textColor=colors.HexColor("#0F766E"))
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=12.5, spaceBefore=10, spaceAfter=4, textColor=colors.HexColor("#111827"))
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("s", parent=body, fontSize=7.6, leading=9.4)
    colr = {"ok": "#15803D", "warning": "#B45309", "critical": "#B91C1C", "offline": "#475569", "unknown": "#64748B"}

    def P(t, st=small):
        return Paragraph(_esc(str(t)), st)

    def hdr_style(extra=()):
        return TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F766E")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                           ("FONTSIZE", (0, 0), (-1, -1), 7.6), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F1F5F9")]),
                           ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#CBD5E1")), *extra])

    s = rep["summary"]
    el = [Paragraph("Net-monit infrastructure report", h1)]
    if rep.get("organisation"):
        el.append(Paragraph(_esc(rep["organisation"]), body))
    f = rep["filters"]
    el.append(Paragraph(_esc(f"Period: {rep['label']}   |   Generated: {rep['generated']}   |   Devices: "
                             f"{'all' if f['devices'] == 'all' else len(f['devices'])}   |   Status filter: "
                             f"{'all' if f['statuses'] == 'all' else ', '.join(f['statuses'])}"), body))
    if rep.get("partial"):
        el.append(Paragraph(_esc(f"Note: history starts {rep['data_since']}. Time before that has no data and is not counted."),
                            ParagraphStyle("n", parent=body, textColor=colors.HexColor("#B45309"))))
    el.append(Spacer(1, 6))
    cur = s["current"]
    kp = [["Devices", "Average availability", "Alerts in period", "Critical / Warning alerts", "Now: healthy / warning / critical / offline"],
          [str(s["devices"]), "n/a" if s["avg_availability_pct"] is None else f"{s['avg_availability_pct']}%", str(s["alerts"]),
           f"{s['alerts_critical']} / {s['alerts_warning']}", f"{cur['ok']} / {cur['warning']} / {cur['critical']} / {cur['offline']}"]]
    t = Table(kp, colWidths=[40 * mm, 48 * mm, 40 * mm, 50 * mm, 80 * mm])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0")), ("FONTSIZE", (0, 0), (-1, 0), 8),
                           ("FONTSIZE", (0, 1), (-1, 1), 13), ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                           ("TOPPADDING", (0, 1), (-1, 1), 6), ("BOTTOMPADDING", (0, 1), (-1, 1), 6)]))
    el.append(t)

    el.append(Paragraph("Devices", h2))
    head = ["Device", "Type / method", "Host", "Now", "Polls", "Availability", "Healthy", "Warning", "Critical", "Offline"]
    data = [head]
    sty = []
    for i, r in enumerate(rep["devices"], start=1):
        data.append([P(r["name"]), P(f"{r['type']} / {r['method']}"), P(r["host"]), P(STATUS_LABEL.get(r["current_status"], r["current_status"])),
                     str(r["polls"]), "n/a" if r["availability_pct"] is None else f"{r['availability_pct']}%", str(r["ok"]), str(r["warning"]), str(r["critical"]), str(r["offline"])])
        sty.append(("TEXTCOLOR", (3, i), (3, i), colors.HexColor(colr.get(r["current_status"], "#64748B"))))
    if len(data) == 1:
        data.append([P("No devices match the filters")] + [""] * 9)
    t = Table(data, repeatRows=1, colWidths=[52 * mm, 38 * mm, 34 * mm, 20 * mm, 17 * mm, 24 * mm, 17 * mm, 17 * mm, 17 * mm, 17 * mm])
    t.setStyle(hdr_style(sty))
    el.append(t)

    el.append(Paragraph("Metrics (minimum / average / maximum over the period)", h2))
    md = [["Device", "Metric", "Samples", "Min", "Average", "Max", "% time warning", "% time critical"]]
    for r in rep["devices"]:
        for m in r["metrics"]:
            u = m["unit"]
            md.append([P(r["name"]), P(m["label"] + (f" ({u})" if u else "")), str(m["samples"]), str(m["min"]), str(m["avg"]), str(m["max"]),
                       f"{m['pct_warning']}%", f"{m['pct_critical']}%"])
    if len(md) == 1:
        md.append([P("No metric data in this period")] + [""] * 7)
    t = Table(md, repeatRows=1, colWidths=[56 * mm, 48 * mm, 20 * mm, 22 * mm, 22 * mm, 22 * mm, 30 * mm, 30 * mm])
    t.setStyle(hdr_style())
    el.append(t)

    el.append(Paragraph("Disk capacity (latest reading)", h2))
    dd = [["Device", "Drive / path", "Total", "Used", "Used %", "Free", "Free %"]]
    for r in rep["devices"]:
        for dk in r.get("disks", []):
            dd.append([P(r["name"]), P(f"{dk['drive']} {dk['label']}".strip()), f"{dk['total_gb']} GB", f"{dk['used_gb']} GB",
                       f"{dk['used_pct']}%", f"{dk['free_gb']} GB", f"{dk['free_pct']}%"])
    if len(dd) == 1:
        dd.append([P("No disk data in the latest reading")] + [""] * 6)
    t = Table(dd, repeatRows=1, colWidths=[56 * mm, 60 * mm, 28 * mm, 28 * mm, 24 * mm, 28 * mm, 24 * mm])
    t.setStyle(hdr_style())
    el.append(t)

    el.append(Paragraph(f"Alerts ({len(rep['alerts'])}{', first 300 shown' if len(rep['alerts']) > 300 else ''})", h2))
    ad = [["Time", "Device", "Metric", "State", "Value", "Message"]]
    for a in rep["alerts"][:300]:
        ad.append([a["time"], P(a["device_name"]), P(a["metric"]), P(a["state"]), "" if a["value"] is None else str(round(a["value"], 2)), P(a["message"] or "")])
    if len(ad) == 1:
        ad.append([P("No alerts in this period")] + [""] * 5)
    t = Table(ad, repeatRows=1, colWidths=[34 * mm, 44 * mm, 34 * mm, 20 * mm, 18 * mm, 117 * mm])
    t.setStyle(hdr_style())
    el.append(t)

    def footer(c, d):
        c.saveState()
        c.setFont("Helvetica", 7.5)
        c.setFillColor(colors.HexColor("#64748B"))
        c.drawString(12 * mm, 7 * mm, "Net-monit V14.0  |  " + rep["label"])
        c.drawRightString(landscape(A4)[0] - 12 * mm, 7 * mm, "Page %d" % d.page)
        c.restoreState()

    doc.build(el, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()


def filename(rep, ext):
    day = _dt.datetime.now().strftime("%Y%m%d")
    return f"Net-monit-report-{rep['period']}-{day}.{ext}"


# --------------------------------------------------------------------------------------------------------------------
# e-mail
# --------------------------------------------------------------------------------------------------------------------
def send_report_email(smtp_cfg, recipients, rep, formats=("pdf", "csv")):
    import smtplib, ssl
    from email.mime.application import MIMEApplication
    from email.mime.multipart import MIMEMultipart
    from email.mime.text import MIMEText
    if not smtp_cfg.get("enabled"):
        return False, "SMTP is not enabled (Settings > SMTP)"
    recipients = [r for r in recipients if r and "@" in r]
    if not recipients:
        return False, "No recipients (set them in Reports > Schedule, or add admin/manager e-mails in Settings)"
    s = rep["summary"]
    msg = MIMEMultipart()
    msg["Subject"] = f"Net-monit {rep['period']} report - {rep['label']}"
    msg["From"] = smtp_cfg.get("from_address") or smtp_cfg.get("username", "")
    msg["To"] = ", ".join(recipients)
    text = (f"Net-monit report\nPeriod: {rep['label']}\nDevices: {s['devices']}\n"
            f"Average availability: {'n/a' if s['avg_availability_pct'] is None else str(s['avg_availability_pct']) + '%'}\n"
            f"Alerts: {s['alerts']} ({s['alerts_critical']} critical, {s['alerts_warning']} warning)\n\nThe full report is attached.\n")
    msg.attach(MIMEText(text, "plain"))
    for fmt in formats:
        data = to_pdf(rep) if fmt == "pdf" else to_csv(rep)
        part = MIMEApplication(data, _subtype="pdf" if fmt == "pdf" else "csv")
        part.add_header("Content-Disposition", "attachment", filename=filename(rep, fmt))
        msg.attach(part)
    try:
        ctx = ssl.create_default_context()
        with smtplib.SMTP(smtp_cfg["host"], smtp_cfg.get("port", 587), timeout=30) as sm:
            if smtp_cfg.get("use_tls", True):
                sm.starttls(context=ctx)
            if smtp_cfg.get("username"):
                sm.login(smtp_cfg["username"], smtp_cfg["password"])
            sm.sendmail(msg["From"], recipients, msg.as_string())
        return True, "Sent to " + ", ".join(recipients)
    except Exception as e:
        return False, str(e)


# --------------------------------------------------------------------------------------------------------------------
# schedule
# --------------------------------------------------------------------------------------------------------------------
DEFAULT_SCHEDULE = {"enabled": True, "frequency": "weekly", "weekday": 0, "day_of_month": 1, "hour": 8,
                    "formats": ["pdf", "csv"], "recipients": [], "device_ids": [], "statuses": [],
                    "last_sent_ts": 0, "last_result": ""}
FREQ_PERIOD = {"daily": "daily", "weekly": "weekly", "monthly": "monthly"}


def get_schedule():
    raw = db.get_system_setting("report_schedule")
    sch = dict(DEFAULT_SCHEDULE)
    try:
        if raw:
            sch.update(json.loads(raw))
    except Exception:
        pass
    if not sch.get("last_sent_ts"):                      # baseline: a fresh install must not fire an empty report at once
        sch["last_sent_ts"] = time.time()
        db.set_system_setting("report_schedule", json.dumps(sch))
    return sch


def save_schedule(patch: dict):
    sch = get_schedule()
    if "enabled" in patch:
        sch["enabled"] = bool(patch["enabled"])
    if patch.get("frequency") in FREQ_PERIOD:
        sch["frequency"] = patch["frequency"]
    if "weekday" in patch:
        sch["weekday"] = max(0, min(6, int(patch["weekday"])))
    if "day_of_month" in patch:
        sch["day_of_month"] = max(1, min(28, int(patch["day_of_month"])))
    if "hour" in patch:
        sch["hour"] = max(0, min(23, int(patch["hour"])))
    if "formats" in patch:
        f = [x for x in patch["formats"] if x in ("pdf", "csv")]
        sch["formats"] = f or ["pdf"]
    for k in ("recipients", "device_ids", "statuses"):
        if k in patch:
            vals = [str(x).strip() for x in (patch[k] or []) if str(x).strip()]
            if k == "recipients":
                bad = [v for v in vals if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", v)]
                if bad:
                    raise ValueError("Invalid e-mail address: " + bad[0])
            if k == "statuses":
                vals = [v for v in vals if v in STATUSES]
            sch[k] = vals
    db.set_system_setting("report_schedule", json.dumps(sch))
    return sch


def _latest_slot(sch, now_dt):
    """Most recent scheduled moment <= now."""
    h = int(sch["hour"])
    if sch["frequency"] == "daily":
        slot = now_dt.replace(hour=h, minute=0, second=0, microsecond=0)
        return slot if slot <= now_dt else slot - _dt.timedelta(days=1)
    if sch["frequency"] == "weekly":
        slot = now_dt.replace(hour=h, minute=0, second=0, microsecond=0)
        slot -= _dt.timedelta(days=(now_dt.weekday() - int(sch["weekday"])) % 7)
        return slot if slot <= now_dt else slot - _dt.timedelta(days=7)
    dom = int(sch["day_of_month"])
    slot = now_dt.replace(day=dom, hour=h, minute=0, second=0, microsecond=0)
    if slot > now_dt:
        first = now_dt.replace(day=1) - _dt.timedelta(days=1)
        slot = first.replace(day=dom, hour=h, minute=0, second=0, microsecond=0)
    return slot


def is_due(sch, now=None):
    now = now or time.time()
    slot = _latest_slot(sch, _dt.datetime.fromtimestamp(now)).timestamp()
    return bool(sch.get("enabled")) and slot <= now and sch.get("last_sent_ts", 0) < slot, slot


def next_run(sch, now=None):
    now_dt = _dt.datetime.fromtimestamp(now or time.time())
    slot = _latest_slot(sch, now_dt)
    step = {"daily": _dt.timedelta(days=1), "weekly": _dt.timedelta(days=7), "monthly": _dt.timedelta(days=31)}[sch["frequency"]]
    nxt = slot + step
    if sch["frequency"] == "monthly":
        nxt = nxt.replace(day=int(sch["day_of_month"]))
    return nxt.strftime("%Y-%m-%d %H:%M")


def run_schedule_now(sch=None, cfg=None, mark_slot=None):
    """Build and send the scheduled report. Returns (ok, message)."""
    from . import config_manager
    cfg = cfg or config_manager.get_config()
    sch = sch or get_schedule()
    smtp = cfg.get("smtp", {})
    rec = sch.get("recipients") or list(dict.fromkeys((smtp.get("admin_emails") or []) + (smtp.get("manager_emails") or [])))
    rep = build_report(FREQ_PERIOD.get(sch["frequency"], "weekly"), device_ids=sch.get("device_ids"), statuses=sch.get("statuses"), cfg=cfg)
    ok, msg = send_report_email(smtp, rec, rep, sch.get("formats") or ["pdf"])
    sch = get_schedule()
    sch["last_sent_ts"] = mark_slot or time.time()
    sch["last_result"] = ("OK: " if ok else "FAILED: ") + msg + " (" + _dt.datetime.now().strftime("%Y-%m-%d %H:%M") + ")"
    db.set_system_setting("report_schedule", json.dumps(sch))
    log.info("Scheduled report: %s", sch["last_result"])
    return ok, msg


def _tick():
    try:
        sch = get_schedule()
        due, slot = is_due(sch)
        if due:
            run_schedule_now(sch, mark_slot=slot)
    except Exception as exc:
        log.exception("report tick failed: %s", exc)


def install_job(scheduler):
    import datetime
    scheduler.add_job(_tick, "interval", minutes=5, id="__report_tick__", replace_existing=True, coalesce=True,
                      max_instances=1, misfire_grace_time=300,
                      next_run_time=datetime.datetime.now() + datetime.timedelta(seconds=90))
