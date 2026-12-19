/* =============================================================================
   Net-monit V14.0 -- "Alerts & escalation" window (Devices page > Alerts, deep link /devices#notify=<id>)
   -----------------------------------------------------------------------------
   ONE window per device that answers, in this order:
     1. WHO gets told and WHEN for this device (default policy: first alert + up to 2 escalations, each with its own
        e-mail / SMS / call recipients and its own time)
     2. PER METRIC: alert on/off, warning, critical -- and either "Device default" or the metric's OWN escalation
        (e.g. CPU pages the NOC after 30 s, Disk waits 10 min and only mails the storage team).
   A metric's own escalation is stored in thresholds[metric].policy (see monitor/threshold_meta.clean_policy and
   monitor/alerts._apply_policy). Reads GET /api/devices/<id>/notify, /api/devices/<id>/thresholds, /api/devices,
   /api/threshold-meta; writes POST /api/devices/<id>/notify with EVERY field (the endpoint replaces the whole row).
   Pure helpers are exposed on AlertPolicy._t for tests.
   ============================================================================= */
const AlertPolicy = (function () {
  const MAXSTEPS = 3;
  const SPECIAL = {
    availability: "Device unreachable (offline)",
    services_down: "Watched Windows service stopped",
    tasks_failed: "Watched scheduled task failed",
  };
  const IDS = { en: "ap-en-", w: "ap-w-", c: "ap-c-" };
  let S = null;            // state of the open window
  let _bound = false;

  /* ---------- small helpers ---------- */
  function esc(s) {
    return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }
  const $ = id => document.getElementById(id);
  const clone = o => JSON.parse(JSON.stringify(o));
  const hdr = () => (typeof authHeaders === "function") ? authHeaders() : {};
  function uniq(a) { const s = new Set(); return (a || []).filter(x => x && !s.has(x) && s.add(x)); }
  function unitOf(sec) { return sec > 0 && sec % 3600 === 0 ? "h" : (sec > 0 && sec % 60 === 0 ? "m" : "s"); }
  function mult(u) { return u === "h" ? 3600 : (u === "m" ? 60 : 1); }
  function secText(sec) {
    sec = Math.max(0, parseInt(sec) || 0);
    if (sec === 0) return "0 s";
    const u = unitOf(sec);
    return (u === "h" ? sec / 3600 + " h" : (u === "m" ? sec / 60 + " min" : sec + " s"));
  }
  const isEmail = v => /^[^\s@,;]+@[^\s@,;]+\.[^\s@,;]+$/.test(v);
  const isPhone = v => /^[+0-9][0-9 ()-]{4,22}$/.test(v) && (v.match(/\d/g) || []).length >= 5;

  /* ---------- policy model ---------- */
  function newStep(after) { return { after_sec: after, emails: [], sms: [], call: [] }; }
  function blankPolicy() { return { trigger: "sustained", steps: [newStep(60)] }; }

  // the device's own settings -> the editor model (step 1 = To list + level-1 CC merged, steps 2/3 = escalation levels)
  function defaultFromCfg(cfg) {
    const n = Math.max(1, Math.min(MAXSTEPS, parseInt(cfg.escalation_levels) || 1));
    const steps = [];
    for (let i = 1; i <= n; i++) {
      const after = parseInt(cfg["escalation_after_sec_l" + i]);
      steps.push({
        after_sec: isFinite(after) ? after : (i === 1 ? 60 : i * 600),
        emails: i === 1 ? uniq([].concat(cfg.notify_emails || [], cfg.escalation_emails_l1 || [])) : (cfg["escalation_emails_l" + i] || []).slice(),
        sms: (cfg["sms_numbers_l" + i] || []).slice(),
        call: (cfg["call_numbers_l" + i] || []).slice(),
      });
    }
    return { trigger: cfg.alert_trigger_mode === "immediate" ? "immediate" : "sustained", steps };
  }
  // ... and back into the fields POST /api/devices/<id>/notify wants
  function cfgFromDefault(def, cfg) {
    const o = {};
    o.escalation_levels = def.steps.length;
    o.alert_trigger_mode = def.trigger;
    o.notify_emails = def.steps[0].emails.slice();
    o.escalation_emails_l1 = [];
    for (let i = 1; i <= MAXSTEPS; i++) {
      const st = def.steps[i - 1];
      o["escalation_after_sec_l" + i] = st ? st.after_sec : (parseInt(cfg["escalation_after_sec_l" + i]) || i * 600);
      if (i > 1) o["escalation_emails_l" + i] = st ? st.emails.slice() : [];
      o["sms_numbers_l" + i] = st ? st.sms.slice() : [];
      o["call_numbers_l" + i] = st ? st.call.slice() : [];
    }
    return o;
  }
  function who(st, first) {
    const p = [];
    if (st.emails.length) p.push("e-mail " + st.emails.slice(0, 2).join(", ") + (st.emails.length > 2 ? " +" + (st.emails.length - 2) : ""));
    if (st.sms.length) p.push("SMS " + st.sms.slice(0, 2).join(", ") + (st.sms.length > 2 ? " +" + (st.sms.length - 2) : ""));
    if (st.call.length) p.push("call " + st.call.slice(0, 2).join(", ") + (st.call.length > 2 ? " +" + (st.call.length - 2) : ""));
    if (!p.length) return first ? "e-mail the device's default list / global admins" : "nobody yet (add a recipient)";
    return p.join(" + ");
  }
  function summarize(pol) {
    return pol.steps.map((st, i) => {
      const when = i === 0 ? (pol.trigger === "immediate" ? "At once" : "After " + secText(st.after_sec)) : "Still bad after " + secText(st.after_sec);
      return when + ": " + who(st, i === 0);
    });
  }
  // validation shared by the default editor and every custom metric editor
  function validatePolicy(pol, label) {
    const err = [];
    let last = -1;
    pol.steps.forEach((st, i) => {
      if (i > 0 || pol.trigger !== "immediate") {
        if (!(st.after_sec >= 0)) err.push(label + ": step " + (i + 1) + " needs a time.");
        if (st.after_sec < last) err.push(label + ": step " + (i + 1) + " (" + secText(st.after_sec) + ") must come after step " + i + " (" + secText(last) + ").");
        last = Math.max(last, st.after_sec);
      }
      if (i > 0 && !st.emails.length && !st.sms.length && !st.call.length) err.push(label + ": escalation step " + (i + 1) + " has nobody to notify - add an e-mail, SMS or call number or delete the step.");
    });
    return err;
  }

  /* ---------- rendering: the policy editor (used for the device default and for each custom metric) ---------- */
  function chipsInner(kind, values, ph) {
    return (values || []).map((v, ix) => '<span class="ap-chip">' + esc(v) + '<button type="button" data-act="rmchip" data-ix="' + ix + '" title="Remove">&times;</button></span>').join("") +
      '<input class="ap-chip-in" ' + (kind === "emails" ? 'list="ap-emails" ' : "") + 'placeholder="' + esc(ph) + '" autocomplete="off">';
  }
  function chipsHTML(scope, i, kind, values, ph) {
    const icon = kind === "emails" ? "\u2709" : (kind === "sms" ? "\u260E" : "\u260F");
    const label = kind === "emails" ? "E-mail" : (kind === "sms" ? "SMS" : "Voice call");
    return '<div class="ap-row"><span class="ap-chlabel" title="' + label + '">' + icon + " " + label + "</span>" +
      '<div class="ap-chips" data-scope="' + esc(scope) + '" data-i="' + i + '" data-kind="' + kind + '" data-ph="' + esc(ph) + '">' + chipsInner(kind, values, ph) + "</div></div>";
  }
  function timeHTML(scope, i, sec) {
    const u = unitOf(sec), v = sec === 0 ? 0 : sec / mult(u);
    return '<input type="number" min="0" class="ap-num" data-f="after" data-scope="' + esc(scope) + '" data-i="' + i + '" value="' + v + '">' +
      '<select class="ap-unit" data-f="unit" data-scope="' + esc(scope) + '" data-i="' + i + '">' +
      [["s", "seconds"], ["m", "minutes"], ["h", "hours"]].map(([k, t]) => '<option value="' + k + '"' + (u === k ? " selected" : "") + ">" + t + "</option>").join("") + "</select>";
  }
  function editorHTML(scope, pol, opts) {
    opts = opts || {};
    const imm = pol.trigger === "immediate";
    let h = '<div class="ap-trig"><b>First alert</b>' +
      '<label><input type="radio" name="ap-trig-' + esc(scope) + '" data-f="trigger" data-scope="' + esc(scope) + '" value="immediate"' + (imm ? " checked" : "") + '> at once</label>' +
      '<label><input type="radio" name="ap-trig-' + esc(scope) + '" data-f="trigger" data-scope="' + esc(scope) + '" value="sustained"' + (!imm ? " checked" : "") + '> only if the problem lasts ' +
      (imm ? '<span class="ap-dim">(choose this to ignore short blips)</span>' : timeHTML(scope, 0, pol.steps[0].after_sec)) + "</label></div>";
    pol.steps.forEach((st, i) => {
      h += '<div class="ap-step"><div class="ap-step-h"><span class="ap-badge">' + (i + 1) + "</span>" +
        (i === 0 ? "<b>Notify first</b>" : "<b>Escalate</b> if still not fixed after " + timeHTML(scope, i, st.after_sec)) +
        (i > 0 ? '<button type="button" class="ap-x" data-act="delstep" data-scope="' + esc(scope) + '" data-i="' + i + '" title="Delete this step">&#128465;</button>' : "") + "</div>" +
        chipsHTML(scope, i, "emails", st.emails, i === 0 ? "e-mail, then Enter (blank = device list / admins)" : "e-mail, then Enter") +
        chipsHTML(scope, i, "sms", st.sms, "+971 50 123 4567, then Enter") +
        chipsHTML(scope, i, "call", st.call, "+971 50 123 4567, then Enter") + "</div>";
    });
    if (pol.steps.length < MAXSTEPS) h += '<button type="button" class="btn secondary small ap-add" data-act="addstep" data-scope="' + esc(scope) + '">+ Add escalation step</button>';
    if (opts.repeat) h += '<div class="ap-rep">Remind again every <input type="number" min="0" class="ap-num" data-f="repeat" data-scope="' + esc(scope) + '" value="' + (pol.repeat_min == null ? "" : pol.repeat_min) + '" placeholder="global"> minutes while still bad <span class="ap-dim">(blank = Settings default, 0 = never)</span></div>';
    h += '<div class="ap-sum" id="ap-sum-' + esc(scope) + '">' + sumHTML(pol) + "</div>";
    return h;
  }
  function sumHTML(pol) {
    return "<b>How it will alert:</b> " + summarize(pol).map(esc).join(' <span class="ap-arrow">&rarr;</span> ');
  }
  function polOf(scope) { return scope === "def" ? S.def : S.pol[scope]; }
  function rerender(scope) {
    const box = $("ap-ed-" + scope), p = polOf(scope);
    if (box && p) box.innerHTML = editorHTML(scope, p, { repeat: scope !== "def" });
    if (scope !== "def") { const c = $("ap-cell-" + scope); if (c) c.innerHTML = escCell(scope); }   // keep the "Custom - N steps" pill in step with the editor
  }

  /* ---------- rendering: the metric table ---------- */
  function escCell(key) {
    const p = S.pol[key];
    if (p && p.steps) return '<span class="ap-pill custom" title="This metric has its own escalation">Custom &middot; ' + p.steps.length + " step" + (p.steps.length > 1 ? "s" : "") + "</span> " +
      '<button type="button" class="btn secondary small" data-act="toggle" data-k="' + esc(key) + '">Edit</button> ' +
      '<button type="button" class="btn secondary small" data-act="usedef" data-k="' + esc(key) + '">Use device default</button>';
    return '<span class="ap-pill">Device default</span> <button type="button" class="btn secondary small" data-act="custom" data-k="' + esc(key) + '">Customize</button>';
  }
  function numInput(id, val, ph, m) {
    return '<input type="number" id="' + esc(id) + '" class="ap-thr" step="any" min="' + m.min + '" max="' + m.max + '" value="' + (val != null ? esc(val) : "") + '" placeholder="' + esc(ph) + '">';
  }
  function rowHTML(r) {
    const k = r.key, saved = (S.cfg.thresholds || {})[k] || {};
    let h = '<tr id="ap-row-' + esc(k) + '">';
    if (r.special) {
      const on = !(S.pol[k] && S.pol[k].notify === false);
      h += '<td class="c"><input type="checkbox" class="ap-on" data-k="' + esc(k) + '"' + (on ? " checked" : "") + ' title="Alert on/off"></td>' +
        '<td class="m"><b>' + esc(r.label) + '</b><div class="ap-dim">alerts on any failure</div></td><td class="ap-dim" colspan="2">-</td>';
    } else {
      const m = S.meta.metrics[k], inh = S.inh[k] || m;
      h += '<td class="c"><input type="checkbox" id="' + IDS.en + esc(k) + '"' + (saved.enabled !== false ? " checked" : "") + ' title="Alert on/off for this metric"></td>' +
        '<td class="m"><b>' + esc(m.label) + '</b> <span class="ap-dim">(' + esc(m.unit) + ")</span>" + (m.lower_is_worse ? '<div class="ap-dim">alerts when it falls BELOW the value</div>' : "") + "</td>" +
        "<td>" + numInput(IDS.w + k, saved.warning, inh.warning, m) + "</td><td>" + numInput(IDS.c + k, saved.critical, inh.critical, m) + "</td>";
    }
    h += '<td class="e" id="ap-cell-' + esc(k) + '">' + escCell(k) + "</td></tr>" +
      '<tr class="ap-exp" id="ap-exp-' + esc(k) + '" style="display:none"><td colspan="5"><div id="ap-ed-' + esc(k) + '" class="ap-ed"></div></td></tr>';
    return h;
  }
  function refreshCell(key) {
    const c = $("ap-cell-" + key);
    if (c) c.innerHTML = escCell(key);
    const exp = $("ap-exp-" + key);
    if (exp && !S.pol[key]) { exp.style.display = "none"; }
  }

  /* ---------- window ---------- */
  function ensureDom() {
    if ($("ap-modal")) return;
    const el = document.createElement("div");
    el.id = "ap-modal"; el.className = "modal-overlay hidden";
    el.innerHTML = '<div class="modal-box ap-box" role="dialog" aria-label="Alerts and escalation">' +
      '<div class="modal-header"><span class="modal-title">&#128276; Alerts &amp; escalation &mdash; <span id="ap-dev"></span></span><button class="icon-btn" data-act="close" title="Close">&#10005;</button></div>' +
      '<div class="ap-body" id="ap-body"><p class="ap-dim">Loading&hellip;</p></div>' +
      '<div class="ap-foot"><div id="ap-err" class="ap-err" style="display:none"></div><span style="flex:1"></span>' +
      '<button class="btn secondary" data-act="close">Cancel</button> <button class="btn primary" id="ap-save" data-act="save">Save</button></div></div>' +
      '<datalist id="ap-emails"></datalist>';
    document.body.appendChild(el);
    if (!_bound) { bind(el); _bound = true; }
  }
  async function getJSON(url) {
    const r = await fetch(url, { headers: hdr() });
    if (!r.ok) throw new Error(url + " -> HTTP " + r.status);
    return r.json();
  }
  async function open(deviceId, deviceName) {
    ensureDom();
    S = { id: deviceId, name: deviceName || deviceId, dirty: false, saving: false, pol: {}, open: {} };
    $("ap-dev").textContent = S.name;
    $("ap-body").innerHTML = '<p class="ap-dim" style="padding:20px">Loading&hellip;</p>';
    $("ap-err").style.display = "none";
    $("ap-modal").classList.remove("hidden");
    try {
      const [meta, cfg, devs, thr] = await Promise.all([
        ThrUI.load(), getJSON("/api/devices/" + encodeURIComponent(deviceId) + "/notify"), getJSON("/api/devices"),
        getJSON("/api/devices/" + encodeURIComponent(deviceId) + "/thresholds").catch(() => null)]);
      const dev = (Array.isArray(devs) ? devs : (devs.devices || [])).find(d => d.id === deviceId) || { id: deviceId, method: "ping" };
      S.meta = meta; S.cfg = cfg || {}; S.dev = dev; S.inh = thr ? ThrUI.inheritInfo(thr).inherit : {};
      S.def = defaultFromCfg(S.cfg);
      const keys = ThrUI.metricsFor(meta, dev.method || "ping").filter(k => meta.metrics[k]);
      S.rows = [{ key: "availability", special: true, label: SPECIAL.availability }]
        .concat(keys.map(k => ({ key: k, special: false })));
      if ((dev.services_watch || {}).enabled) S.rows.push({ key: "services_down", special: true, label: SPECIAL.services_down });
      if ((dev.tasks_watch || {}).enabled) S.rows.push({ key: "tasks_failed", special: true, label: SPECIAL.tasks_failed });
      S.rows.forEach(r => { const p = ((S.cfg.thresholds || {})[r.key] || {}).policy; if (p && (p.steps || p.notify === false || p.trigger || p.repeat_min != null)) S.pol[r.key] = normalizePolicy(p); });
      getJSON("/api/admin/email-groups").then(g => { const dl = $("ap-emails"); if (dl) dl.innerHTML = (g.all_emails || []).map(e => '<option value="' + esc(e) + '">').join(""); }).catch(() => {});
      render();
    } catch (e) {
      $("ap-body").innerHTML = '<p class="ap-err" style="display:block;margin:20px">Could not load this device: ' + esc(e.message || e) + "</p>";
    }
  }
  function normalizePolicy(p) {      // stored policy -> editor model (keeps notify=false-only policies)
    const o = { trigger: p.trigger === "immediate" ? "immediate" : (p.trigger === "sustained" ? "sustained" : undefined) };
    if (p.notify === false) o.notify = false;
    if (p.repeat_min != null) o.repeat_min = p.repeat_min;
    if (Array.isArray(p.steps) && p.steps.length) o.steps = p.steps.map(s => ({ after_sec: s.after_sec | 0, emails: (s.emails || []).slice(), sms: (s.sms || []).slice(), call: (s.call || []).slice() }));
    return o;
  }
  function render() {
    const enabled = S.cfg.notifications_enabled !== 0;
    $("ap-body").innerHTML =
      '<label class="ap-master"><input type="checkbox" id="ap-enabled"' + (enabled ? " checked" : "") + '> <b>Alerts are ON for this device</b> <span class="ap-dim">(untick to silence everything for it)</span></label>' +
      '<div class="ap-sec"><div class="ap-h"><span class="ap-n">1</span> Who gets told, and when <span class="ap-dim">&mdash; the default for every metric of this device</span></div>' +
      '<div class="ap-ed" id="ap-ed-def"></div><p class="ap-dim">Global admins are always copied on every alert (Settings &rarr; E-mail). Time counts from the moment the problem starts.</p></div>' +
      '<div class="ap-sec"><div class="ap-h"><span class="ap-n">2</span> Per metric <span class="ap-dim">&mdash; only what this device reports. Blank warning / critical = inherited value (shown grey). Customize a metric to give it its own people and timing.</span></div>' +
      '<div style="overflow-x:auto"><table class="data-table ap-table"><thead><tr><th class="c">Alert</th><th>Metric</th><th>Warning</th><th>Critical</th><th>Escalation</th></tr></thead><tbody>' +
      S.rows.map(rowHTML).join("") + "</tbody></table></div></div>";
    rerender("def");
  }

  /* ---------- editing ---------- */
  // Commit the text typed in a recipient box. Valid entries become chips; invalid text stays in the box.
  // quiet = no toast (blur / Save). Only THIS box is redrawn - never the whole editor - so a click on another button is not lost.
  function addChip(inp, quiet) {
    if (!S) return [];
    const box = inp.closest(".ap-chips"); if (!box) return [];
    const p = polOf(box.dataset.scope); if (!p) return [];
    const st = p.steps[parseInt(box.dataset.i)], kind = box.dataset.kind;
    if (!st) return [];
    const raw = inp.value.split(kind === "emails" ? /[,;\s]+/ : /[,;\n]+/).map(x => x.trim()).filter(Boolean);
    const bad = [];
    raw.forEach(v => { if (kind === "emails" ? isEmail(v) : isPhone(v)) { if (st[kind].indexOf(v) < 0) st[kind].push(v); } else bad.push(v); });
    if (bad.length && !quiet && typeof showToast === "function") showToast("Not a valid " + (kind === "emails" ? "e-mail" : "phone number") + ": " + bad.join(", "), "error");
    S.dirty = true;
    const hadFocus = document.activeElement === inp;
    inp.value = "";                       // removing a focused input fires blur again: an empty box makes that nested call a no-op
    box.innerHTML = chipsInner(kind, st[kind], box.dataset.ph || "");
    const nb = box.querySelector(".ap-chip-in");
    nb.value = bad.join(kind === "emails" ? " " : ", ");
    if (hadFocus) nb.focus();
    sumRefresh(box.dataset.scope);
    return bad;
  }
  // Save pressed while something is still typed in a recipient box: commit what is valid, report what is not.
  function commitPending() {
    const problems = [];
    document.querySelectorAll("#ap-body .ap-chip-in").forEach(inp => {
      if (!inp.value.trim()) return;
      const box = inp.closest(".ap-chips"), kind = box.dataset.kind;
      const bad = addChip(inp, true);
      if (bad.length) problems.push("\u201C" + bad.join(", ") + "\u201D is not a valid " + (kind === "emails" ? "e-mail address" : "phone number") + " - fix it or clear the box.");
    });
    return problems;
  }
  function updTime(el) {
    if (!S) return;
    const sc = el.dataset.scope, i = parseInt(el.dataset.i), p = polOf(sc); if (!p) return;
    const num = document.querySelector('#ap-ed-' + CSS.escape(sc) + ' input[data-f="after"][data-i="' + i + '"]');
    const sel = document.querySelector('#ap-ed-' + CSS.escape(sc) + ' select[data-f="unit"][data-i="' + i + '"]');
    const v = parseFloat(num.value);
    p.steps[i].after_sec = isFinite(v) && v >= 0 ? Math.round(v * mult(sel.value)) : NaN;
    S.dirty = true; sumRefresh(sc);
  }
  function sumRefresh(sc) { const p = polOf(sc), b = $("ap-sum-" + sc); if (p && b) b.innerHTML = sumHTML(p); }
  function bind(root) {
    root.addEventListener("click", ev => {
      const b = ev.target.closest("[data-act]"); if (!b) { if (ev.target === root) closeWin(); return; }
      const act = b.dataset.act, sc = b.dataset.scope, k = b.dataset.k;
      if (act === "close") closeWin();
      else if (act === "save") save();
      else if (act === "addstep") { const p = polOf(sc), last = p.steps[p.steps.length - 1].after_sec || 0; p.steps.push(newStep(Math.max(last + 300, last * 2 || 600))); S.dirty = true; rerender(sc); }
      else if (act === "delstep") { polOf(sc).steps.splice(parseInt(b.dataset.i), 1); S.dirty = true; rerender(sc); }
      else if (act === "rmchip") { const box = b.closest(".ap-chips"); polOf(box.dataset.scope).steps[parseInt(box.dataset.i)][box.dataset.kind].splice(parseInt(b.dataset.ix), 1); S.dirty = true; rerender(box.dataset.scope); }
      else if (act === "custom") {
        const base = clone(S.def), keepOff = S.pol[k] && S.pol[k].notify === false;
        S.pol[k] = Object.assign(base, keepOff ? { notify: false } : {}); S.dirty = true;
        $("ap-cell-" + k).innerHTML = escCell(k); $("ap-exp-" + k).style.display = ""; rerender(k);
      }
      else if (act === "toggle") { const e = $("ap-exp-" + k); const show = e.style.display === "none"; e.style.display = show ? "" : "none"; if (show) rerender(k); }
      else if (act === "usedef") {
        const keepOff = S.pol[k] && S.pol[k].notify === false;
        if (keepOff) S.pol[k] = { notify: false }; else delete S.pol[k];
        S.dirty = true; $("ap-cell-" + k).innerHTML = escCell(k); $("ap-exp-" + k).style.display = "none";
      }
    });
    root.addEventListener("change", ev => {
      const t = ev.target; S && (S.dirty = true);
      if (t.classList.contains("ap-on") && t.dataset.k) {      // special rows: the checkbox is the policy's notify flag
        const k = t.dataset.k;
        if (!t.checked) S.pol[k] = Object.assign(S.pol[k] || {}, { notify: false }); else if (S.pol[k]) { delete S.pol[k].notify; if (!S.pol[k].steps && !S.pol[k].trigger && S.pol[k].repeat_min == null) delete S.pol[k]; }
        $("ap-cell-" + k).innerHTML = escCell(k); return;
      }
      const f = t.dataset && t.dataset.f; if (!f) return;
      const sc = t.dataset.scope, p = polOf(sc); if (!p) return;
      if (f === "after" || f === "unit") updTime(t);
      else if (f === "trigger") { p.trigger = t.value; rerender(sc); }
      else if (f === "repeat") { p.repeat_min = t.value === "" ? undefined : Math.max(0, parseInt(t.value) || 0); sumRefresh(sc); }
    });
    root.addEventListener("input", ev => { const t = ev.target; if (S && t.dataset && (t.dataset.f === "after")) updTime(t); if (S) S.dirty = true; });
    root.addEventListener("keydown", ev => {
      const t = ev.target;
      if (t.classList && t.classList.contains("ap-chip-in")) {
        const isMail = t.closest(".ap-chips").dataset.kind === "emails";
        if (ev.key === "Enter" || ev.key === "," || ev.key === ";" || (ev.key === " " && isMail)) { if (t.value.trim()) { ev.preventDefault(); addChip(t); } else if (ev.key === "Enter") ev.preventDefault(); }
        else if (ev.key === "Backspace" && !t.value) { const box = t.closest(".ap-chips"), p = polOf(box.dataset.scope), a = p.steps[parseInt(box.dataset.i)][box.dataset.kind]; if (a.length) { a.pop(); S.dirty = true; rerender(box.dataset.scope); } }
      }
      if (ev.key === "Escape") closeWin();
    });
    root.addEventListener("focusout", ev => { const t = ev.target; if (t.classList && t.classList.contains("ap-chip-in") && t.value.trim()) addChip(t, true); });
    root.addEventListener("paste", ev => { const t = ev.target; if (t.classList && t.classList.contains("ap-chip-in")) setTimeout(() => { if (t.value.trim()) addChip(t, true); }, 0); });
  }
  function closeWin(force) {
    if (!force && S && S.dirty && !confirm("You have unsaved changes. Close without saving?")) return;
    const m = $("ap-modal"); if (m) m.classList.add("hidden");
    S = null;
  }

  /* ---------- save ---------- */
  function showErr(list) {
    const e = $("ap-err"); if (!e) return;
    if (!list || !list.length) { e.style.display = "none"; e.textContent = ""; return; }
    e.style.display = ""; e.innerHTML = list.slice(0, 6).map(esc).join("<br>");
  }
  function collectPayload() {
    const errors = [];
    // numbers (shared validation with Settings): warning / critical / enabled per numeric metric
    const numeric = S.rows.filter(r => !r.special).map(r => r.key);
    const res = ThrUI.collect(S.meta, numeric, IDS, {});
    errors.push.apply(errors, res.errors);
    const saved = S.cfg.thresholds || {};
    const out = {};
    Object.keys(saved).forEach(k => { if (!S.rows.some(r => r.key === k)) out[k] = saved[k]; });    // keep rows of metrics this window does not show
    numeric.forEach(k => {
      const r = res.thresholds[k]; if (!r) return;
      if (saved[k] && saved[k].wait_sec != null && !(S.pol[k] && S.pol[k].steps)) r.wait_sec = saved[k].wait_sec;   // old per-metric wait stays unless a custom escalation replaces it
      if (r.warning != null || r.critical != null || r.wait_sec != null || r.enabled === false) out[k] = r;
    });
    // policies
    errors.push.apply(errors, validatePolicy(S.def, "Device default"));
    S.rows.forEach(r => {
      const p = S.pol[r.key]; if (!p) return;
      const label = r.special ? r.label : S.meta.metrics[r.key].label;
      if (p.steps) errors.push.apply(errors, validatePolicy(p, label));
      const pol = {};
      if (p.notify === false) pol.notify = false;
      if (p.steps) { pol.trigger = p.trigger || "sustained"; pol.steps = p.steps.map(s => ({ after_sec: s.after_sec, emails: s.emails, sms: s.sms, call: s.call })); }
      if (p.repeat_min != null) pol.repeat_min = p.repeat_min;
      if (Object.keys(pol).length) out[r.key] = Object.assign({}, out[r.key] || {}, { policy: pol });
    });
    return { errors, thresholds: out };
  }
  async function save() {
    if (!S || S.saving) return;
    const pending = commitPending();
    const { errors, thresholds } = collectPayload();
    if (pending.length || errors.length) { showErr(pending.concat(errors)); return; }
    showErr(null);
    const payload = Object.assign({}, S.cfg, cfgFromDefault(S.def, S.cfg), {
      notifications_enabled: $("ap-enabled").checked ? 1 : 0,
      alert_notify_mode: S.cfg.alert_notify_mode || "immediate",
      notify_cooldown_sec: S.cfg.notify_cooldown_sec || 300,
      thresholds,
    });
    S.saving = true;
    const btn = $("ap-save"); btn.disabled = true; btn.textContent = "Saving\u2026";
    const ctl = new AbortController(), timer = setTimeout(() => ctl.abort(), 25000);
    let ok = false;
    try {
      const r = await fetch("/api/devices/" + encodeURIComponent(S.id) + "/notify", { method: "POST", headers: Object.assign({ "Content-Type": "application/json" }, hdr()), body: JSON.stringify(payload), signal: ctl.signal });
      const j = await r.json().catch(() => ({}));
      if (!r.ok || j.ok === false) { showErr([j.error || ("Save failed: HTTP " + r.status)].concat(j.errors && j.errors.slice(1) || [])); }
      else { ok = true; }
    } catch (e) {
      showErr([e && e.name === "AbortError" ? "The server did not answer within 25 s - nothing was lost, press Save again." : "Save failed: " + (e.message || e)]);
    } finally {
      clearTimeout(timer); if (S) S.saving = false; btn.disabled = false; btn.textContent = "Save";
    }
    if (ok) { if (typeof ThrUI.resetContext === "function") ThrUI.resetContext(); if (typeof showToast === "function") showToast("Alerts saved \u2713", "success"); S.dirty = false; closeWin(true); }
  }

  return { open, close: closeWin, _t: { defaultFromCfg, cfgFromDefault, summarize, validatePolicy, secText, isEmail, isPhone, unitOf }, _state: () => S };
})();
