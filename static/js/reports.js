// reports.js -- Net-monit V12.7 (Reports page)
(function(){
const $ = id => document.getElementById(id);
const esc = x => String(x==null?"":x).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const isAdmin = () => (typeof getRole==="function" ? getRole() : sessionStorage.getItem("netmon_role")) === "admin";
const H = () => (typeof authHeaders==="function" ? authHeaders() : {"Content-Type":"application/json","X-Session-Token":sessionStorage.getItem("netmon_session")||""});
let DEVS = [], SCOPE = {device_ids:[], statuses:[]};

function say(id, msg, ok){ const e=$(id); if(!e) return; e.textContent=msg; e.style.color = ok===false?"#FF5C5C":(ok===true?"#3DD68C":"var(--text-muted)"); }
function selDevices(){ return Array.from(document.querySelectorAll(".rp-dev:checked")).map(x=>x.value); }
function selStatuses(){ return Array.from(document.querySelectorAll(".rp-st:checked")).map(x=>x.value); }
function filters(){
  const f = {period:$("rp-period").value, devices:selDevices(), statuses:selStatuses(), status_mode:$("rp-smode").value};
  if(f.period==="custom"){ f.start=$("rp-start").value; f.end=$("rp-end").value; }
  return f;
}
function renderDevs(){
  const q = ($("rp-search").value||"").toLowerCase(); const keep = new Set(selDevices());
  $("rp-devs").innerHTML = DEVS.filter(d=>!q || (d.name+" "+d.id+" "+d.type+" "+d.method).toLowerCase().includes(q))
    .map(d=>`<label title="${esc(d.id)}"><input type="checkbox" class="rp-dev" value="${esc(d.id)}" ${keep.has(d.id)?"checked":""}> ${esc(d.name)} <span style="color:var(--text-muted);font-size:11px;">${esc(d.method)}</span></label>`).join("") || '<span style="color:var(--text-muted)">No devices</span>';
}
function qs(f){
  const p = new URLSearchParams(); p.set("period",f.period); p.set("status_mode",f.status_mode);
  if(f.start) p.set("start",f.start); if(f.end) p.set("end",f.end);
  if(f.devices.length) p.set("devices",f.devices.join(",")); if(f.statuses.length) p.set("statuses",f.statuses.join(","));
  return p;
}
async function preview(){
  say("rp-msg","Building…");
  const r = await fetch("/api/reports/preview",{method:"POST",headers:H(),body:JSON.stringify(filters())}); const d = await r.json();
  if(!r.ok){ say("rp-msg", d.error||"Failed", false); return; }
  say("rp-msg","");
  $("rp-result").style.display="";
  $("rp-note").textContent = d.partial ? `History starts ${d.data_since}. Time before that has no data and is not counted.` : "";
  const s=d.summary, c=s.current;
  const tile=(a,b)=>`<div style="border:1px solid var(--border);border-radius:8px;padding:10px 16px;min-width:140px;"><div style="font-size:11px;color:var(--text-muted);">${a}</div><div style="font-size:20px;font-weight:700;">${b}</div></div>`;
  $("rp-sum").innerHTML = tile("Devices",s.devices)+tile("Avg availability", s.avg_availability_pct==null?"n/a":s.avg_availability_pct+"%")
    +tile("Alerts",`${s.alerts} <span style="font-size:12px;font-weight:400;">(${s.alerts_critical} crit / ${s.alerts_warning} warn)</span>`)
    +tile("Now H/W/C/O",`${c.ok}/${c.warning}/${c.critical}/${c.offline}`);
  const L={ok:"Healthy",warning:"Warning",critical:"Critical",offline:"Offline",unknown:"Unknown"};
  $("rp-table").innerHTML = `<thead><tr><th>Device</th><th>Method</th><th>Now</th><th>Polls</th><th>Availability</th><th>Warn</th><th>Crit</th><th>Offline</th><th>Metrics (min / avg / max)</th></tr></thead><tbody>`+
    (d.devices.map(r=>`<tr><td>${esc(r.name)}<div style="font-size:11px;color:var(--text-muted);">${esc(r.host)}</div></td><td>${esc(r.method)}</td><td>${esc(L[r.current_status]||r.current_status)}</td><td>${r.polls}</td>
     <td>${r.availability_pct==null?"n/a":r.availability_pct+"%"}</td><td>${r.warning}</td><td>${r.critical}</td><td>${r.offline}</td>
     <td style="font-size:12px;">${r.metrics.map(m=>`${esc(m.label)}: ${m.min} / <b>${m.avg}</b> / ${m.max}${esc(m.unit)}`).join("<br>")||'<span style="color:var(--text-muted)">no samples</span>'}</td></tr>`).join("")
     || '<tr><td colspan="9" style="color:var(--text-muted)">No devices match the filters</td></tr>')+"</tbody>";
  const dk=[]; d.devices.forEach(r=>(r.disks||[]).forEach(x=>dk.push(`<tr><td>${esc(r.name)}</td><td>${esc(x.drive)} ${esc(x.label)}</td><td>${x.total_gb} GB</td><td>${x.used_gb} GB</td><td>${x.used_pct}%</td><td>${x.free_gb} GB</td><td>${x.free_pct}%</td></tr>`)));
  $("rp-disks").innerHTML = `<thead><tr><th>Device</th><th>Drive / path</th><th>Total</th><th>Used</th><th>Used %</th><th>Free</th><th>Free %</th></tr></thead><tbody>`+(dk.join("")||'<tr><td colspan="7" style="color:var(--text-muted)">No disk data</td></tr>')+"</tbody>";
  $("rp-acount").textContent = `(${s.alerts}${d.alerts.length<s.alerts?", first "+d.alerts.length+" shown":""})`;
  $("rp-atable").innerHTML = `<thead><tr><th>Time</th><th>Device</th><th>Metric</th><th>State</th><th>Message</th></tr></thead><tbody>`+
    (d.alerts.map(a=>`<tr><td>${esc(a.time)}</td><td>${esc(a.device_name)}</td><td>${esc(a.metric)}</td><td>${esc(a.state)}</td><td>${esc(a.message||"")}</td></tr>`).join("")||'<tr><td colspan="5" style="color:var(--text-muted)">No alerts</td></tr>')+"</tbody>";
}
async function download(fmt){
  say("rp-msg","Preparing "+fmt.toUpperCase()+"…");
  const p = qs(filters()); p.set("format",fmt);
  const r = await fetch("/api/reports/download?"+p.toString(),{headers:H()});
  if(!r.ok){ let m="Failed"; try{ m=(await r.json()).error||m; }catch(_){} say("rp-msg",m,false); return; }
  const cd = r.headers.get("Content-Disposition")||""; const m = /filename="([^"]+)"/.exec(cd);
  const blob = await r.blob(); const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = m?m[1]:("net-monit-report."+fmt); document.body.appendChild(a); a.click();
  setTimeout(()=>{ URL.revokeObjectURL(a.href); a.remove(); },1500); say("rp-msg","Downloaded ✓",true);
}

// ---- schedule
function scopeText(){ const d=SCOPE.device_ids.length?SCOPE.device_ids.length+" selected device(s)":"all devices", s=SCOPE.statuses.length?SCOPE.statuses.join(", "):"all statuses"; return d+", "+s; }
function syncFreq(){ const f=$("sc-freq").value; $("sc-wd-wrap").style.display=f==="weekly"?"":"none"; $("sc-dom-wrap").style.display=f==="monthly"?"":"none"; }
async function loadSchedule(){
  const r = await fetch("/api/reports/schedule",{headers:H()}); if(!r.ok) return; const s = await r.json();
  $("sc-enabled").checked=!!s.enabled; $("sc-freq").value=s.frequency; $("sc-wd").value=s.weekday; $("sc-dom").value=s.day_of_month; $("sc-hour").value=s.hour;
  $("sc-pdf").checked=(s.formats||[]).includes("pdf"); $("sc-csv").checked=(s.formats||[]).includes("csv");
  $("sc-rec").value=(s.recipients||[]).join("\n"); $("sc-rec").placeholder=(s.default_recipients||[]).join("\n")||"(none configured)";
  SCOPE={device_ids:s.device_ids||[], statuses:s.statuses||[]}; $("sc-scope").textContent=scopeText(); syncFreq();
  $("sc-info").innerHTML = (s.smtp_enabled?"":'<span style="color:#FF5C5C;">SMTP is not enabled (Settings &gt; SMTP) — reports cannot be e-mailed until it is.</span><br>')
    + (s.enabled?`Next automatic report: <b>${esc(s.next_run)}</b> (server time). `:"Automatic reports are off. ")+(s.last_result?`Last: ${esc(s.last_result)}`:"");
  if(!isAdmin()){ document.querySelectorAll("#sc-enabled,#sc-freq,#sc-wd,#sc-dom,#sc-hour,#sc-pdf,#sc-csv,#sc-rec,#sc-save,#sc-now,#sc-use").forEach(e=>e.disabled=true); say("sc-msg","Only an Admin can change the schedule."); }
}
async function saveSchedule(){
  const body={enabled:$("sc-enabled").checked, frequency:$("sc-freq").value, weekday:+$("sc-wd").value, day_of_month:+$("sc-dom").value||1, hour:+$("sc-hour").value||0,
    formats:[$("sc-pdf").checked&&"pdf",$("sc-csv").checked&&"csv"].filter(Boolean), recipients:$("sc-rec").value.split(/[\n,;]+/).map(x=>x.trim()).filter(Boolean),
    device_ids:SCOPE.device_ids, statuses:SCOPE.statuses};
  const r=await fetch("/api/reports/schedule",{method:"PUT",headers:H(),body:JSON.stringify(body)}); const d=await r.json();
  say("sc-msg", r.ok?"Saved ✓":(d.error||"Failed"), r.ok); if(r.ok) loadSchedule();
}
async function sendNow(){
  say("sc-msg","Sending…"); const r=await fetch("/api/reports/schedule/send-now",{method:"POST",headers:H()}); const d=await r.json();
  say("sc-msg", d.message||(r.ok?"Sent":"Failed"), r.ok); loadSchedule();
}

document.addEventListener("DOMContentLoaded", async ()=>{
  $("rp-period").addEventListener("change",()=>{ $("rp-custom").style.display=$("rp-period").value==="custom"?"flex":"none"; });
  $("rp-search").addEventListener("input",renderDevs);
  $("rp-all").onclick=()=>{ document.querySelectorAll(".rp-dev").forEach(x=>x.checked=true); };
  $("rp-none").onclick=()=>{ document.querySelectorAll(".rp-dev").forEach(x=>x.checked=false); };
  $("rp-preview").onclick=preview; $("rp-pdf").onclick=()=>download("pdf"); $("rp-csv").onclick=()=>download("csv");
  $("sc-freq").onchange=syncFreq; $("sc-save").onclick=saveSchedule; $("sc-now").onclick=sendNow;
  $("sc-use").onclick=()=>{ SCOPE={device_ids:selDevices(), statuses:selStatuses()}; $("sc-scope").textContent=scopeText()+" (press Save)"; };
  const t=new Date(), f=n=>String(n).padStart(2,"0"), iso=d=>`${d.getFullYear()}-${f(d.getMonth()+1)}-${f(d.getDate())}`;
  $("rp-end").value=iso(t); $("rp-start").value=iso(new Date(t.getTime()-7*864e5));
  try{ const r=await fetch("/api/reports/options",{headers:H()}); if(r.ok){ DEVS=(await r.json()).devices; renderDevs(); } else say("rp-msg","Sign in (Admin eye-button, top right) to use reports.",false); }catch(e){}
  loadSchedule();
});
})();
