// V14.0: renders the REAL static/css/style.css + the REAL fitMetricGrid() from static/js/dashboard.js in Chromium
// and checks every tile size: no overlapping cells, no text outside its cell, no clipped value, no scrollbar unless the tile is tiny.
// Run:  node tests/ui_metric_layout.js     (needs playwright + chromium; set PW to the playwright module path if not found)
const fs = require('fs'), path = require('path'), os = require('os');
const root = path.resolve(__dirname, '..');
let pw; try { pw = require(process.env.PW || 'playwright'); } catch (e) { try { pw = require('/opt/npm-tools/node_modules/playwright'); } catch (e2) { console.log('SKIP: playwright not available'); process.exit(0); } }
const js = fs.readFileSync(path.join(root, 'static/js/dashboard.js'), 'utf8');
const fit = js.slice(js.indexOf('const MC_GAP'), js.indexOf('let _mcObserver = null;'));
const cells = [['CPU','31.2%'],['Memory','99.6%'],['Disk C:','74.4%','25.4 GB free of 99.1 GB (26% free)'],['Disk D:','99.6%','0.4 GB free of 100.0 GB (0% free)'],
  ['Disk E:','40.1%','60.5 GB free of 101.0 GB (60% free)'],['Disk F:','57.6%','127.3 GB free of 300.0 GB (42% free)'],['Bandwidth','0.0%','0.3 Mb/s'],['Uptime','3.6d']];
const sizes = [[330,235],[330,330],[220,200],[560,150],[460,260],[300,400],[330,0],[680,300],[200,130],[420,200]];
const ch = cells.map(([k,v,s]) => `<div class="metric-cell" title="${k}"><div class="metric-value">${v}</div><div class="metric-label">${k}</div>${s?`<div class="metric-sub">${s}</div>`:''}</div>`).join('');
const card = (w,h,i) => `<div class="device-card" id="t${i}" style="width:${w}px;${h?`height:${h}px;`:''}"><b>HOST</b><div class="metric-grid">${ch}</div><div>foot</div></div>`;
const html = `<!doctype html><meta charset=utf-8><link rel=stylesheet href="file://${root}/static/css/style.css"><style>.dash-grid{display:flex;flex-wrap:wrap;gap:14px;align-items:flex-start;padding:14px}.device-card{display:flex;flex-direction:column;box-sizing:border-box;padding:12px;overflow:hidden}</style>
<div class="dash-grid">${sizes.map(([w,h],i)=>card(w,h,i)).join('')}</div><script>${fit}\ndocument.querySelectorAll('.metric-grid').forEach(g=>fitMetricGrid(g));</script>`;
const f = path.join(os.tmpdir(), 'nm_metric_layout.html'); fs.writeFileSync(f, html);
(async () => {
  const b = await pw.chromium.launch(); const p = await b.newPage({ viewport: { width: 1500, height: 1500 } });
  const errs = []; p.on('pageerror', e => errs.push(String(e)));
  await p.goto('file://' + f);
  const res = await p.evaluate(() => [...document.querySelectorAll('.device-card')].map(c => {
    const g = c.querySelector('.metric-grid'), cs = [...g.querySelectorAll('.metric-cell')], R = cs.map(x => x.getBoundingClientRect());
    let overlap = 0, outside = 0, clip = 0;
    for (let i = 0; i < R.length; i++) for (let j = i + 1; j < R.length; j++) { const a = R[i], b = R[j]; if (a.left < b.right - .5 && b.left < a.right - .5 && a.top < b.bottom - .5 && b.top < a.bottom - .5) overlap++; }
    cs.forEach((x, i) => { [...x.children].forEach(k => { if (getComputedStyle(k).display === 'none') return; const r = k.getBoundingClientRect(); if (r.top < R[i].top - 1 || r.bottom > R[i].bottom + 1) outside++; }); const v = x.querySelector('.metric-value'); if (v.scrollWidth > v.clientWidth + 1) clip++; });
    return { id: c.id, w: c.style.width, h: c.style.height, scroll: g.scrollHeight > g.clientHeight + 1, overlap, outside, clip };
  }));
  let fail = 0; const ok = (c, m) => { console.log((c ? '  PASS ' : '  FAIL ') + m); if (!c) fail++; };
  res.forEach(r => { const tiny = r.h && parseInt(r.h) <= 130;
    ok(r.overlap === 0 && r.outside === 0 && r.clip === 0, `${r.id} ${r.w} x ${r.h || 'auto'}: no overlap/outside/clipped value`);
    ok(tiny || !r.scroll, `${r.id}: no scrollbar${tiny ? ' (tiny tile: scroll allowed)' : ''}`); });
  ok(errs.length === 0, 'no JS errors ' + errs.join(';'));
  console.log(fail ? `\n${fail} FAILED` : `\n${res.length * 2 + 1} passed, 0 failed`); await b.close(); process.exit(fail ? 1 : 0);
})();
