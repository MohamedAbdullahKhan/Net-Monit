// V14.0: Alerts & escalation window in real Chromium (real style.css, threshold_ui.js, alert_policy.js; mocked API).
// Run: node tests/ui_alert_policy.js   (needs playwright + chromium, skips otherwise). Writes /tmp/ap_*.png
const fs = require('fs'), path = require('path'), os = require('os');
const root = path.resolve(__dirname, '..');
let pw; try { pw = require(process.env.PW || 'playwright'); } catch (e) { try { pw = require('/opt/npm-tools/node_modules/playwright'); } catch (e2) { console.log('SKIP: playwright not available'); process.exit(0); } }
const meta = (() => { try { return JSON.parse(fs.readFileSync(os.tmpdir() + '/meta.json', 'utf8')); } catch (e) { return null; } })() ||
  require('child_process').execFileSync('python3', ['-c', 'import sys,json;sys.path.insert(0,"' + root + '");from monitor import threshold_meta as t;print(json.dumps(t.public_catalogue()))'], { encoding: 'utf8' }) && JSON.parse(require('child_process').execFileSync('python3', ['-c', 'import sys,json;sys.path.insert(0,"' + root + '");from monitor import threshold_meta as t;print(json.dumps(t.public_catalogue()))'], { encoding: 'utf8' }));
const html = `<!doctype html><meta charset=utf-8><link rel=stylesheet href="file://${root}/static/css/style.css"><body style="background:#0B0E14">
<script>
function authHeaders(){return {'X-Session-Token':'t'}} function getSession(){return 't'}
window.TOASTS=[]; function showToast(m,t){TOASTS.push(t+':'+m)}
window.POSTED=null; window.SAVE_MODE='ok';
const META=${JSON.stringify(meta)};
const CFG={notifications_enabled:1,notify_emails:['ops@corp.com'],escalation_emails_l1:[],escalation_emails_l2:['lead@corp.com'],escalation_emails_l3:[],escalation_after_sec_l1:60,escalation_after_sec_l2:600,escalation_after_sec_l3:1200,escalation_levels:2,alert_trigger_mode:'sustained',alert_notify_mode:'immediate',notify_cooldown_sec:300,sms_numbers_l1:[],sms_numbers_l2:['+971500000009'],sms_numbers_l3:[],call_numbers_l1:[],call_numbers_l2:[],call_numbers_l3:[],thresholds:{disk_pct:{critical:95,policy:{trigger:'sustained',steps:[{after_sec:300,emails:['storage@corp.com'],sms:[],call:[]}]}},memory_pct:{wait_sec:45},old_unknown_metric:{warning:1}}};
const J=(o,ok=true)=>Promise.resolve({ok,status:ok?200:400,json:()=>Promise.resolve(o)});
window.fetch=function(url,opts){
  if(url==='/api/threshold-meta') return J(META);
  if(/\\/notify$/.test(url)&&(!opts||!opts.method||opts.method==='GET')) return J(JSON.parse(JSON.stringify(CFG)));
  if(/\\/notify$/.test(url)&&opts.method==='POST'){ if(SAVE_MODE==='hang') return new Promise(()=>{}); window.POSTED=JSON.parse(opts.body); return SAVE_MODE==='bad'?J({ok:false,error:'CPU: warning must be lower than critical.'},false):J({ok:true}); }
  if(/\\/thresholds$/.test(url)) return J({metrics:[{key:'cpu_pct',effective:{warning:80,critical:95},inherited:{warning:80,critical:95,source:'global'},override:{}}]});
  if(url==='/api/devices') return J([{id:'d1',name:'APP-DB2',method:'powershell',type:'server',services_watch:{enabled:true},tasks_watch:{enabled:false}}]);
  if(url==='/api/admin/email-groups') return J({all_emails:['ops@corp.com','lead@corp.com']});
  return J({});
};
</script>
<script src="file://${root}/static/js/threshold_ui.js"></script><script src="file://${root}/static/js/alert_policy.js"></script>`;
const f = path.join(os.tmpdir(), 'nm_ap.html'); fs.writeFileSync(f, html);
let fail = 0; const ok = (c, m) => { console.log((c ? '  PASS ' : '  FAIL ') + m); if (!c) fail++; };
(async () => {
  const b = await pw.chromium.launch(); const p = await b.newPage({ viewport: { width: 1280, height: 1000 } });
  const errs = []; p.on('pageerror', e => errs.push(String(e))); p.on('dialog', d => d.accept());
  await p.goto('file://' + f);
  await p.evaluate(() => AlertPolicy.open('d1', 'APP-DB2')); await p.waitForSelector('#ap-ed-def .ap-step');
  ok((await p.locator('#ap-ed-def .ap-step').count()) === 2, 'device default shows its 2 saved steps');
  ok((await p.locator('#ap-ed-def .ap-chip').allTextContents()).join('|').includes('ops@corp.com'), 'step 1 shows the To list as a chip');
  ok((await p.locator('#ap-row-cpu_pct').count()) === 1 && (await p.locator('#ap-row-availability').count()) === 1 && (await p.locator('#ap-row-services_down').count()) === 1 && (await p.locator('#ap-row-tasks_failed').count()) === 0, 'metric rows: numeric + offline + watched services (tasks hidden: not watched)');
  ok((await p.locator('#ap-cell-disk_pct .ap-pill.custom').count()) === 1 && (await p.locator('#ap-cell-cpu_pct .ap-pill.custom').count()) === 0, 'Disk shows Custom (saved policy), CPU shows Device default');
  ok((await p.locator('#ap-w-cpu_pct').getAttribute('placeholder')) === '80', 'inherited warning shown as placeholder');
  await p.screenshot({ path: '/tmp/ap_1_open.png' });
  // add a 3rd step to the default, with e-mail + call
  await p.click('#ap-ed-def [data-act=addstep]');
  const s3 = p.locator('#ap-ed-def .ap-step').nth(2);
  await s3.locator('.ap-chips[data-kind=emails] .ap-chip-in').fill('cto@corp.com'); await s3.locator('.ap-chips[data-kind=emails] .ap-chip-in').press('Enter');
  await p.locator('#ap-ed-def .ap-step').nth(2).locator('.ap-chips[data-kind=call] .ap-chip-in').fill('+971 50 111 2233'); await p.locator('#ap-ed-def .ap-step').nth(2).locator('.ap-chips[data-kind=call] .ap-chip-in').press('Enter');
  ok((await p.locator('#ap-ed-def .ap-step').count()) === 3 && (await p.locator('#ap-ed-def [data-act=addstep]').count()) === 0, 'third step added, add button gone at the max of 3');
  // invalid e-mail refused
  await p.locator('#ap-ed-def .ap-step').nth(0).locator('.ap-chips[data-kind=emails] .ap-chip-in').fill('not-an-email'); await p.locator('#ap-ed-def .ap-step').nth(0).locator('.ap-chips[data-kind=emails] .ap-chip-in').press('Enter');
  ok((await p.evaluate(() => TOASTS.some(t => /Not a valid e-mail/.test(t)))), 'invalid e-mail is rejected with a message');
  await p.locator('#ap-ed-def .ap-step').nth(0).locator('.ap-chips[data-kind=emails] .ap-chip-in').fill('');
  // CPU: customize -> own policy, immediate, 2 steps, repeat 15
  await p.click('#ap-cell-cpu_pct [data-act=custom]');
  ok((await p.locator('#ap-ed-cpu_pct .ap-step').count()) === 3, 'Customize starts from a copy of the device default');
  await p.click('#ap-ed-cpu_pct input[data-f=trigger][value=immediate]');
  await p.click('#ap-ed-cpu_pct .ap-step:nth-of-type(3) [data-act=delstep]').catch(async () => { await p.locator('#ap-ed-cpu_pct [data-act=delstep]').last().click(); });
  await p.locator('#ap-ed-cpu_pct input[data-f=repeat]').fill('15'); await p.locator('#ap-ed-cpu_pct input[data-f=repeat]').dispatchEvent('change');
  const sum = await p.locator('#ap-sum-cpu_pct').innerText();
  ok(/At once/.test(sum), 'live summary reads "At once ..." -> ' + sum.replace(/\n/g, ' '));
  await p.fill('#ap-w-cpu_pct', '70'); await p.fill('#ap-c-cpu_pct', '90');
  // Offline row: switch off its alert
  await p.uncheck('.ap-on[data-k=availability]');
  await p.screenshot({ path: '/tmp/ap_2_edit.png', fullPage: false });
  // bad order of steps -> blocked
  await p.locator('#ap-ed-def input[data-f=after][data-i="1"]').fill('1'); await p.locator('#ap-ed-def select[data-f=unit][data-i="1"]').selectOption('s');
  await p.locator('#ap-ed-def input[data-f=after][data-i="0"]').fill('20'); await p.locator('#ap-ed-def select[data-f=unit][data-i="0"]').selectOption('m');
  await p.click('#ap-save');
  ok((await p.locator('#ap-err').isVisible()) && /must come after/.test(await p.locator('#ap-err').innerText()) && (await p.evaluate(() => POSTED)) === null, 'steps out of order: error shown, nothing sent');
  // fix order
  await p.locator('#ap-ed-def input[data-f=after][data-i="0"]').fill('1'); await p.locator('#ap-ed-def select[data-f=unit][data-i="0"]').selectOption('m');
  await p.locator('#ap-ed-def input[data-f=after][data-i="1"]').fill('10'); await p.locator('#ap-ed-def select[data-f=unit][data-i="1"]').selectOption('m');
  await p.locator('#ap-ed-def input[data-f=after][data-i="2"]').fill('1'); await p.locator('#ap-ed-def select[data-f=unit][data-i="2"]').selectOption('h');
  // text typed but not confirmed with Enter must not be lost when Save is pressed
  await p.locator('#ap-ed-def .ap-step').nth(1).locator('.ap-chips[data-kind=emails] .ap-chip-in').fill('late@corp.com');
  // ... and an unfinished invalid entry must be reported instead of silently dropped
  await p.locator('#ap-ed-def .ap-step').nth(0).locator('.ap-chips[data-kind=sms] .ap-chip-in').fill('12ab');
  await p.click('#ap-save');
  ok((await p.locator('#ap-err').isVisible()) && /12ab/.test(await p.locator('#ap-err').innerText()) && (await p.evaluate(() => POSTED)) === null, 'unfinished invalid phone is reported on Save, nothing sent');
  await p.locator('#ap-ed-def .ap-step').nth(0).locator('.ap-chips[data-kind=sms] .ap-chip-in').fill('');
  await p.click('#ap-save'); await p.waitForFunction(() => window.POSTED);
  const P = await p.evaluate(() => POSTED);
  ok(P.escalation_levels === 3 && P.escalation_after_sec_l1 === 60 && P.escalation_after_sec_l2 === 600 && P.escalation_after_sec_l3 === 3600, 'default saved: 3 levels at 60 s / 10 min / 1 h');
  ok(JSON.stringify(P.notify_emails) === '["ops@corp.com"]' && JSON.stringify(P.escalation_emails_l2) === '["lead@corp.com","late@corp.com"]' && JSON.stringify(P.escalation_emails_l3) === '["cto@corp.com"]', 'recipients mapped to the right levels');
  ok(JSON.stringify(P.sms_numbers_l2) === '["+971500000009"]' && JSON.stringify(P.call_numbers_l3) === '["+971 50 111 2233"]', 'SMS / call numbers mapped to the right levels');
  const cpu = P.thresholds.cpu_pct;
  ok(cpu && cpu.warning === 70 && cpu.critical === 90 && cpu.policy.trigger === 'immediate' && cpu.policy.steps.length === 2 && cpu.policy.repeat_min === 15, 'CPU: own thresholds + own policy (immediate, 2 steps, repeat 15) saved');
  ok(P.thresholds.disk_pct.policy.steps[0].emails[0] === 'storage@corp.com' && P.thresholds.disk_pct.critical === 95, 'Disk: untouched custom policy and threshold kept');
  ok(P.thresholds.availability && P.thresholds.availability.policy.notify === false, 'Offline alert switched off = policy.notify:false');
  ok(P.thresholds.memory_pct && P.thresholds.memory_pct.wait_sec === 45 && P.thresholds.old_unknown_metric && P.thresholds.old_unknown_metric.warning === 1, 'old per-metric wait and unknown saved rows are preserved');
  ok(!P.thresholds.bandwidth_pct && !P.thresholds.packet_loss_pct, 'metrics left alone are not written (blank = inherit)');
  ok(await p.locator('#ap-modal.hidden').count() === 1 && (await p.evaluate(() => TOASTS.some(t => /Alerts saved/.test(t)))), 'window closes with a success toast');
  // reopen: Save button must be usable again, save failure shows message and keeps the window
  await p.evaluate(() => { SAVE_MODE = 'bad'; POSTED = null; AlertPolicy.open('d1', 'APP-DB2'); }); await p.waitForSelector('#ap-ed-def .ap-step');
  await p.click('#ap-save'); await p.waitForSelector('#ap-err:visible');
  ok(/warning must be lower/.test(await p.locator('#ap-err').innerText()) && !(await p.locator('#ap-save').isDisabled()) && (await p.locator('#ap-save').innerText()) === 'Save', 'server error shown, Save button usable again (no stuck "Saving...")');
  await p.screenshot({ path: '/tmp/ap_3_error.png' });
  ok(errs.length === 0, 'no JS errors ' + errs.join(';'));
  console.log(fail ? `\n${fail} FAILED` : '\nall passed'); await b.close(); process.exit(fail ? 1 : 0);
})();
