// Run from the project root:  node tests/ui_dashboard_order.js
const vm=require('vm'),fs=require('fs');
const doc={addEventListener(){},getElementById(){return null},querySelector(){return null},querySelectorAll(){return []},createElement(){return {style:{},classList:{add(){},remove(){}},appendChild(){}}},body:{appendChild(){}}};
const ctx={document:doc,window:{},console,setInterval(){},setTimeout(){},fetch(){},sessionStorage:{getItem(){return null}},localStorage:{getItem(){return null}},location:{},navigator:{}};
ctx.window=ctx; vm.createContext(ctx);
vm.runInContext(fs.readFileSync('static/js/dashboard.js','utf8')+"\nthis.__t={autoSortDevices,metricCellCount,buildMetricsHTML};",ctx);
const D=[
 {device_id:'big',name:'Big',metrics:{cpu_pct:5,memory_pct:6,disks:[{drive:'C:',used_pct:1},{drive:'D:',used_pct:2},{drive:'E:',used_pct:3}],bandwidth_pct:1,latency_ms:2,packet_loss_pct:0}},
 {device_id:'ping',name:'Ping',metrics:{latency_ms:2,packet_loss_pct:0}},
 {device_id:'mid',name:'Mid',metrics:{cpu_pct:5,memory_pct:6,disk_pct:7}},
 {device_id:'a_ping',name:'A-ping',metrics:{latency_ms:3,packet_loss_pct:0}},
];
const got=ctx.__t.autoSortDevices(D).map(d=>d.device_id).join(',');
if(got!=='a_ping,ping,mid,big'){console.error('FAIL order',got);process.exit(1)}
console.log('PASS tiles ordered fewest metrics first:',got);

// --- V14.0: the cell layout is MEASURED in a real browser -> see tests/ui_metric_layout.js
let bad=0;
function eq(name,got,want){ if(got!==want){ console.error('FAIL',name,'got',got,'want',want); bad++; } else console.log('PASS',name,'=',got); }
const disks=[{device_id:'d',name:'d',metrics:{disks:[{drive:'C:',used_pct:46,size_gb:99.3,free_gb:53.6,free_pct:54},{drive:'D:',used_pct:59.3,size_gb:993,free_gb:404}],bandwidth_pct:3.2,bandwidth_mbps:32}}];
const html=ctx.__t.buildMetricsHTML(disks[0]);
eq('disk cell shows capacity and free', /53\.6 GB free of 99\.3 GB \(54% free\)/.test(html) && /404\.0 GB free of 0\.97 TB/.test(html), true);
eq('bandwidth cell is shown with its Mb/s underneath', html.includes('>3.2%<') && html.includes('32.0 Mb/s'), true);
if(bad) process.exit(1);
