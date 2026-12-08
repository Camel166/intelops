/* IntelOps offline IOC dashboard. All dashboard statistics are derived from the active IOC inventory. */
'use strict';
const STORAGE_KEY = 'intelops_user_iocs_v1';
const TYPES = ['IPv4','IPv6','Domain','URL','MD5','SHA1','SHA256'];
let allIOCs = [];
let visibleIOCs = [];
let charts = {};
const datasetFiles = [
  { key:'domains', file:'domains.csv', purpose:'Domain indicators' },
  { key:'ips', file:'ips.csv', purpose:'IPv4 and IPv6 indicators' },
  { key:'hashes', file:'hashes.csv', purpose:'MD5, SHA1 and SHA256 hashes' }
];
function escapeHTML(v) { return String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function getCustomIOCs() { try { const v=JSON.parse(localStorage.getItem(STORAGE_KEY)||'[]'); return Array.isArray(v)?v:[]; } catch (_) { return []; } }
function saveCustomIOCs(items) { localStorage.setItem(STORAGE_KEY, JSON.stringify(items)); }
function keyOf(x) { return `${x.type}|${String(x.value).trim().toLowerCase()}`; }
function rebuildInventory() {
  const combined=[...(window.INTELOPS_SEED||[]),...getCustomIOCs()];
  const unique=new Map();
  combined.forEach(x=>{ if(x && TYPES.includes(x.type) && String(x.value||'').trim() && !unique.has(keyOf(x))) unique.set(keyOf(x),x); });
  allIOCs=[...unique.values()].sort((a,b)=>a.type.localeCompare(b.type)||a.value.localeCompare(b.value));
  updateDashboard(); updateDatasetPanel(); filterRows();
}
function countType(type) { return allIOCs.filter(x=>x.type===type).length; }
function categoryCounts() { return [allIOCs.filter(x=>['IPv4','IPv6'].includes(x.type)).length,allIOCs.filter(x=>['Domain','URL'].includes(x.type)).length,allIOCs.filter(x=>['MD5','SHA1','SHA256'].includes(x.type)).length]; }
function renderCharts(){
  const palette=['#8b7cff','#6d8dff','#4da3ff','#58c6d8','#f6a45c','#e98bba','#48d6a0'];
  const counts=TYPES.map(countType), cats=categoryCounts();
  const total=allIOCs.length;
  const typeEl=document.getElementById('typeChart'), barsEl=document.getElementById('sourceChart'), catEl=document.getElementById('confidenceChart');
  function donut(el, labels, values, colors, centerLabel){
    if(!el)return;
    const sum=values.reduce((a,b)=>a+b,0);
    let cursor=0;const segments=values.map((v,i)=>{const start=cursor;cursor+=sum?100*v/sum:0;return `${colors[i]} ${start}% ${cursor}%`;});
    el.innerHTML=`<div class="donut-ring" style="background:${sum?`conic-gradient(${segments.join(',')})`:'conic-gradient(#293650 0% 100%)'}"><div class="donut-center"><strong>${sum.toLocaleString()}</strong><small>${escapeHTML(centerLabel)}</small></div></div><div class="offline-legend">${labels.map((label,i)=>`<span><i style="background:${colors[i]}"></i>${escapeHTML(label)} <b>${values[i].toLocaleString()}</b></span>`).join('')}</div>`;
  }
  donut(typeEl,TYPES,counts,palette,'Unique IOCs');
  if(barsEl){const max=Math.max(1,...counts);barsEl.innerHTML=TYPES.map((label,i)=>`<div class="bar-line"><span>${label}</span><div class="bar-track"><i style="width:${(counts[i]/max)*100}%;background:${palette[i]}"></i></div><b>${counts[i].toLocaleString()}</b></div>`).join('');}
  donut(catEl,['IP addresses','Domains / URLs','File hashes'],cats,['#8b7cff','#4da3ff','#48d6a0'],'Unique IOCs');
}
function makeRow(x,recent=false){
  const source=escapeHTML(x.source||'User added');
  const custom=x.custom?`<button class="btn btn-secondary btn-small delete-ioc" data-key="${escapeHTML(keyOf(x))}" title="Delete this manually added IOC">Delete</button>`:'<span class="muted">Bundled</span>';
  if(recent)return `<tr><td class="ioc-value">${escapeHTML(x.value)}</td><td><span class="type-tag">${escapeHTML(x.type)}</span></td><td>${source}</td><td>—</td><td>—</td><td>${x.custom?'User added':'CSV snapshot'}</td></tr>`;
  return `<tr><td class="ioc-value">${escapeHTML(x.value)}</td><td><span class="type-tag">${escapeHTML(x.type)}</span></td><td>${source}</td><td>—</td><td>—</td><td>${custom}</td></tr>`;
}
function renderRows(list){
  const body=document.getElementById('iocTable'), recent=document.getElementById('recentTable');
  if(body) body.innerHTML=list.map(x=>makeRow(x)).join('')||'<tr><td colspan="6" class="empty-cell">No indicators match your search or filter.</td></tr>';
  if(recent) recent.innerHTML=list.slice(0,8).map(x=>makeRow(x,true)).join('')||'<tr><td colspan="6" class="empty-cell">No indicators loaded.</td></tr>';
  const rc=document.getElementById('resultCount'); if(rc)rc.textContent=`Showing ${list.length.toLocaleString()} of ${allIOCs.length.toLocaleString()} unique indicators`;
  body?.querySelectorAll('.delete-ioc').forEach(btn=>btn.addEventListener('click',()=>deleteIOC(btn.dataset.key)));
}
function updateDashboard(){
  const total=allIOCs.length;
  document.getElementById('totalIocs').textContent=total.toLocaleString();
  document.getElementById('ipCount').textContent=(countType('IPv4')+countType('IPv6')).toLocaleString();
  document.getElementById('networkCount').textContent=(countType('Domain')+countType('URL')).toLocaleString();
  document.getElementById('hashCount').textContent=(countType('MD5')+countType('SHA1')+countType('SHA256')).toLocaleString();
  document.getElementById('datasetUniqueCount').textContent=total.toLocaleString();
  renderCharts();
  const notice=document.getElementById('dataNotice');
  if(notice)notice.textContent=`${total.toLocaleString()} unique indicators loaded: bundled snapshot + ${getCustomIOCs().length.toLocaleString()} manually saved records (duplicates excluded).`;
}
function updateDatasetPanel(){
  const custom=getCustomIOCs().length, seed=window.INTELOPS_SEED||[];
  document.getElementById('datasetLoadState').textContent='Ready';
  document.getElementById('datasetLoadDetail').textContent='Bundled data embedded; manual entries saved in this browser';
  const counts={domains:seed.filter(x=>x.type==='Domain'||x.type==='URL').length,ips:seed.filter(x=>x.type==='IPv4'||x.type==='IPv6').length,hashes:seed.filter(x=>['MD5','SHA1','SHA256'].includes(x.type)).length};
  const tbody=document.getElementById('datasetFileTable');
  if(tbody)tbody.innerHTML=datasetFiles.map(f=>`<tr><td>${f.file}</td><td>${f.purpose}</td><td>${counts[f.key].toLocaleString()}</td><td><span class="status-pill connected">Embedded</span></td></tr>`).join('')+`<tr><td><b>Manual entries</b></td><td>Saved in this browser</td><td>${custom.toLocaleString()}</td><td><span class="status-pill connected">Saved</span></td></tr><tr><td><b>Unique inventory</b></td><td>After duplicate removal</td><td>${allIOCs.length.toLocaleString()}</td><td><span class="status-pill connected">Ready</span></td></tr>`;
  [['domains',counts.domains],['ips',counts.ips],['hashes',counts.hashes]].forEach(([k,n])=>{const e=document.getElementById(k+'Count'),s=document.getElementById(k+'Status');if(e)e.textContent=n.toLocaleString();if(s){s.textContent='Embedded';s.className='status-pill connected';}});
  const ds=document.getElementById('datasetStatus');if(ds)ds.textContent=`Offline dataset ready. ${custom} manual record(s) saved locally in this browser.`;
}
function filterRows(){
  const q=document.getElementById('searchInput').value.trim().toLowerCase(),t=document.getElementById('typeFilter').value;
  visibleIOCs=allIOCs.filter(x=>(!q||`${x.value} ${x.type} ${x.source||''}`.toLowerCase().includes(q))&&(!t||x.type===t));renderRows(visibleIOCs);
}
function validIOC(type,value){
  const v=value.trim();
  if(!v)return 'Enter an IOC value.';
  if(type==='MD5'&& !/^[a-f0-9]{32}$/i.test(v))return 'MD5 must contain exactly 32 hexadecimal characters.';
  if(type==='SHA1'&& !/^[a-f0-9]{40}$/i.test(v))return 'SHA1 must contain exactly 40 hexadecimal characters.';
  if(type==='SHA256'&& !/^[a-f0-9]{64}$/i.test(v))return 'SHA256 must contain exactly 64 hexadecimal characters.';
  if(type==='IPv4'&&!/^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)$/.test(v))return 'Enter a valid IPv4 address.';
  if(type==='IPv6'){try{new URL(`http://[${v}]/`);}catch(_){return 'Enter a valid IPv6 address.';}}
  if(type==='Domain'&&!/^(?=.{1,253}$)(?!-)[a-z0-9-]+(\.[a-z0-9-]+)+\.?$/i.test(v))return 'Enter a valid domain name (for example, example.org).';
  if(type==='URL'){try{const u=new URL(v);if(!['http:','https:'].includes(u.protocol))throw 0;}catch(_){return 'Enter a complete http:// or https:// URL.';}}
  return '';
}
function addIOC(e){
  e.preventDefault();const type=document.getElementById('newType').value,value=document.getElementById('newValue').value.trim(),source=document.getElementById('newSource').value.trim()||'Manual entry';
  const error=validIOC(type,value), msg=document.getElementById('formMessage');
  if(error){msg.textContent=error;msg.className='form-message error';return;}
  const key=`${type}|${value.toLowerCase()}`;
  if(allIOCs.some(x=>keyOf(x)===key)){msg.textContent='This IOC already exists in the inventory. Duplicate not added.';msg.className='form-message error';return;}
  const custom=getCustomIOCs();custom.push({type,value,source,custom:true,addedAt:new Date().toISOString()});
  try{saveCustomIOCs(custom);}catch(_){msg.textContent='Browser storage is full or unavailable. Export your data and try again.';msg.className='form-message error';return;}
  document.getElementById('addIOCForm').reset();msg.textContent='IOC added successfully. Dashboard statistics and charts have been recalculated.';msg.className='form-message success';rebuildInventory();
}
function deleteIOC(key){const remaining=getCustomIOCs().filter(x=>keyOf(x)!==key);saveCustomIOCs(remaining);rebuildInventory();}
function exportCSV(){
  const rows=[['indicator','type','source','record_origin','added_at'],...visibleIOCs.map(x=>[x.value,x.type,x.source||'',x.custom?'Manual':'Bundled',x.addedAt||''])];
  const csv=rows.map(r=>r.map(v=>`"${String(v).replace(/"/g,'""')}"`).join(',')).join('\r\n');
  const blob=new Blob([csv],{type:'text/csv;charset=utf-8;'}),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download='intelops-ioc-inventory.csv';document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
['searchInput','typeFilter'].forEach(id=>document.getElementById(id).addEventListener(id==='searchInput'?'input':'change',filterRows));
['exportBtn','exportBtn2'].forEach(id=>document.getElementById(id).addEventListener('click',exportCSV));
document.getElementById('addIOCForm').addEventListener('submit',addIOC);
document.getElementById('reloadDatasetsBtn').addEventListener('click',rebuildInventory);
document.getElementById('refreshBtn').addEventListener('click',rebuildInventory);
const pages=[...document.querySelectorAll('.page')],links=[...document.querySelectorAll('.nav-link')];
function showPage(id){if(!pages.some(p=>p.id===id))id='overview';pages.forEach(p=>p.classList.toggle('active',p.id===id));links.forEach(a=>a.classList.toggle('active',a.dataset.page===id));document.getElementById('pageName').textContent=links.find(a=>a.dataset.page===id)?.textContent.trim()||'SOC Overview';document.getElementById('sidebar').classList.remove('open');if(location.hash!==`#${id}`)history.replaceState(null,'',`#${id}`);}
links.forEach(a=>a.addEventListener('click',e=>{e.preventDefault();showPage(a.dataset.page);}));
document.getElementById('menuBtn').addEventListener('click',()=>document.getElementById('sidebar').classList.toggle('open'));
window.addEventListener('hashchange',()=>showPage(location.hash.slice(1)||'overview'));
if(location.hash)showPage(location.hash.slice(1));
rebuildInventory();
