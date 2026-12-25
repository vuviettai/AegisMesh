package main

import "net/http"

// console is a minimal read-only operations page. The full Management
// Console is planned as a NocoBase plugin (ADR-010) on top of this API.
func (s *Server) console(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(consoleHTML))
}

const consoleHTML = `<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>AegisMesh</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{font:14px/1.45 system-ui,-apple-system,sans-serif;margin:0;background:#f6f7f9;color:#1d2330}
header{background:#14213d;color:#fff;padding:12px 20px;display:flex;gap:16px;align-items:center}
header b{font-size:16px} main{padding:16px 20px;display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(420px,1fr))}
section{background:#fff;border:1px solid #e3e6eb;border-radius:8px;padding:12px 14px;overflow:auto;max-height:420px}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:#5b6577;margin:0 0 8px}
table{border-collapse:collapse;width:100%;font-size:12.5px} td,th{text-align:left;padding:4px 6px;border-bottom:1px solid #eef0f3;vertical-align:top}
.kpi{display:flex;gap:10px;flex-wrap:wrap}.kpi div{background:#f0f3f8;border-radius:6px;padding:8px 10px;min-width:90px}.kpi b{display:block;font-size:18px}
.sev-critical{color:#b00020;font-weight:600}.sev-high{color:#c2410c;font-weight:600}.sev-medium{color:#a16207}
code{font-size:12px;background:#f0f3f8;padding:1px 4px;border-radius:3px}
</style></head><body>
<header><b>AegisMesh</b><span id="pv"></span><span style="flex:1"></span><button onclick="setTok()">Token</button></header>
<main>
<section><h2>Luồng quyết định (60 phút)</h2><div class="kpi" id="funnel"></div></section>
<section><h2>Gateways</h2><table id="gw"></table></section>
<section><h2>Sự cố</h2><table id="inc"></table></section>
<section><h2>Quyết định thực thể đang hiệu lực</h2><table id="dec"></table></section>
<section><h2>Deception</h2><div id="dcp"></div></section>
<section><h2>Audit</h2><table id="aud"></table></section>
</main>
<script>
const tok=()=>localStorage.getItem('aegis_token')||'';
function setTok(){const t=prompt('Admin token',tok());if(t!==null){localStorage.setItem('aegis_token',t);load()}}
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
async function j(p){const r=await fetch(p,{headers:{Authorization:'Bearer '+tok()}});if(!r.ok)throw new Error(r.status);return r.json()}
function rows(id,head,items,f){document.getElementById(id).innerHTML='<tr>'+head.map(h=>'<th>'+h+'</th>').join('')+'</tr>'+items.map(x=>'<tr>'+f(x).map(c=>'<td>'+c+'</td>').join('')+'</tr>').join('')}
async function load(){try{
 const f=await j('/api/v1/stats/funnel?minutes=60');
 document.getElementById('funnel').innerHTML=Object.entries(f.decision).map(([k,v])=>'<div>'+esc(k)+'<b>'+v+'</b></div>').join('')+
  Object.entries(f.intended).filter(([k])=>k!=='ALLOW').map(([k,v])=>'<div>dự kiến '+esc(k)+'<b>'+v+'</b></div>').join('');
 const p=await j('/api/v1/policies');document.getElementById('pv').textContent='snapshot '+(p.current_snapshot||'-');
 rows('gw',['ID','Adapter','Policy','Feed','Trạng thái'],(await j('/api/v1/gateways')).items||[],g=>[esc(g.id),esc(g.adapter_type),esc(g.policy_version),esc(g.feed_version),esc(g.status)]);
 rows('inc',['#','Mức','Lớp','Tiêu đề','Tín hiệu','Sự kiện'],(await j('/api/v1/incidents')).items||[],i=>[i.id,'<span class="sev-'+esc(i.severity)+'">'+esc(i.severity)+'</span>',esc(i.adversary_class),esc(i.title),(i.signals||[]).map(s=>'<code>'+esc(s)+'</code>').join(' '),i.event_count]);
 rows('dec',['Thực thể','Hành động','Nguồn','Lý do','Hết hạn'],(await j('/api/v1/entity-decisions')).items||[],d=>[esc(d.entity_key),esc(d.action),esc(d.source),esc(d.reason_code),esc(d.expires_at)]);
 const d=await j('/api/v1/deception/assets');document.getElementById('dcp').innerHTML=(d.honeytokens||[]).map(h=>'<div><code>'+esc(h.id)+'</code> '+esc(h.path)+' <small>('+esc(h.kind)+')</small></div>').join('')+'<div>labyrinth: <code>'+esc(d.labyrinth_prefix)+'</code></div>';
 rows('aud',['Lúc','Ai','Hành động','Đối tượng'],(await j('/api/v1/audit')).items||[],a=>[esc(a.ts.slice(0,19)),esc(a.actor),esc(a.action),esc(a.target)]);
}catch(e){document.getElementById('pv').textContent='cần token quản trị ('+e.message+')'}}
load();setInterval(load,5000);
</script></body></html>`
