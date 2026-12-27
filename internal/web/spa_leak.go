package web

// leakPageHTML is the leak test a LAN device opens in its own browser
// (https://<box>:8443/leaktest, leakdevapi.go, docs/leak-schutz.md).
const leakPageHTML = `<!DOCTYPE html>
<html><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MPVPN Leak-Test</title>
<style>` + themeCSS + `
.box{max-width:620px;margin:5vh auto;padding:1.5rem}
h1{color:var(--accent);font-size:1.5rem;margin-bottom:.4rem}
p{margin:.4rem 0}.muted{color:var(--muted)}.small{font-size:.85rem}
.btn{padding:.75rem 1.2rem;border:0;border-radius:8px;background:var(--accent);color:#0f172a;font-weight:600;font-size:1rem;cursor:pointer;margin:1rem 0}.btn:disabled{opacity:.5}
.r{background:var(--card);border:1px solid var(--border);border-left:5px solid var(--border);border-radius:10px;padding:.8rem 1rem;margin:.7rem 0}
.r h2{font-size:1.05rem;display:flex;justify-content:space-between;gap:1rem}
.r.ok{border-left-color:var(--green)}.r.ok .s{color:var(--green)}
.r.bad{border-left-color:var(--red)}.r.bad .s{color:#f87171}
.r.warn{border-left-color:#fbbf24}.r.warn .s{color:#fbbf24}
code{word-break:break-all}
</style></head><body>
<div id="bar"></div>
<div class="box">
<h1 id="h"></h1><p id="intro"></p>
<button class="btn" id="run" type="button"></button>
<div id="out" aria-live="polite"></div>
<p class="muted small" id="note"></p>
</div>
<script>` + langJS + `
const I18N={
de:{h:'Leak-Test für dieses Gerät',intro:'Prüft, ob dieses Gerät an MPVPN vorbei ins Internet kommt. Bitte auf jedem Gerät einzeln öffnen.',run:'Test starten',again:'Erneut testen',busy:'Teste … (bis zu 10 Sekunden)',
 note:'Der Test fragt über WebRTC die STUN-Server von Google und Cloudflare und versucht, je eine IPv6-Adresse der beiden zu erreichen. Er gilt nur für diesen Browser: Andere Browser und Apps können sich anders verhalten.',
 ok:'kein Leak',leak:'Leak',partial:'teilweise',unknown:'unklar',none:'kein Leak',err:'Test fehlgeschlagen: ',expired:'Test abgelaufen – bitte erneut starten.',
 v6ok:'Keine IPv6-Adresse im Internet war erreichbar.',v6leak:'Dieses Gerät geht über IPv6 direkt ins Internet, an MPVPN vorbei. Abhilfe: IPv6 im Router ausschalten oder das Gerät in ein VLAN hinter MPVPN legen.',
 v6router:'Achtung: Ein Router in diesem Netz verteilt IPv6. Schalte es dort aus, sonst können andere Geräte oder Apps daran vorbeigehen.',
 dnsok:'DNS-Anfragen laufen über MPVPN.',dnsvia:'DNS-Anfragen kommen bei MPVPN an, aber über {ip} statt direkt.',
 dnsleak:'DNS-Anfragen dieses Geräts kommen nicht bei MPVPN an. Entweder steht am Gerät ein anderer DNS-Server (oft der Router) oder der Browser benutzt eigenes „sicheres DNS“. Abhilfe: DNS-Server auf die IP der MPVPN-Box stellen, eigenes DNS im Browser ausschalten.',
 dnspartial:'Nur ein Teil der DNS-Anfragen kam bei MPVPN an. Wahrscheinlich ist am Gerät ein zweiter DNS-Server eingetragen – entferne ihn.',
 rtcok:'Webseiten sehen über WebRTC nur die Adresse des VPN-Ausgangs: ',rtcnone:'WebRTC gibt keine öffentliche Adresse preis (abgeschaltet oder blockiert).',
 rtcleak:'Webseiten sehen über WebRTC deine echte Adresse: ',rtcwhy:'Ursachen: Das Gerät benutzt MPVPN nicht als Gateway, oder eine Regel schickt den STUN-Server auf „direct“ (z. B. **.google.com).',
 rtcunknown:'MPVPN konnte die eigene Internet-Adresse nicht ermitteln. Prüfe selbst, ob das die Adresse deines Anschlusses ist: ',
 rtclocal:'Der Browser verrät Webseiten außerdem die lokale Adresse {ip}. Das kann nur der Browser verhindern; deinen Anschluss verrät sie nicht.'},
en:{h:'Leak test for this device',intro:'Checks whether this device reaches the internet past MPVPN. Open it on every device.',run:'Run test',again:'Test again',busy:'Testing … (up to 10 seconds)',
 note:'The test asks the STUN servers of Google and Cloudflare through WebRTC and tries to reach one IPv6 address of each. It covers this browser only: other browsers and apps may behave differently.',
 ok:'no leak',leak:'leak',partial:'partly',unknown:'unclear',none:'no leak',err:'Test failed: ',expired:'Test expired – please start it again.',
 v6ok:'No IPv6 address in the internet was reachable.',v6leak:'This device reaches the internet directly over IPv6, past MPVPN. Fix: switch IPv6 off in the router or put the device into a VLAN behind MPVPN.',
 v6router:'Note: a router in this network hands out IPv6. Switch it off there, or other devices and apps can go past MPVPN.',
 dnsok:'DNS queries go through MPVPN.',dnsvia:'DNS queries reach MPVPN, but through {ip} instead of directly.',
 dnsleak:'DNS queries of this device do not reach MPVPN. Either the device has another DNS server (often the router) or the browser uses its own "secure DNS". Fix: set the DNS server to the address of the MPVPN box, switch the browser\'s own DNS off.',
 dnspartial:'Only some of the DNS queries reached MPVPN. The device probably has a second DNS server – remove it.',
 rtcok:'Through WebRTC, websites only see the address of the VPN exit: ',rtcnone:'WebRTC gives away no public address (switched off or blocked).',
 rtcleak:'Through WebRTC, websites see your real address: ',rtcwhy:'Causes: the device does not use MPVPN as its gateway, or a rule sends the STUN server to "direct" (e.g. **.google.com).',
 rtcunknown:'MPVPN could not determine its own internet address. Check yourself whether this is the address of your line: ',
 rtclocal:'The browser also tells websites the local address {ip}. Only the browser can prevent that; it does not reveal your line.'}};
const $=i=>document.getElementById(i);
document.documentElement.lang=lang();$('bar').innerHTML=langBar(true);
for(const k of ['h','intro','run','note'])$(k).textContent=t(k);
const wait=(p,ms)=>Promise.race([p,new Promise(r=>setTimeout(r,ms))]);
async function post(p,b){const r=await fetch(p,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});
  if(r.status===409)throw new Error(t('expired'));if(!r.ok)throw new Error('HTTP '+r.status);return r.json()}
// true as soon as one of the addresses answers
function reach(urls){return wait(Promise.any(urls.map(u=>fetch(u,{mode:'no-cors',cache:'no-store'}))).then(()=>true,()=>false),5000).then(x=>!!x)}
// The names do not exist; only the lookup counts.
function lookups(names){return wait(Promise.allSettled(names.map(n=>fetch('https://'+n+'/',{mode:'no-cors',cache:'no-store'}))),6000)}
async function candidates(stun){
  const PC=window.RTCPeerConnection||window.webkitRTCPeerConnection;if(!PC)return null;
  const got=new Set();let pc;
  try{pc=new PC({iceServers:stun.map(u=>({urls:u}))})}catch(e){return null}
  try{await wait(new Promise((res,rej)=>{
      pc.onicecandidate=e=>{if(!e.candidate){res();return}
        const f=(e.candidate.candidate||'').split(' ');if(f[4])got.add(f[4]);const i=f.indexOf('raddr');if(i>0&&f[i+1])got.add(f[i+1])};
      pc.createDataChannel('x');pc.createOffer().then(o=>pc.setLocalDescription(o)).catch(rej)}),7000)}
  catch(e){return null}finally{pc.close()}
  return [...got].slice(0,64)}
function card(title,state,lines){const d=document.createElement('div');d.className='r '+({ok:'ok',none:'ok',leak:'bad'}[state]||'warn');
  const h=document.createElement('h2'),a=document.createElement('span'),s=document.createElement('span');a.textContent=title;s.className='s';s.textContent=t(state);h.append(a,s);d.append(h);
  for(const l of lines){const p=document.createElement('p');p.textContent=l;d.append(p)}$('out').append(d)}
async function run(){
  const b=$('run'),o=$('out');b.disabled=true;o.textContent=t('busy');
  try{
    const s=await post('/api/leaktest/device');
    const [v6,,addrs]=await Promise.all([reach(s.ipv6),lookups(s.dns),candidates(s.stun)]);
    const d=await post('/api/leaktest/device/result',{token:s.token,ipv6:v6,webrtc:!!addrs,addrs:addrs||[]});
    o.textContent='';
    card('IPv6',d.ipv6==='ok'&&d.router?'partial':d.ipv6,[t(d.ipv6==='ok'?'v6ok':'v6leak')].concat(d.ipv6==='ok'&&d.router?[t('v6router')]:[]));
    card('DNS',d.dns,[d.dns==='ok'&&d.dns_via?t('dnsvia').replace('{ip}',d.dns_via):t('dns'+d.dns)]);
    const pub=(d.public||[]).join(', '),l=[t('rtc'+d.webrtc)+(d.webrtc==='none'?'':pub)];
    if(d.webrtc==='leak')l.push(t('rtcwhy'));if(d.local)l.push(t('rtclocal').replace('{ip}',d.local.join(', ')));
    card('WebRTC',d.webrtc,l);
  }catch(e){o.textContent=t('err')+(e&&e.message||e)}
  b.disabled=false;b.textContent=t('again')}
$('run').addEventListener('click',run);
</script></body></html>`

// leakJS is the lower half of the Leak-Test page: routers that hand out IPv6
// and the results of the devices.
const leakJS = `
Object.assign(I18N.de,{lkTitle:'IPv6 am Tunnel vorbei',lkHint:'MPVPN tunnelt nur IPv4. Verteilt dein Router IPv6, gehen Geräte im selben Netz damit direkt ins Internet, ohne dass MPVPN es verhindern kann. MPVPN hört deshalb mit und warnt.',
 lkNone:'Kein Router verteilt zurzeit IPv6 (soweit gesehen).',lkAsk:'Jetzt prüfen',lkAsking:'Frage die Router …',lkNet:'Netz',lkRouter:'Router',lkWhat:'verteilt',lkInet:'Internet über IPv6',lkDNS:'DNS-Server',lkHide:'Warnung ausblenden',lkShow:'wieder warnen',lkHidden:'ausgeblendet',
 lkFix:'Abhilfe: IPv6 im Router ausschalten (FRITZ!Box: Internet → Zugangsdaten → IPv6, und Heimnetz → Netzwerk → Netzwerkeinstellungen → IPv6-Einstellungen) oder die Geräte in ein VLAN hinter MPVPN legen.',
 lkDevTitle:'Leak-Test pro Gerät',lkDevHint:'Öffne diese Adresse auf dem Gerät, das du prüfen willst (ohne Anmeldung, im Browser). Geprüft werden IPv6, DNS und WebRTC.',lkDev:'Gerät',lkAt:'Zeit',lkNoDev:'Noch kein Gerät getestet.',lkOpen:'Dieses Gerät testen',
 lk_ok:'dicht',lk_none:'dicht',lk_leak:'Leak',lk_partial:'teilweise',lk_unknown:'unklar',lkBanner:'Ein Router im Netz verteilt IPv6 – Geräte können damit an MPVPN vorbeigehen. Details'});
Object.assign(I18N.en,{lkTitle:'IPv6 past the tunnel',lkHint:'MPVPN tunnels IPv4 only. If your router hands out IPv6, devices in the same network use it to reach the internet directly and MPVPN cannot stop them. So MPVPN listens and warns.',
 lkNone:'No router hands out IPv6 right now (as far as seen).',lkAsk:'Check now',lkAsking:'Asking the routers …',lkNet:'Network',lkRouter:'Router',lkWhat:'hands out',lkInet:'IPv6 internet',lkDNS:'DNS server',lkHide:'Hide warning',lkShow:'warn again',lkHidden:'hidden',
 lkFix:'Fix: switch IPv6 off in the router or put the devices into a VLAN behind MPVPN.',
 lkDevTitle:'Leak test per device',lkDevHint:'Open this address on the device you want to check (no login, in its browser). It checks IPv6, DNS and WebRTC.',lkDev:'Device',lkAt:'Time',lkNoDev:'No device tested yet.',lkOpen:'Test this device',
 lk_ok:'tight',lk_none:'tight',lk_leak:'leak',lk_partial:'partly',lk_unknown:'unclear',lkBanner:'A router in the network hands out IPv6 – devices can go past MPVPN with it. Details'});
function lkBanner(n){return n?'<div class="em-banner" id="lk-banner" style="background:#7c4a03;cursor:pointer" onclick="showTab(\'leak\')">⚠ '+esc(t('lkBanner'))+'</div>':''}
function lkBadge(s){return '<span class="badge '+({ok:'ok',none:'ok',leak:'bad'}[s]||'warn')+'">'+esc(t('lk_'+s))+'</span>'}
function lkHTML(d){
  let h='<div class="card" id="lk-v6"><h3>'+t('lkTitle')+'</h3><p class="hint">'+t('lkHint')+'</p>';
  const rs=d.routers||[];
  if(d.error)h+='<p class="err small">'+esc(d.error)+'</p>';
  else if(!rs.length)h+='<p><span class="badge ok">OK</span> '+t('lkNone')+'</p>';
  if(rs.length){h+='<div class="table-wrap"><table class="lt-tbl"><thead><tr><th>'+t('lkNet')+'</th><th>'+t('lkRouter')+'</th><th>'+t('lkWhat')+'</th><th></th></tr></thead><tbody>';
    for(const r of rs)h+='<tr><td>'+esc(r.network)+' <span class="muted small">'+esc(r.iface)+'</span></td><td><code>'+esc(r.mac)+'</code></td><td>'+(r.internet?'<span class="badge bad">'+t('lkInet')+'</span> ':'')+(r.dns?'<span class="badge warn">'+t('lkDNS')+'</span>':'')+(r.prefixes?' <span class="muted small">'+esc(r.prefixes.join(', '))+'</span>':'')+
      '</td><td>'+(r.ignored?'<span class="muted small">'+t('lkHidden')+'</span> ':'')+'<button type="button" class="btn-sm btn-ghost lk-ign" data-mac="'+esc(r.mac)+'" data-ign="'+(r.ignored?'':'1')+'">'+t(r.ignored?'lkShow':'lkHide')+'</button></td></tr>';
    h+='</tbody></table></div><p class="hint">'+t('lkFix')+'</p>'}
  h+='<div class="form-actions start"><button type="button" class="btn-sm" id="lk-ask">'+t('lkAsk')+'</button> <span id="lk-msg" class="small"></span></div></div>';
  const u=location.origin+'/leaktest';
  h+='<div class="card" id="lk-devs"><h3>'+t('lkDevTitle')+'</h3><p class="hint">'+t('lkDevHint')+'</p><p><code>'+esc(u)+'</code> · <a href="/leaktest" target="_blank" rel="noopener">'+t('lkOpen')+'</a></p>';
  const ds=d.devices||[];if(!ds.length)return h+'<p class="muted">'+t('lkNoDev')+'</p></div>';
  h+='<div class="table-wrap"><table class="lt-tbl"><thead><tr><th>'+t('lkDev')+'</th><th>IPv6</th><th>DNS</th><th>WebRTC</th><th>'+t('lkAt')+'</th></tr></thead><tbody>';
  for(const x of ds)h+='<tr><td>'+(x.host?esc(x.host)+' ':'')+'<code>'+esc(x.ip)+'</code></td><td>'+lkBadge(x.ipv6)+'</td><td>'+lkBadge(x.dns)+'</td><td>'+lkBadge(x.webrtc)+(x.webrtc==='leak'&&x.public?' <code>'+esc(x.public.join(', '))+'</code>':'')+'</td><td>'+esc(new Date(x.at).toLocaleString())+'</td></tr>';
  return h+'</tbody></table></div></div>'}
function lkShow(d){const el=document.getElementById('lk-body');if(!el)return;
  if(!d||!d.available){el.innerHTML='';return}
  el.innerHTML=lkHTML(d);
  document.getElementById('lk-ask').onclick=async e=>{e.target.disabled=true;document.getElementById('lk-msg').textContent=t('lkAsking');lkDone(await send('POST','/api/leaktest/ipv6',{}))};
  el.querySelectorAll('.lk-ign').forEach(b=>b.onclick=async()=>lkDone(await send('PUT','/api/leaktest/ipv6',{mac:b.dataset.mac,ignore:!!b.dataset.ign})))}
function lkDone(r){if(r.ok){lkShow(r.data);return}const a=document.getElementById('lk-ask'),m=document.getElementById('lk-msg');if(a)a.disabled=false;if(m){m.className='err small';m.textContent=r.error}}
async function lkLoad(){lkShow(await api('/api/leaktest/lan'))}
`
