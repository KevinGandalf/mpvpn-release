package web

// Proxy page of the admin UI (proxyapi.go, docs/proxy.md). Plain strings
// spliced into spaHTML (no template literals: Go raw string).

const proxyJS = `
Object.assign(I18N.de,{pxTab:'Proxy',pxHint:'Eigener Web-Proxy für die Geräte in deinen Netzen. HTTP wird weitergeleitet und auf Wunsch im Arbeitsspeicher zwischengespeichert. HTTPS läuft als Tunnel durch und wird nie entschlüsselt. Regeln, Split DNS und die Uplinks je Gerät und VLAN gelten auch hier.',
 pxOn:'Web-Proxy',pxRun:'läuft',pxErr:'Fehler',pxSet:'Einstellungen',pxPort:'Port',pxCache:'Zwischenspeicher in MB (0 = aus)',pxPorts:'Erlaubte Zielports',pxNets:'Netze, die den Proxy benutzen dürfen',pxDhcp:'Per DHCP verteilen (WPAD)',
 pxDhcpHint:'MPVPN gibt die Adresse der Proxy-Einstellungen über seine DHCP-Server mit (Option 252). Geräte übernehmen sie nur, wenn dort die automatische Proxy-Suche an ist. Android unterstützt diesen Weg nicht: Dort die PAC-Adresse oder den Proxy im WLAN eintragen. Schaltest du den Proxy aus, versuchen Geräte ihn eventuell weiter, bis sie sich neu mit dem Netz verbinden.',
 pxNoLog:'No-Log-Modus ist an: kein Zwischenspeicher und keine Zahlen je Gerät.',pxNone:'Mindestens ein Netz auswählen.',pxNetsT:'Adressen',pxNet:'Netz',pxAddr:'Proxy',pxPac:'Automatische Einrichtung (PAC)',pxAnn:'wird verteilt',pxNoDhcp:'DHCP-Server von MPVPN ist hier aus',pxNotServed:'nicht freigegeben',
 pxStats:'Seit dem Start',pxReq:'Anfragen',pxTun:'davon Tunnel (HTTPS)',pxAct:'gerade aktiv',pxRef:'abgelehnt',pxBytes:'geliefert',pxHits:'aus dem Zwischenspeicher',pxUsed:'Zwischenspeicher belegt',pxClear:'Zwischenspeicher leeren',pxCleared:'Geleert.',pxDev:'Geräte',pxName:'Name',pxSeen:'zuletzt',pxNoDev:'Noch kein Gerät hat den Proxy benutzt.'});
Object.assign(I18N.en,{pxTab:'Proxy',pxHint:'Built-in web proxy for the devices in your networks. HTTP is forwarded and, if you like, cached in RAM. HTTPS passes through as a tunnel and is never decrypted. Rules, Split DNS and the uplinks per device and VLAN apply here as well.',
 pxOn:'Web proxy',pxRun:'running',pxErr:'error',pxSet:'Settings',pxPort:'Port',pxCache:'Cache in MB (0 = off)',pxPorts:'Allowed destination ports',pxNets:'Networks that may use the proxy',pxDhcp:'Distribute by DHCP (WPAD)',
 pxDhcpHint:'MPVPN hands out the address of the proxy settings through its DHCP servers (option 252). Devices use it only when automatic proxy detection is switched on there. Android does not support this: enter the PAC address or the proxy in its Wi-Fi settings. After switching the proxy off, devices may keep trying it until they reconnect to the network.',
 pxNoLog:'No-log mode is on: no cache and no numbers per device.',pxNone:'Select at least one network.',pxNetsT:'Addresses',pxNet:'Network',pxAddr:'Proxy',pxPac:'Automatic setup (PAC)',pxAnn:'distributed',pxNoDhcp:'the DHCP server of MPVPN is off here',pxNotServed:'not allowed',
 pxStats:'Since the start',pxReq:'Requests',pxTun:'of these tunnels (HTTPS)',pxAct:'active now',pxRef:'refused',pxBytes:'delivered',pxHits:'from the cache',pxUsed:'Cache in use',pxClear:'Empty cache',pxCleared:'Emptied.',pxDev:'Devices',pxName:'Name',pxSeen:'last seen',pxNoDev:'No device has used the proxy yet.'});
ERR_DE.push([/^proxy_port: .*$/,'Port: 1 bis 65535.'],[/^proxy_cache_mb: .*$/,'Zwischenspeicher: 0 (aus) bis 4096 MB.'],[/^proxy_ports: .*$/,'Zielports: Ports und Bereiche wie 80,443,1024-65535.'],
 [/^proxy: cannot listen on port (\d+): .*$/,'Port $1 ist schon belegt oder nicht nutzbar. Bitte einen anderen wählen.'],[/^the proxy is not available$/,'Der Proxy ist nicht verfügbar.']);
document.getElementById('nav-proxy').textContent=t('pxTab');
let pxTimer=0;
async function renderProxy(el){
  const r=await send('GET','/api/proxy');let h='<h2>'+t('pxTab')+'</h2><p class="hint">'+t('pxHint')+'</p>';
  if(!r.ok){el.innerHTML=h+'<p class="err">'+esc(trErr(r.error))+'</p>';return}
  const d=r.data,s=d.settings,nets=d.networks||[],ids=[];
  h+='<div class="card"><div class="map-head"><label class="switch" title="'+t('pxOn')+'"><input type="checkbox" id="px-on"'+(s.proxy==='yes'?' checked':'')+' onchange="pxToggle(this.checked)"><span></span></label><h3 class="nomono">'+t('pxOn')+'</h3><span id="px-state"></span></div><span id="px-msg" role="status"></span><div id="px-err"></div></div>';
  h+='<div class="card"><h3 class="nomono">'+t('pxSet')+'</h3><form class="form-grid" onsubmit="return pxSave(event)">';
  h+='<label>'+t('pxPort')+'<input id="px-port" type="number" min="1" max="65535" value="'+esc(s.proxy_port)+'"></label>';
  h+='<label>'+t('pxCache')+'<input id="px-cache" type="number" min="0" max="4096" value="'+esc(s.proxy_cache_mb)+'"></label>';
  h+='<label>'+t('pxPorts')+'<input id="px-ports" value="'+esc(s.proxy_ports)+'" spellcheck="false"></label>';
  h+='<div class="full"><div class="muted small">'+t('pxNets')+'</div><div class="vl-ups">';
  for(const n of nets){if(ids.includes(n.id))continue;ids.push(n.id);h+='<label class="vl-chip"><input type="checkbox" class="px-net" value="'+esc(n.id)+'"'+(n.serve?' checked':'')+'>'+esc(n.id==='lan'?'LAN':n.name)+'</label>'}
  h+='</div></div><div class="full"><label class="vl-chip"><input type="checkbox" id="px-dhcp"'+(s.proxy_dhcp==='yes'?' checked':'')+'>'+t('pxDhcp')+'</label><p class="hint" style="margin-top:.5rem">'+t('pxDhcpHint')+'</p></div>';
  h+='<div class="form-actions start full"><button class="btn" type="submit">'+t('save')+'</button><span id="px-save" role="status"></span></div></form></div>';
  h+='<div class="card"><h3 class="nomono">'+t('pxNetsT')+'</h3><div class="table-wrap" id="px-nets"></div></div>';
  h+='<div class="card"><h3 class="nomono">'+t('pxStats')+' <span class="live">● '+t('live')+'</span></h3><div id="px-stats"></div><div class="form-actions start"><button type="button" class="btn-sm btn-ghost" onclick="pxClear()">'+t('pxClear')+'</button><span id="px-cmsg" role="status"></span></div></div>';
  h+='<div class="card"><h3 class="nomono">'+t('pxDev')+'</h3><div class="table-wrap" id="px-dev"></div></div>';
  el.innerHTML=h;pxShow(d);
  clearInterval(pxTimer);pxTimer=setInterval(async()=>{if(currentTab!=='proxy'){clearInterval(pxTimer);return}const x=await send('GET','/api/proxy');if(x.ok&&currentTab==='proxy')pxShow(x.data)},5000);
}
function pxShow(d){const st=d.status,g=i=>document.getElementById(i);if(!g('px-state'))return;
  g('px-state').innerHTML='<span class="badge '+(st.running?'ok':(st.error?'bad':''))+'">'+(st.running?t('pxRun'):(st.error?t('pxErr'):t('off')))+'</span>';
  g('px-err').innerHTML=(st.error?'<p class="err">'+esc(trErr(st.error))+'</p>':'')+(st.no_log?'<p class="hint">'+t('pxNoLog')+'</p>':'');
  let h='<table><thead><tr><th>'+t('pxNet')+'</th><th>'+t('pxAddr')+'</th><th>'+t('pxPac')+'</th><th>DHCP</th></tr></thead><tbody>';
  for(const n of d.networks||[])h+='<tr><td>'+esc(n.name)+'</td>'+(n.serve?'<td><code>'+esc(n.proxy)+'</code></td><td><code>'+esc(n.pac)+'</code></td><td>'+(n.dhcp==='announced'?'<span class="badge ok">'+t('pxAnn')+'</span>':(n.dhcp==='off'?'<span class="badge warn">'+t('pxNoDhcp')+'</span>':t('off')))+'</td>':'<td colspan="3" class="muted">'+t('pxNotServed')+'</td>')+'</tr>';
  g('px-nets').innerHTML=h+'</tbody></table>';
  const row=(k,v)=>'<tr><td>'+t(k)+'</td><td>'+v+'</td></tr>';
  g('px-stats').innerHTML='<table><tbody>'+row('pxReq',num(st.requests))+row('pxTun',num(st.tunnels))+row('pxAct',num(st.active))+row('pxRef',num(st.refused))+row('pxBytes',fmtB(num(st.bytes)))+row('pxHits',num(st.cache_hits)+' · '+fmtB(num(st.cache_bytes)))+row('pxUsed',fmtB(num(st.cache_size))+' / '+fmtB(num(st.cache_max)))+'</tbody></table>';
  const cs=st.clients||[];if(!cs.length){g('px-dev').innerHTML='<p class="muted">'+t(st.no_log?'pxNoLog':'pxNoDev')+'</p>';return}
  h='<table><thead><tr><th>IP</th><th>'+t('pxName')+'</th><th>'+t('pxNet')+'</th><th>'+t('pxReq')+'</th><th>'+t('pxRef')+'</th><th>'+t('pxAct')+'</th><th>'+t('pxSeen')+'</th></tr></thead><tbody>';
  for(const c of cs)h+='<tr><td><code>'+esc(c.ip)+'</code></td><td>'+esc((d.hosts||{})[c.ip]||'–')+'</td><td>'+(c.network==='lan'?'LAN':'VLAN '+esc(c.network))+'</td><td>'+num(c.requests)+'</td><td>'+num(c.refused)+'</td><td>'+num(c.active)+'</td><td class="nowrap">'+esc(fmt24(new Date(c.seen)))+'</td></tr>';
  g('px-dev').innerHTML=h+'</tbody></table>'}
async function pxToggle(on){const r=await send('PUT','/api/settings',{proxy:on?'yes':'no'});if(!r.ok){msg('px-msg',r.error);document.getElementById('px-on').checked=!on;return}setTimeout(()=>{if(currentTab==='proxy')renderProxy(document.getElementById('app'))},700)}
async function pxSave(e){e.preventDefault();const v=i=>document.getElementById(i).value.trim(),all=[...document.querySelectorAll('.px-net')],on=all.filter(x=>x.checked).map(x=>x.value);
  if(!on.length){msg('px-save',t('pxNone'));return false}
  const r=await send('PUT','/api/settings',{proxy_port:v('px-port'),proxy_cache_mb:v('px-cache'),proxy_ports:v('px-ports'),proxy_networks:on.length===all.length?'all':on.join(','),proxy_dhcp:document.getElementById('px-dhcp').checked?'yes':'no'});
  if(!r.ok){msg('px-save',r.error);return false}msg('px-save',t('saved'),true);setTimeout(async()=>{const x=await send('GET','/api/proxy');if(x.ok&&currentTab==='proxy')pxShow(x.data)},700);return false}
async function pxClear(){const r=await send('DELETE','/api/proxy/cache');msg('px-cmsg',r.ok?t('pxCleared'):r.error,r.ok)}
`
