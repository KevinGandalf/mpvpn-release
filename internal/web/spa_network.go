package web

// Netzwerk page of the admin UI: devices of the LAN and the VLANs as a map
// and a table, the client-discovery switches and the VLAN editor. Plain
// strings spliced into spaHTML (no template literals: Go raw string).

const netCSS = `
.nw-bar{display:flex;flex-wrap:wrap;gap:.6rem 1.2rem;align-items:center;margin-bottom:.8rem}
.nw-bar .sw{display:flex;gap:.4rem;align-items:center;font-size:.85rem}
.nw-bar input[type=search]{padding:.35rem .6rem;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);min-width:12rem}
.nw-you{font-size:.85rem;margin:.2rem 0 .8rem}
.nw-map{width:100%;overflow-x:auto}
.nw-map svg{display:block;width:100%;min-width:720px;height:auto}
.nw-map .core rect{fill:#0c2d3d;stroke:var(--accent);stroke-width:2}
.nw-map .net rect{fill:var(--card);stroke:var(--accent);stroke-width:1.5}
.nw-map .net.err rect{stroke:var(--red)}
.nw-map .net.iso rect{stroke-dasharray:5 3}
.nw-map .chip rect{fill:var(--bg);stroke:var(--border);stroke-width:1.2}
.nw-map .chip.on rect{stroke:var(--green)}
.nw-map .chip.off{opacity:.45}
.nw-map .chip.sel rect{stroke:var(--accent);stroke-width:2.5}
.nw-map .chip.me rect{fill:#0c2d3d}
.nw-map .chip{cursor:pointer}
.nw-map text{fill:var(--text);font-size:12px}
.nw-map .t1{font-size:13px;font-weight:600}
.nw-map .t2{fill:var(--muted);font-size:11px}
.nw-map .ic{font-size:17px}
.nw-map .hub circle{fill:var(--card);stroke:#f59e0b;stroke-width:2}.nw-map .hub.core circle{fill:#0c2d3d;stroke:var(--accent)}
.nw-map .star circle{fill:var(--bg);stroke:var(--border);stroke-width:1.5}.nw-map .star.on circle{stroke:var(--green)}.nw-map .star.off{opacity:.45}
.nw-map .star.sel circle{stroke:var(--accent);stroke-width:3}.nw-map .star.me circle{fill:#0c2d3d}.nw-map .star{cursor:pointer}
.nw-map .spoke{stroke:#f59e0b;stroke-opacity:.45;stroke-width:1.2}.nw-map .spoke.mp{stroke:var(--accent)}
.nw-map .wire.wan{stroke-dasharray:6 4}
.badge.warn{background:#3b2a0c;color:#fcd34d}
.nw-map .wire{fill:none;stroke:var(--border);stroke-width:1.5}
.nw-map .wire.adm{stroke:var(--accent)}
.nw-det{margin-top:.8rem}
.nw-tbl td,.nw-tbl th{font-size:.82rem;white-space:nowrap}
.nw-tbl td.wrap{white-space:normal}
.nw-dot{display:inline-block;width:.6rem;height:.6rem;border-radius:50%;background:var(--muted);margin-right:.3rem}
.nw-dot.on{background:var(--green)}
.nw-grp .sg-body{padding:0 1rem 1rem}.nw-grp>summary .live,.nw-grp>summary .nw-cnt{font-weight:400;margin-left:.4rem}
.vl-card{margin-top:1rem;padding:1.1rem 1.2rem;border:1px solid var(--border);border-radius:10px;background:var(--bg)}
.vl-card h3{margin-bottom:.6rem}
.form-grid.vl-form,.form-grid.vl-sub{max-width:none;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:.9rem 1.1rem}
.vl-sec{font-size:.78rem;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--muted);border-top:1px solid var(--border);padding-top:.8rem;margin-top:.3rem}
.vl-form>.vl-sec:first-child{border-top:none;padding-top:0;margin-top:0}
.vl-ups{display:flex;flex-wrap:wrap;gap:.45rem}
.vl-chip{display:inline-flex!important;flex-direction:row!important;align-items:center;gap:.4rem;padding:.35rem .7rem;border:1px solid var(--border);border-radius:999px;background:var(--card);color:var(--text)!important;cursor:pointer;font-size:.85rem}
.vl-chip input{width:auto!important;margin:0;accent-color:var(--accent)}
.vl-chip:has(input:checked){border-color:var(--accent);background:#0c2d3d}
.vl-flags{display:flex;flex-direction:column;gap:.5rem}
.vl-flags label.check,.vl-sec label.check{align-self:flex-start;flex-direction:row;align-items:center;gap:.5rem;padding:0;color:var(--text);font-size:.9rem;text-transform:none;letter-spacing:0;font-weight:400}
.vl-flags input,.vl-sec input{width:auto!important;accent-color:var(--accent)}
.vl-dh{margin-top:-.2rem}
.nw-new{border:1px solid #f59e0b;background:#2a1f08;border-radius:10px;padding:.7rem 1rem;margin:.2rem 0 .9rem}
.nw-new h4{margin:0 0 .4rem;color:#fcd34d}.nw-new ul{margin:.2rem 0 .5rem;padding-left:1.1rem}.nw-new li{margin:.25rem 0;font-size:.85rem}
.nw-map .chip.new rect,.nw-map .star.new circle{stroke:#f59e0b;stroke-width:2.2}
.nw-notify{display:flex;flex-wrap:wrap;gap:.5rem 1rem;align-items:center;margin:-.2rem 0 .8rem;font-size:.85rem}
.nw-notify input[type=url]{padding:.3rem .55rem;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);min-width:18rem}
.nw-upsel{padding:.25rem .45rem;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text)}
.nav-cnt{display:inline-block;min-width:1.1rem;padding:0 .3rem;margin-left:.35rem;border-radius:999px;background:#f59e0b;color:#111;font-size:.72rem;font-weight:700;text-align:center}.nav-cnt[hidden]{display:none}
.badge.adm{background:#0c2d3d;color:#7dd3fc}.badge.iso{background:#3b2a0c;color:#fcd34d}
`

const netJS = `
Object.assign(I18N.de,{nwTab:'Netzwerk',nwHint:'Alle Geräte im LAN und in den VLANs – erkannt über die Nachbartabelle, die DHCP-Leases, einen kurzen Scan und die Namen, die die Geräte selbst nennen (mDNS, NetBIOS). Alles bleibt im Arbeitsspeicher.',
 nwDevices:'Geräte',nwDisc:'Erkennung',nwScanSw:'Aktiver Scan',nwLog:'Verlauf',nwLogOff:'Verlauf aus: nur Geräte, die gerade da sind; nichts pro Gerät wird festgehalten.',nwNoLog:'No-Log-Modus ist an – der Verlauf bleibt aus.',nwDiscOff:'Die Erkennung ist aus. Es werden keine Geräte gesucht oder angezeigt.',
 nwScan:'Jetzt suchen',nwScanning:'suche …',nwClear:'Verlauf löschen',nwClearQ:'Verlauf löschen? Offline-Geräte, Zähler und Zeitstempel werden entfernt.',nwFilter:'Filter: Name, IP, MAC, Hersteller',nwViewMap:'Karte',nwViewTbl:'Tabelle',
 nwYou:'Du bist verbunden aus',nwOnline:'online',nwOffline:'offline',nwName:'Name',nwVendor:'Hersteller',nwKind:'Typ',nwNet:'Netz',nwSeen:'zuletzt gesehen',nwFirst:'zuerst gesehen',nwSrc:'Quellen',nwUplinks:'Uplinks (Verbindungen)',nwRandom:'zufällige MAC',nwServices:'Dienste',nwNone:'Noch keine Geräte gefunden.',nwLastScan:'Letzter Scan',nwAllUplinks:'alle Uplinks',nwCount:'{n} Geräte, {o} online',
 k_phone:'Smartphone/Tablet',k_computer:'Computer',k_tv:'TV/Streaming',k_speaker:'Lautsprecher',k_printer:'Drucker',k_nas:'NAS',k_iot:'Smart Home/IoT',k_console:'Konsole',k_network:'Netzwerkgerät',k_server:'Server',k_unknown:'unbekannt',
 s_neighbour:'Nachbartabelle',s_dhcp:'DHCP',s_traffic:'Verkehr',
 vlTitle:'VLANs',vlHint:'MPVPN legt die VLANs (802.1Q) selbst an und ist darin Gateway und DNS. Der Switch-Port zur MPVPN-Box muss die VLANs getaggt führen (Trunk); die Geräte-Ports sind untagged Mitglied ihres VLANs.',vlNone:'Noch keine VLANs.',vlAdd:'+ VLAN',vlEdit:'Bearbeiten',vlDelQ:'VLAN {id} löschen? Die Schnittstelle wird entfernt, die Geräte darin verlieren die Verbindung.',
 vlId:'VLAN-ID (1–4094)',vlName:'Name',vlParent:'Schnittstelle (Trunk)',vlAddr:'Adresse von MPVPN im VLAN',vlUps:'Uplinks dieses VLANs',vlUpsHint:'Nichts gewählt = alle Uplinks (wie das LAN). Regeln und Split DNS gelten im VLAN nur, wenn ihr Ziel unter diesen Uplinks ist.',
 vlFallback:'Ausweichen auf andere Uplinks, wenn alle eigenen ausfallen',vlAdmin:'Admin-VLAN: Webinterface erreichbar',vlIso:'Isolieren: nur Internet, kein LAN/andere VLANs',vlDHCP:'DHCP-Server im VLAN',vlStart:'Bereich von',vlEnd:'Bereich bis',vlLease:'Lease-Dauer',vlDNS:'DNS-Server (leer = MPVPN)',vlDomain:'Lokale Domain',
 vlSave:'VLAN speichern',vlSaved:'Gespeichert und angewendet.',vlIface:'Schnittstelle',vlState:'Zustand',vlUp:'aktiv',vlDown:'inaktiv',vlLeases:'Leases',vlAdminNote:'Sobald ein VLAN Admin-VLAN ist, antwortet das Webinterface nur noch dort (und über den Management-Tunnel). Die Änderung wird mit Rückfrage angewendet.',
 vlDefault:'Standard',nwViewGw:'Gateways',nwGwHint:'Welches Gerät nutzt MPVPN, welches den Router als Gateway',nwGwSum:'Online: {m} über MPVPN, {r} am VPN vorbei über den Router, {u} unbekannt.',gwRouter:'Router',gwOther:'anderer Gateway',gwUnknown:'unbekannt',gwIsRouter:'ist der Router',gwBy_traffic:'Verkehr durch die Tunnel',gwBy_ping:'Ping-Test',gwUnknownRow:'Gateway unbekannt (antwortet nicht auf Ping, kein Verkehr durch MPVPN):',vlNew:'Neues VLAN',vlSecBase:'Grunddaten',vlSecAccess:'Verhalten und Zugriff',ruleSrc:'Client (Quelle)',ruleSrcHint:'Adresse oder Netz der Clients, z. B. ein VLAN: 10.10.0.0/24 – leer = alle',nwNotify:'Neue Geräte melden',nwNotifyHint:'Meldet Geräte, deren MAC-Adresse nicht in der Liste der bekannten Geräte steht – hier, im Protokoll und auf Wunsch per Push (ntfy, Gotify, Webhook) durch die Tunnel. Beim Einschalten gelten alle Geräte, die gerade da sind, als bekannt.',nwNotifyNeedLog:'Braucht den Verlauf.',nwNotifyURL:'Push-URL (optional), z. B. https://ntfy.sh/mein-thema',nwNotifySave:'URL speichern',nwNotifySaved:'Gespeichert.',nwNewT:'Neue, unbekannte Geräte im Netz',nwKnownBtn:'bekannt',nwKnownAll:'Alle als bekannt markieren',nwUnknown:'neu/unbekannt',nwMarkKnown:'Als bekannt markieren',nwMarkUnknown:'Nicht mehr als bekannt führen',nwKnownCnt:'{n} bekannte Geräte',nwDevUp:'Uplink für dieses Gerät',nwDevUpAuto:'automatisch (Regeln, Split DNS, Balancer)',nwDevUpHint:'Legt eine Regel mit der Adresse des Geräts als Quelle an (Tab Regeln). Regeln für bestimmte Ziele gewinnen weiterhin, Split DNS nicht.',nwDevUpDyn:'Die Adresse ist nicht fest vergeben – ändert sie sich, gilt die Regel für das falsche Gerät. Lege im Tab DHCP eine feste Zuweisung an.',nwDevUpSaved:'Gespeichert und angewendet.',nwPinned:'Uplink fest',dashNewDev:'{n} neue, unbekannte Geräte im Netz – siehe Netzwerk.'});
Object.assign(I18N.en,{nwTab:'Network',nwHint:'Every device in the LAN and the VLANs – found through the neighbour table, the DHCP leases, a short scan and the names devices give themselves (mDNS, NetBIOS). Everything stays in RAM.',
 nwDevices:'Devices',nwDisc:'Discovery',nwScanSw:'Active scan',nwLog:'History',nwLogOff:'History off: only devices present right now; nothing is recorded per device.',nwNoLog:'No-log mode is on – the history stays off.',nwDiscOff:'Discovery is off. No devices are looked for or shown.',
 nwScan:'Search now',nwScanning:'searching …',nwClear:'Clear history',nwClearQ:'Clear the history? Offline devices, counters and timestamps are removed.',nwFilter:'Filter: name, IP, MAC, vendor',nwViewMap:'Map',nwViewTbl:'Table',
 nwYou:'You are connected from',nwOnline:'online',nwOffline:'offline',nwName:'Name',nwVendor:'Vendor',nwKind:'Type',nwNet:'Network',nwSeen:'last seen',nwFirst:'first seen',nwSrc:'Sources',nwUplinks:'Uplinks (connections)',nwRandom:'random MAC',nwServices:'Services',nwNone:'No devices found yet.',nwLastScan:'Last scan',nwAllUplinks:'all uplinks',nwCount:'{n} devices, {o} online',
 k_phone:'Phone/tablet',k_computer:'Computer',k_tv:'TV/streaming',k_speaker:'Speaker',k_printer:'Printer',k_nas:'NAS',k_iot:'Smart home/IoT',k_console:'Console',k_network:'Network device',k_server:'Server',k_unknown:'unknown',
 s_neighbour:'neighbour table',s_dhcp:'DHCP',s_traffic:'traffic',
 vlTitle:'VLANs',vlHint:'MPVPN creates the VLANs (802.1Q) itself and is gateway and DNS in them. The switch port to the MPVPN box must carry the VLANs tagged (trunk); device ports are untagged members of their VLAN.',vlNone:'No VLANs yet.',vlAdd:'+ VLAN',vlEdit:'Edit',vlDelQ:'Delete VLAN {id}? The interface is removed and its devices lose their connection.',
 vlId:'VLAN ID (1–4094)',vlName:'Name',vlParent:'Interface (trunk)',vlAddr:'MPVPN\'s address in the VLAN',vlUps:'Uplinks of this VLAN',vlUpsHint:'None selected = all uplinks (like the LAN). Rules and Split DNS apply in the VLAN only when their target is one of these uplinks.',
 vlFallback:'Fall back to other uplinks when all of its own are down',vlAdmin:'Admin VLAN: web interface reachable',vlIso:'Isolate: internet only, no LAN/other VLANs',vlDHCP:'DHCP server in the VLAN',vlStart:'Range from',vlEnd:'Range to',vlLease:'Lease time',vlDNS:'DNS servers (empty = MPVPN)',vlDomain:'Local domain',
 vlSave:'Save VLAN',vlSaved:'Saved and applied.',vlIface:'Interface',vlState:'State',vlUp:'up',vlDown:'down',vlLeases:'leases',vlAdminNote:'As soon as one VLAN is an admin VLAN, the web interface answers only there (and through the management tunnel). The change is applied with a confirmation.',
 vlDefault:'default',nwViewGw:'Gateways',nwGwHint:'Which device uses MPVPN, which the router as gateway',nwGwSum:'Online: {m} through MPVPN, {r} past the VPN through the router, {u} unknown.',gwRouter:'Router',gwOther:'other gateway',gwUnknown:'unknown',gwIsRouter:'is the router',gwBy_traffic:'traffic through the tunnels',gwBy_ping:'ping test',gwUnknownRow:'Gateway unknown (no ping answer, no traffic through MPVPN):',vlNew:'New VLAN',vlSecBase:'Basics',vlSecAccess:'Behaviour and access',ruleSrc:'Client (source)',ruleSrcHint:'Address or network of the clients, e.g. a VLAN: 10.10.0.0/24 – empty = all',nwNotify:'Report new devices',nwNotifyHint:'Reports devices whose MAC address is not in the list of known devices – here, in the log and, if you like, as a push message (ntfy, Gotify, webhook) through the tunnels. When switched on, every device present then counts as known.',nwNotifyNeedLog:'Needs the history.',nwNotifyURL:'Push URL (optional), e.g. https://ntfy.sh/my-topic',nwNotifySave:'Save URL',nwNotifySaved:'Saved.',nwNewT:'New, unknown devices in the network',nwKnownBtn:'known',nwKnownAll:'Mark all as known',nwUnknown:'new/unknown',nwMarkKnown:'Mark as known',nwMarkUnknown:'No longer known',nwKnownCnt:'{n} known devices',nwDevUp:'Uplink for this device',nwDevUpAuto:'automatic (rules, Split DNS, balancer)',nwDevUpHint:'Creates a rule with the device\'s address as source (Rules tab). Rules for specific destinations still win, Split DNS does not.',nwDevUpDyn:'The address is not reserved – if it changes, the rule applies to the wrong device. Add a static assignment in the DHCP tab.',nwDevUpSaved:'Saved and applied.',nwPinned:'uplink pinned',dashNewDev:'{n} new, unknown devices in the network – see Network.'});
ERR_DE.push([/^you are connected from (\S+), which is not in a VLAN.*$/,'Du bist von $1 aus verbunden – das liegt in keinem Admin-VLAN. Diese Änderung würde dich aussperren: markiere dein eigenes VLAN als Admin-VLAN oder verbinde dich zuerst aus einem Admin-VLAN.']);
ERR_DE.push([/^client discovery is switched off$/,'Die Geräteerkennung ist ausgeschaltet.']);
ERR_DE.push([/^device (\S+) is in VLAN (\d+), whose uplinks do not include "(.*)".*$/,'Gerät $1 liegt in VLAN $2, dessen Uplinks „$3“ nicht enthalten – nimm den Uplink zuerst in das VLAN auf.']);
ERR_DE.push([/^notify URL: .*$/,'Push-URL: http(s)://host/pfad angeben.']);
document.getElementById('nav-network').innerHTML=esc(t('nwTab'))+'<span class="nav-cnt" id="nav-nw-cnt" hidden></span>';
function nwNavCount(n){const e=document.getElementById('nav-nw-cnt');if(!e)return;e.hidden=!(n>0);e.textContent=n>0?String(n):''}
const NW={view:'map',sel:'',q:'',data:null,vl:null,edit:null,timer:null};
try{NW.view=localStorage.getItem('mpvpn.nw.view')||(window.innerWidth<700?'table':'map')}catch(e){NW.view=window.innerWidth<700?'table':'map'}
const KIND_IC={phone:'📱',computer:'💻',tv:'📺',speaker:'🔊',printer:'🖨',nas:'🗄',iot:'💡',console:'🎮',network:'📶',server:'🖥',unknown:'❔'};
function nwLabel(c){return c.hostname||c.vendor||c.ip}
function nwAgo(v){if(!v)return '';const d=new Date(v);if(isNaN(d))return '';const s=Math.max(0,(Date.now()-d)/1000);
  if(s<90)return lang()==='de'?'gerade eben':'just now';if(s<5400)return Math.round(s/60)+' min';if(s<172800)return Math.round(s/3600)+' h';return fmt24(d,false)}
async function renderNetwork(el){
  let h='<h2>'+t('nwTab')+'</h2><p class="hint">'+t('nwHint')+'</p>';
  const grp=(id,title,body,open)=>'<details class="set-group nw-grp" id="sg-'+id+'"'+(sgOpen(id,open)?' open':'')+' ontoggle="sgSave(this)"><summary>'+title+'</summary><div class="sg-body">'+body+'</div></details>';
  h+=grp('nwdev',t('nwDevices')+' <span class="live">● '+t('live')+'</span> <span class="muted small nw-cnt" id="nw-count"></span>','<div id="nw-top"></div><div id="nw-body" class="muted">…</div><div id="nw-det" class="nw-det"></div>',true);
  h+=grp('nwvlan',t('vlTitle')+' <span class="muted small nw-cnt" id="vl-count"></span>','<p class="hint">'+t('vlHint')+'</p><div id="vl-body" class="muted">…</div>',true);
  el.innerHTML=h;
  await Promise.all([nwLoad(true),vlLoad()]);
  clearInterval(NW.timer);NW.timer=setInterval(()=>{if(currentTab!=='network'){clearInterval(NW.timer);return}nwLoad(false)},10000);
}
async function nwLoad(top){const r=await send('GET','/api/network');const b=document.getElementById('nw-body');if(!b)return;
  if(!r.ok){b.innerHTML='<p class="err">'+esc(trErr(r.error))+'</p>';return}
  NW.data=r.data;nwNavCount(((r.data.status||{}).new||[]).length);if(top||!document.getElementById('nw-q'))nwTop();nwNew();nwDraw()}
function nwTop(){const d=NW.data,s=d.settings||{},o=(d.status&&d.status.options)||{};const el=document.getElementById('nw-top');if(!el)return;
  const sw=(k,lbl,on,dis)=>'<span class="sw"><label class="switch"><input type="checkbox" id="nw-'+k+'"'+(on?' checked':'')+(dis?' disabled':'')+' onchange="nwSet(\''+k+'\',this.checked)"><span></span></label>'+lbl+'</span>';
  let h='<div class="nw-bar">'+sw('clients_discovery',t('nwDisc'),s.clients_discovery==='yes')+sw('clients_scan',t('nwScanSw'),s.clients_scan==='yes',s.clients_discovery!=='yes')+sw('clients_log',t('nwLog'),s.clients_log==='yes'&&!s.no_log,s.clients_discovery!=='yes'||!!s.no_log);
  h+='<button class="btn-sm" id="nw-scan" onclick="nwScan(this)"'+(o.discovery?'':' disabled')+'>'+t('nwScan')+'</button>';
  if(o.log)h+='<button class="btn-sm btn-ghost" onclick="nwClear()">'+t('nwClear')+'</button>';
  h+='<input type="search" id="nw-q" placeholder="'+esc(t('nwFilter'))+'" value="'+esc(NW.q)+'" oninput="NW.q=this.value;nwDraw()">';
  h+='<span class="seg"><button class="btn-sm'+(NW.view==='map'?'':' btn-ghost')+'" onclick="nwView(\'map\')">'+t('nwViewMap')+'</button><button class="btn-sm'+(NW.view==='table'?'':' btn-ghost')+'" onclick="nwView(\'table\')">'+t('nwViewTbl')+'</button><button class="btn-sm'+(NW.view==='gw'?'':' btn-ghost')+'" onclick="nwView(\'gw\')" title="'+esc(t('nwGwHint'))+'">'+t('nwViewGw')+'</button></span>';
  h+='<span id="nw-msg" role="status"></span></div>';
  if(s.no_log)h+='<p class="muted small">'+t('nwNoLog')+'</p>';else if(o.discovery&&!o.log)h+='<p class="muted small">'+t('nwLogOff')+'</p>';
  const logOn=!!o.log,nOn=s.clients_notify==='yes'&&logOn;
  h+='<div class="nw-notify" title="'+esc(t('nwNotifyHint'))+'">'+sw('clients_notify',t('nwNotify'),nOn,!logOn)+(!logOn?'<span class="muted small">'+t('nwNotifyNeedLog')+'</span>':'');
  if(nOn){h+='<input type="url" id="nw-nurl" placeholder="'+esc(t('nwNotifyURL'))+'" value="'+esc(s.clients_notify_url||'')+'"><button class="btn-sm btn-ghost" onclick="nwSaveURL()">'+t('nwNotifySave')+'</button>';
    h+='<span class="muted small">'+t('nwKnownCnt').replace('{n}',num((NW.data.status||{}).known))+'</span>'}
  h+='</div><div id="nw-new"></div>';
  el.innerHTML=h}
async function nwSaveURL(){const v=document.getElementById('nw-nurl').value.trim();const r=await send('PUT','/api/network/settings',{clients_notify_url:v||'-'});
  if(!r.ok){msg('nw-msg',r.error);return}msg('nw-msg',t('nwNotifySaved'),true)}
function nwNew(){const el=document.getElementById('nw-new');if(!el)return;const ns=((NW.data||{}).status||{}).new||[];
  if(!ns.length){el.innerHTML='';return}
  let h='<div class="nw-new" role="alert"><h4>⚠ '+t('nwNewT')+' ('+ns.length+')</h4><ul>';
  for(const a of ns)h+='<li><b>'+esc(a.hostname||a.vendor||t('k_unknown'))+'</b> · <code>'+esc(a.ip)+'</code> · <code>'+esc(a.mac)+'</code>'+(a.vendor&&a.hostname?' · '+esc(a.vendor):'')+(a.network?' · '+esc(a.network)+(a.vlan?' (VLAN '+num(a.vlan)+')':''):'')+' · '+esc(nwAgo(a.at))+
    ' <button class="btn-sm btn-ghost" data-m="'+esc(a.mac)+'" onclick="nwKnown(this.dataset.m,true)">'+t('nwKnownBtn')+'</button></li>';
  h+='</ul><button class="btn-sm" onclick="nwKnownAll()">'+t('nwKnownAll')+'</button></div>';el.innerHTML=h}
async function nwKnown(mac,known){const r=await send('POST','/api/network/known',{mac,known});if(!r.ok){msg('nw-msg',r.error);return}await nwLoad(false)}
async function nwKnownAll(){const r=await send('POST','/api/network/known',{all:true});if(!r.ok){msg('nw-msg',r.error);return}await nwLoad(false)}
async function nwDevUp(ip,up){const r=await send('PUT','/api/network/device-uplink',{ip,uplink:up});if(!r.ok){msg('nw-up-msg',r.error);return}
  await nwLoad(false);msg('nw-up-msg',t('nwDevUpSaved'),true)}
function nwPin(c){return ((NW.data||{}).device_uplinks||{})[c.ip]||''}
function nwView(v){NW.view=v;try{localStorage.setItem('mpvpn.nw.view',v)}catch(e){}nwTop();nwDraw()}
async function nwSet(k,on){const r=await send('PUT','/api/network/settings',{[k]:on?'yes':'no'});if(!r.ok){msg('nw-msg',r.error);return}await nwLoad(true)}
async function nwScan(b){b.disabled=true;b.textContent=t('nwScanning');const r=await send('POST','/api/network/scan');if(!r.ok)msg('nw-msg',r.error);
  setTimeout(async()=>{await nwLoad(false);b.disabled=false;b.textContent=t('nwScan')},7000)}
async function nwClear(){if(!(await ask(t('nwClearQ'),t('askDel'))))return;await send('DELETE','/api/network/history');nwLoad(true)}
function nwFiltered(){const q=NW.q.trim().toLowerCase(),cs=(NW.data&&NW.data.status&&NW.data.status.clients)||[];
  if(!q)return cs;return cs.filter(c=>[c.hostname,c.ip,c.mac,c.vendor,c.network,t('k_'+c.kind)].some(v=>String(v||'').toLowerCase().includes(q)))}
function nwDraw(){const b=document.getElementById('nw-body');if(!b||!NW.data)return;const st=NW.data.status||{},o=st.options||{};
  const all=st.clients||[],on=all.filter(c=>c.online).length;const cnt=document.getElementById('nw-count');
  if(cnt)cnt.textContent=o.discovery?t('nwCount').replace('{n}',all.length).replace('{o}',on)+(st.last_scan?' · '+t('nwLastScan')+' '+nwAgo(st.last_scan):''):'';
  if(!o.discovery){b.innerHTML='<p class="muted">'+t('nwDiscOff')+'</p>';document.getElementById('nw-det').innerHTML='';return}
  const you=NW.data.you||'';let h='<p class="nw-you">'+t('nwYou')+' <code>'+esc(you)+'</code>';
  const yn=(st.networks||[]).find(n=>nwIn(you,n.prefix));if(yn)h+=' · '+esc(yn.name)+(yn.vlan?' (VLAN '+yn.vlan+')':'');h+='</p>';
  const cs=nwFiltered();
  if(!all.length)h+='<p class="muted">'+t('nwNone')+'</p>';
  else if(NW.view==='table')h+=nwTable(cs);
  else if(NW.view==='gw')h+=nwGwSum(cs)+'<div class="nw-map">'+nwStar(st.networks||[],cs,you)+'</div>';
  else h+='<div class="nw-map">'+nwSVG(st.networks||[],cs,you)+'</div>';
  b.innerHTML=h;nwDetail()}
function nwIp4(s){const p=String(s||'').split('.');if(p.length!==4)return -1;return p.reduce((a,x)=>a*256+(+x),0)}
function nwIn(ip,prefix){const [a,bits]=String(prefix||'').split('/');const n=nwIp4(ip),base=nwIp4(a),m=+bits;if(n<0||base<0||!(m>=0))return false;const size=Math.pow(2,32-m);return Math.floor(n/size)===Math.floor(base/size)}
function nwSVG(nets,cs,you){
  const CW=166,CH=46,GAP=8,COLS=3,X0=478,NX=300,NW_=230,NH=74;
  const groups=nets.map(n=>({n,cs:cs.filter(c=>nwIn(c.ip,n.prefix))}));
  const rest=cs.filter(c=>!nets.some(n=>nwIn(c.ip,n.prefix)));if(rest.length)groups.push({n:{name:'?',prefix:'',iface:''},cs:rest});
  let y=16;const lay=groups.map(g=>{const rows=Math.max(1,Math.ceil(g.cs.length/COLS)),hh=Math.max(NH,rows*(CH+GAP)-GAP);const r={g,y,hh};y+=hh+26;return r});
  const H=Math.max(160,y),cy=H/2;
  let s='<svg viewBox="0 0 1000 '+H+'" role="img" aria-label="'+esc(t('nwTab'))+'">';
  for(const L of lay){const ny=L.y+L.hh/2;s+='<path class="wire'+(L.g.n.admin?' adm':'')+'" d="M150,'+cy+' C230,'+cy+' 210,'+ny+' '+(NX-NW_/2)+','+ny+'"/>';
    if(L.g.cs.length)s+='<path class="wire" d="M'+(NX+NW_/2)+','+ny+' H'+(X0-14)+' M'+(X0-14)+','+(L.y+CH/2)+' V'+(L.y+L.hh-CH/2)+'"/>'}
  s+='<g class="core"><rect x="20" y="'+(cy-32)+'" width="130" height="64" rx="8"/><text x="85" y="'+(cy-4)+'" text-anchor="middle" class="t1">MPVPN</text><text x="85" y="'+(cy+14)+'" text-anchor="middle" class="t2">Gateway</text></g>';
  for(const L of lay){const n=L.g.n,ny=L.y+L.hh/2,cls='net'+(n.error?' err':'')+(n.isolate?' iso':'');
    const t1=n.vlan?n.name+' · VLAN '+n.vlan:n.name,t2=(n.prefix||'')+(n.iface?' · '+n.iface:''),t3=n.vlan?((n.uplinks&&n.uplinks.length)?'→ '+n.uplinks.join(', '):'→ '+t('nwAllUplinks')):'';
    s+='<g class="'+cls+'"><title>'+esc(t1+' '+t2+(n.error?' – '+n.error:''))+'</title><rect x="'+(NX-NW_/2)+'" y="'+(ny-NH/2)+'" width="'+NW_+'" height="'+NH+'" rx="7"/>';
    s+='<text x="'+NX+'" y="'+(ny-14)+'" text-anchor="middle" class="t1" data-fit="'+(NW_-16)+'">'+esc(t1)+(n.admin?' 🔑':'')+'</text><text x="'+NX+'" y="'+(ny+3)+'" text-anchor="middle" class="t2">'+esc(t2)+'</text>';
    if(t3)s+='<text x="'+NX+'" y="'+(ny+20)+'" text-anchor="middle" class="t2" data-fit="'+(NW_-16)+'">'+esc(t3)+'</text>';s+='</g>';
    L.g.cs.forEach((c,i)=>{const cx=X0+(i%COLS)*(CW+GAP),cy2=L.y+Math.floor(i/COLS)*(CH+GAP);
      const k='chip '+(c.online?'on':'off')+(NW.sel===c.key?' sel':'')+(c.ip===you?' me':'')+(c.unknown?' new':'');
      s+='<g class="'+k+'" data-k="'+esc(c.key)+'" tabindex="0" onclick="nwPick(this.dataset.k)" onkeydown="if(event.key===\'Enter\')nwPick(this.dataset.k)"><title>'+esc(nwLabel(c)+' · '+c.ip+(c.vendor?' · '+c.vendor:''))+'</title>';
      s+='<rect x="'+cx+'" y="'+cy2+'" width="'+CW+'" height="'+CH+'" rx="6"/><text x="'+(cx+8)+'" y="'+(cy2+29)+'" class="ic">'+(KIND_IC[c.kind]||KIND_IC.unknown)+'</text>';
      s+='<text x="'+(cx+34)+'" y="'+(cy2+19)+'" class="t1" data-fit="'+(CW-42)+'">'+esc(nwLabel(c))+'</text><text x="'+(cx+34)+'" y="'+(cy2+35)+'" class="t2" data-fit="'+(CW-42)+'">'+esc(c.ip+(nwPin(c)?' → '+upLabel(nwPin(c)):(c.hostname&&c.vendor?' · '+c.vendor:'')))+'</text></g>'})}
  s+='</svg>';setTimeout(()=>netFit(document.querySelector('.nw-map')),0);return s}
function nwTable(cs){let h='<div class="table-wrap"><table class="nw-tbl"><thead><tr><th></th><th>'+t('nwName')+'</th><th>IP</th><th>MAC</th><th>'+t('nwVendor')+'</th><th>'+t('nwKind')+'</th><th>'+t('nwNet')+'</th><th>Gateway</th><th>'+t('nwSeen')+'</th><th>'+t('nwUplinks')+'</th></tr></thead><tbody>';
  for(const c of cs){const ups=Object.entries(c.uplinks||{}).sort((a,b)=>b[1]-a[1]).slice(0,3).map(([u,n])=>esc(u)+' ('+n+')').join(', ');
    h+='<tr onclick="nwPick(\''+esc(c.key)+'\')" style="cursor:pointer"><td><span class="nw-dot'+(c.online?' on':'')+'" title="'+(c.online?t('nwOnline'):t('nwOffline'))+'"></span></td><td>'+(KIND_IC[c.kind]||'')+' '+esc(c.hostname||'–')+(c.unknown?' <span class="badge warn">'+t('nwUnknown')+'</span>':'')+'</td><td><code>'+esc(c.ip)+'</code></td><td><code>'+esc(c.mac||'–')+'</code>'+(c.random_mac?' <span class="badge">'+t('nwRandom')+'</span>':'')+'</td>';
    h+='<td class="wrap">'+esc(c.vendor||'–')+'</td><td>'+esc(t('k_'+c.kind))+'</td><td>'+esc(c.network||'')+(c.vlan?' <span class="muted">('+c.vlan+')</span>':'')+'</td><td>'+nwGwBadge(c)+'</td><td>'+(c.online?'<span class="ok-msg">'+t('nwOnline')+'</span>':esc(nwAgo(c.last_seen)||t('nwOffline')))+'</td><td class="wrap">'+(nwPin(c)?'<span class="badge ok" title="'+esc(t('nwPinned'))+'">📌 '+esc(upLabel(nwPin(c)))+'</span> ':'')+(ups||(nwPin(c)?'':'–'))+'</td></tr>'}
  return h+'</tbody></table></div>'}
function nwGwBadge(c){if(c.is_router)return '<span class="badge">'+t('gwIsRouter')+'</span>';
  if(c.gateway==='mpvpn')return '<span class="badge ok">MPVPN</span>';if(c.gateway==='router')return '<span class="badge warn">'+t('gwRouter')+'</span>';return '<span class="muted">'+t('gwUnknown')+'</span>'}
function nwGwSum(cs){const n=g=>cs.filter(c=>!c.is_router&&c.online&&(c.gateway||'')===g).length;
  return '<p class="nw-you">'+t('nwGwSum').replace('{m}',n('mpvpn')).replace('{r}',n('router')).replace('{u}',n(''))+'</p>'}
// star view: MPVPN and the router(s) as hubs, every device on the hub it uses as gateway
function nwStar(nets,cs,you){
  const routers=[];for(const n of nets)if(n.router&&!routers.some(r=>r.ip===n.router))routers.push({ip:n.router,prefix:n.prefix});
  const rc=cs.filter(c=>c.is_router);const hubs=[{id:'mpvpn',name:'MPVPN',sub:'Gateway',items:[]}];
  for(const r of routers){const d=rc.find(c=>c.ip===r.ip);hubs.push({id:'r:'+r.ip,name:(d&&(d.hostname||d.vendor))||t('gwRouter'),sub:r.ip,items:[],prefix:r.prefix})}
  const unknown=[];
  for(const c of cs){if(c.is_router)continue;
    if(c.gateway==='mpvpn'){hubs[0].items.push(c);continue}
    if(c.gateway==='router'){let h=hubs.find(x=>x.prefix&&nwIn(c.ip,x.prefix));if(!h){h=hubs.find(x=>x.id==='r:?');if(!h){h={id:'r:?',name:t('gwRouter'),sub:t('gwOther'),items:[]};hubs.push(h)}}h.items.push(c);continue}
    unknown.push(c)}
  const R0=105,STEP=70,SP=84,W=1000;
  const rings=k=>{let r=[],left=k,i=0;while(left>0){const cap=Math.max(6,Math.floor(2*Math.PI*(R0+i*STEP)/SP));r.push(Math.min(cap,left));left-=cap;i++}return r};
  let maxR=R0;for(const h of hubs){h.rings=rings(h.items.length);maxR=Math.max(maxR,R0+(h.rings.length-1)*STEP)}
  const cy=maxR+56,UH=unknown.length?Math.ceil(unknown.length/9)*74+46:0,H=2*cy+UH;
  hubs.forEach((h,i)=>{h.x=hubs.length===1?W/2:110+maxR+i*((W-2*(110+maxR))/(hubs.length-1)||0);if(hubs.length>1&&(W-2*(110+maxR))<0)h.x=(i+.5)*W/hubs.length;h.y=cy});
  let s='<svg viewBox="0 0 '+W+' '+H+'" role="img" aria-label="'+esc(t('nwViewGw'))+'">';
  for(let i=1;i<hubs.length;i++)s+='<path class="wire wan" d="M'+hubs[0].x+','+cy+' L'+hubs[i].x+','+cy+'"/><text x="'+((hubs[0].x+hubs[i].x)/2)+'" y="'+(cy-8)+'" text-anchor="middle" class="t2">WAN</text>';
  const node=(c,x0,y0)=>{const x=Math.round(x0),y=Math.round(y0),k='star'+(c.online?' on':' off')+(NW.sel===c.key?' sel':'')+(c.ip===you?' me':'')+(c.unknown?' new':'');
    return '<g class="'+k+'" data-k="'+esc(c.key)+'" tabindex="0" onclick="nwPick(this.dataset.k)" onkeydown="if(event.key===\'Enter\')nwPick(this.dataset.k)"><title>'+esc(nwLabel(c)+' · '+c.ip+(c.gateway_by?' · '+t('gwBy_'+c.gateway_by):''))+'</title><circle cx="'+x+'" cy="'+y+'" r="18"/><text x="'+x+'" y="'+(y+6)+'" text-anchor="middle" class="ic">'+(KIND_IC[c.kind]||KIND_IC.unknown)+'</text><text x="'+x+'" y="'+(y+33)+'" text-anchor="middle" class="t2" data-fit="78">'+esc(nwLabel(c))+'</text></g>'};
  for(const h of hubs){let i=0;h.rings.forEach((n,ri)=>{const r=R0+ri*STEP;for(let j=0;j<n;j++,i++){const a=-Math.PI/2+(2*Math.PI*j/n)+(ri%2?Math.PI/n:0),x=h.x+r*Math.cos(a),y=h.y+r*Math.sin(a);h.items[i]._x=x;h.items[i]._y=y}});
    for(const c of h.items)s+='<path class="spoke'+(h.id==='mpvpn'?' mp':'')+'" d="M'+h.x+','+h.y+' L'+c._x.toFixed(1)+','+c._y.toFixed(1)+'"/>'}
  for(const h of hubs){for(const c of h.items)s+=node(c,c._x,c._y);
    s+='<g class="hub'+(h.id==='mpvpn'?' core':'')+'"><circle cx="'+h.x+'" cy="'+h.y+'" r="44"/><text x="'+h.x+'" y="'+(h.y-2)+'" text-anchor="middle" class="t1" data-fit="80">'+esc(h.name)+'</text><text x="'+h.x+'" y="'+(h.y+15)+'" text-anchor="middle" class="t2">'+esc(h.sub)+' · '+h.items.length+'</text></g>'}
  if(unknown.length){const y0=2*cy+10;s+='<text x="20" y="'+y0+'" class="t2">'+esc(t('gwUnknownRow'))+'</text>';
    unknown.forEach((c,i)=>{s+=node(c,60+(i%9)*108,y0+34+Math.floor(i/9)*74)})}
  s+='</svg>';setTimeout(()=>netFit(document.querySelector('.nw-map')),0);return s}
function nwPick(k){NW.sel=NW.sel===k?'':k;nwDraw()}
function nwDetail(){const el=document.getElementById('nw-det');if(!el)return;const cs=(NW.data&&NW.data.status&&NW.data.status.clients)||[];const c=cs.find(x=>x.key===NW.sel);
  if(!c){el.innerHTML='';return}
  let h='<table class="kv"><tr><th>'+t('nwName')+'</th><td>'+(KIND_IC[c.kind]||'')+' '+esc(nwLabel(c))+' <span class="badge'+(c.online?' ok':'')+'">'+(c.online?t('nwOnline'):t('nwOffline'))+'</span>'+(c.unknown?' <span class="badge warn">'+t('nwUnknown')+'</span>':'')+'</td></tr>';
  h+='<tr><th>IP</th><td><code>'+esc(c.ip)+'</code> · '+esc(c.network||'')+(c.vlan?' (VLAN '+c.vlan+')':'')+(c.iface?' · '+esc(c.iface):'')+'</td></tr>';
  h+='<tr><th>MAC</th><td><code>'+esc(c.mac||'–')+'</code>'+(c.random_mac?' <span class="badge">'+t('nwRandom')+'</span>':'')+(c.static?' <span class="badge ok">'+t('dhFixed')+'</span>':'')+'</td></tr>';
  h+='<tr><th>'+t('nwVendor')+'</th><td>'+esc(c.vendor||'–')+'</td></tr><tr><th>'+t('nwKind')+'</th><td>'+esc(t('k_'+c.kind))+'</td></tr>';
  if((c.services||[]).length)h+='<tr><th>'+t('nwServices')+'</th><td>'+c.services.map(x=>'<span class="badge">'+esc(x)+'</span>').join(' ')+'</td></tr>';
  h+='<tr><th>Gateway</th><td>'+nwGwBadge(c)+(c.gateway_by?' <span class="muted small">('+esc(t('gwBy_'+c.gateway_by))+')</span>':'')+'</td></tr>';
  h+='<tr><th>'+t('nwSrc')+'</th><td>'+(c.sources||[]).map(x=>esc(t('s_'+x))).join(', ')+'</td></tr>';
  if(c.first_seen)h+='<tr><th>'+t('nwFirst')+'</th><td>'+esc(fmt24(new Date(c.first_seen)))+'</td></tr><tr><th>'+t('nwSeen')+'</th><td>'+esc(fmt24(new Date(c.last_seen)))+'</td></tr>';
  const ups=Object.entries(c.uplinks||{}).sort((a,b)=>b[1]-a[1]);if(ups.length)h+='<tr><th>'+t('nwUplinks')+'</th><td>'+ups.map(([u,n])=>esc(u)+' ('+n+')').join(', ')+'</td></tr>';
  if(/^\d+\.\d+\.\d+\.\d+$/.test(c.ip||'')){const pin=nwPin(c),list=(NW.data.uplinks||[]).slice();if(pin&&!list.includes(pin))list.push(pin);
    h+='<tr><th>'+t('nwDevUp')+'</th><td><select class="nw-upsel" data-ip="'+esc(c.ip)+'" onchange="nwDevUp(this.dataset.ip,this.value)"><option value="">'+esc(t('nwDevUpAuto'))+'</option>';
    for(const u of list)h+='<option value="'+esc(u)+'"'+(u===pin?' selected':'')+'>'+esc(upLabel(u))+'</option>';
    h+='</select> <span id="nw-up-msg" role="status"></span><div class="muted small">'+t('nwDevUpHint')+'</div>'+(pin&&!c.static?'<div class="small" style="color:#fcd34d">'+t('nwDevUpDyn')+'</div>':'')+'</td></tr>'}
  const opt=((NW.data.status||{}).options||{});
  if(opt.notify&&c.mac)h+='<tr><th>'+t('nwNotify')+'</th><td><button class="btn-sm btn-ghost" data-m="'+esc(c.mac)+'" onclick="nwKnown(this.dataset.m,'+(c.unknown?'true':'false')+')">'+(c.unknown?t('nwMarkKnown'):t('nwMarkUnknown'))+'</button></td></tr>';
  el.innerHTML=h+'</table>'}
// ---- VLAN editor
async function vlLoad(){const r=await send('GET','/api/vlans');const b=document.getElementById('vl-body');if(!b)return;
  if(!r.ok){b.innerHTML='<p class="err">'+esc(trErr(r.error))+'</p>';return}NW.vl=r.data;vlDraw()}
function vlDraw(){const d=NW.vl,b=document.getElementById('vl-body');if(!b||!d)return;const vs=d.vlans||[];
  const vc=document.getElementById('vl-count');if(vc)vc.textContent=vs.length?'('+vs.length+')':'';
  let h='';if(!vs.length)h+='<p class="muted">'+t('vlNone')+'</p>';else{
  h+='<div class="table-wrap"><table><thead><tr><th>ID</th><th>'+t('vlName')+'</th><th>'+t('vlIface')+'</th><th>'+t('vlAddr')+'</th><th>Uplinks</th><th>DHCP</th><th>'+t('vlState')+'</th><th></th></tr></thead><tbody>';
  for(const v of vs){const s=(d.status||{})[v.id]||{};
    const st=s.error?'<span class="badge bad" title="'+esc(s.error)+'">'+t('dhError')+'</span>':(s.up?'<span class="badge ok">'+t('vlUp')+'</span>':'<span class="badge">'+t('vlDown')+'</span>');
    const dh=v.dhcp&&v.dhcp.enabled?(s.dhcp_error?'<span class="badge bad" title="'+esc(s.dhcp_error)+'">'+t('dhError')+'</span>':(s.dhcp_running?'<span class="badge ok">'+t('dhRunning')+'</span> '+num(s.dhcp_leases)+' '+t('vlLeases'):'–')):t('off');
    h+='<tr><td>'+num(v.id)+'</td><td>'+esc(v.name||'')+(v.admin?' <span class="badge adm">Admin</span>':'')+(v.isolate?' <span class="badge iso">'+t('vlIso').split(':')[0]+'</span>':'')+'</td><td><code>'+esc(s.iface||'')+'</code></td><td><code>'+esc(v.address)+'</code></td>';
    h+='<td>'+((v.uplinks||[]).length?(v.uplinks||[]).map(u=>esc(upLabel(u))).join(', ')+(v.fallback?' <span class="muted">(+ fallback)</span>':''):'<span class="muted">'+t('nwAllUplinks')+'</span>')+'</td><td>'+dh+'</td><td>'+st+'</td>';
    h+='<td><button class="btn-sm" onclick="vlOpen('+num(v.id)+')">'+t('vlEdit')+'</button> <button class="btn-sm btn-red" onclick="vlDel('+num(v.id)+')">'+t('del')+'</button></td></tr>'}
  h+='</tbody></table></div>'}
  h+='<div class="form-actions start"><button class="btn-sm" onclick="vlOpen(0)">'+t('vlAdd')+'</button><span id="vl-msg" role="status"></span></div><div id="vl-form"></div>';
  b.innerHTML=h}
function vlSuggest(addr){const m=/^(\d+)\.(\d+)\.(\d+)\.(\d+)\/24$/.exec(String(addr||'').trim());if(!m)return ['',''];const p=m[1]+'.'+m[2]+'.'+m[3]+'.';return [p+'100',p+'199']}
function vlOpen(id){const d=NW.vl;const v=id?(d.vlans||[]).find(x=>x.id===id):{id:'',name:'',parent:'',address:'',uplinks:[],dhcp:{enabled:true}};NW.edit=id||0;if(!v)return;
  const dh=v.dhcp||{},sug=vlSuggest(v.address);
  let h='<div class="vl-card"><h3 class="nomono">'+(id?'VLAN '+num(id)+(v.name?' · '+esc(v.name):''):t('vlNew'))+'</h3><form onsubmit="return vlSave(event)" class="form-grid vl-form">';
  h+='<div class="full vl-sec">'+t('vlSecBase')+'</div>';
  h+='<label>'+t('vlId')+'<input name="vid" type="number" min="1" max="4094" required value="'+esc(v.id)+'"'+(id?' readonly':'')+' oninput="vlAuto(this.form)"></label>';
  h+='<label>'+t('vlName')+'<input name="vname" maxlength="32" value="'+esc(v.name||'')+'" placeholder="IoT"></label>';
  h+='<label>'+t('vlParent')+'<select name="vparent"><option value="">'+t('vlDefault')+' ('+esc(d.default_parent||'?')+')</option>'+(d.interfaces||[]).filter(i=>!/\./.test(i.name)).map(i=>'<option value="'+esc(i.name)+'"'+(i.name===v.parent?' selected':'')+'>'+esc(i.name)+' · '+esc(i.addr)+'</option>').join('')+'</select></label>';
  h+='<label>'+t('vlAddr')+'<input name="vaddr" required value="'+esc(v.address||'')+'" placeholder="10.10.0.1/24" spellcheck="false" oninput="vlAuto(this.form)"></label>';
  h+='<div class="full vl-sec">'+t('vlUps')+'</div><div class="full"><div class="vl-ups">'+(d.uplinks||[]).map(u=>'<label class="vl-chip"><input type="checkbox" name="up" value="'+esc(u)+'"'+((v.uplinks||[]).includes(u)?' checked':'')+'><span>'+esc(upLabel(u))+'</span></label>').join('')+'</div><p class="hint small">'+t('vlUpsHint')+'</p></div>';
  h+='<div class="full vl-sec">'+t('vlSecAccess')+'</div><div class="full vl-flags"><label class="check"><input type="checkbox" name="fallback"'+(v.fallback?' checked':'')+'>'+t('vlFallback')+'</label><label class="check"><input type="checkbox" name="admin"'+(v.admin?' checked':'')+'>'+t('vlAdmin')+'</label><label class="check"><input type="checkbox" name="isolate"'+(v.isolate?' checked':'')+'>'+t('vlIso')+'</label><p class="hint small">'+t('vlAdminNote')+'</p></div>';
  h+='<div class="full vl-sec"><label class="check"><input type="checkbox" name="dhcp"'+(dh.enabled?' checked':'')+' onchange="vlDh(this.form)">'+t('vlDHCP')+'</label></div><div class="full vl-dh"'+(dh.enabled?'':' hidden')+'><div class="form-grid vl-sub">';
  h+='<label>'+t('vlStart')+'<input name="range_start" value="'+esc(dh.range_start||'')+'" placeholder="'+esc(sug[0])+'"></label><label>'+t('vlEnd')+'<input name="range_end" value="'+esc(dh.range_end||'')+'" placeholder="'+esc(sug[1])+'"></label>';
  h+='<label>'+t('vlLease')+'<input name="lease_time" value="'+esc(dh.lease_time||'')+'" placeholder="12h"></label><label>'+t('vlDNS')+'<input name="dns" value="'+esc((dh.dns||[]).join(', '))+'"></label><label>'+t('vlDomain')+'<input name="domain" value="'+esc(dh.domain||'')+'" placeholder="lan"></label></div></div>';
  h+='<div class="form-actions start full"><button class="btn" type="submit">'+t('vlSave')+'</button><button class="btn-sm btn-ghost" type="button" onclick="document.getElementById(\'vl-form\').innerHTML=\'\'">'+t('cancel')+'</button><span id="vl-fmsg" role="status"></span></div></form></div>';
  document.getElementById('vl-form').innerHTML=h;document.querySelector('#vl-form input[name='+(id?'vname':'vid')+']').focus()}
function vlDh(f){const x=f.querySelector('.vl-dh');if(x)x.hidden=!f.elements.dhcp.checked}
function vlAuto(f){const E=f.elements;const id=+E.vid.value;if(!NW.edit&&id>0&&id<4095&&!E.vaddr.dataset.touched&&document.activeElement===E.vid)E.vaddr.value='10.'+(id%256)+'.0.1/24';
  if(document.activeElement===E.vaddr)E.vaddr.dataset.touched='1';const s=vlSuggest(E.vaddr.value);E.range_start.placeholder=s[0];E.range_end.placeholder=s[1]}
async function vlPut(vs,risky){const r=await send('PUT','/api/vlans'+(risky?'?confirm=90':''),{vlans:vs});if(r.ok&&r.data.rollback_token)armConfirm(r.data.rollback_token,90);return r}
function vlAdminSet(vs){return vs.filter(v=>v.admin).map(v=>v.id).sort().join(',')}
async function vlSave(e){e.preventDefault();const f=e.target,d=NW.vl;const E=f.elements,val=n=>(E[n].value||'').trim();
  const id=parseInt(val('vid'));const dh={enabled:E.dhcp.checked};
  for(const k of ['range_start','range_end','lease_time','domain']){const x=val(k);if(x)dh[k]=x}
  if(dh.enabled){const s=vlSuggest(val('vaddr'));if(!dh.range_start&&s[0])dh.range_start=s[0];if(!dh.range_end&&s[1])dh.range_end=s[1]}
  const dns=val('dns').split(/[\s,]+/).filter(Boolean);if(dns.length)dh.dns=dns;
  const old=(d.vlans||[]).find(x=>x.id===id)||{};if(old.dhcp&&old.dhcp.statics)dh.statics=old.dhcp.statics;
  const v={id,address:val('vaddr')};if(val('vname'))v.name=val('vname');if(val('vparent'))v.parent=val('vparent');
  const ups=[...f.querySelectorAll('input[name=up]:checked')].map(i=>i.value);if(ups.length)v.uplinks=ups;
  if(E.fallback.checked)v.fallback=true;if(E.admin.checked)v.admin=true;if(E.isolate.checked)v.isolate=true;if(dh.enabled||dh.range_start)v.dhcp=dh;
  if(!NW.edit&&(d.vlans||[]).some(x=>x.id===id)){msg('vl-fmsg','vlan '+id+' is defined twice');return false}
  const vs=(d.vlans||[]).filter(x=>x.id!==(NW.edit||id)).concat([v]).sort((a,b)=>a.id-b.id);
  const r=await vlPut(vs,vlAdminSet(vs)!==vlAdminSet(d.vlans||[]));
  if(!r.ok){msg('vl-fmsg',r.error);return false}
  await vlLoad();msg('vl-msg',t('vlSaved'),true);setTimeout(()=>{vlLoad();nwLoad(false)},2500);return false}
async function vlDel(id){if(!(await ask(t('vlDelQ').replace('{id}',id),t('askDel'))))return;const d=NW.vl;const vs=(d.vlans||[]).filter(x=>x.id!==id);
  const r=await vlPut(vs,vlAdminSet(vs)!==vlAdminSet(d.vlans||[]));if(!r.ok){msg('vl-msg',r.error);return}await vlLoad();msg('vl-msg',t('vlSaved'),true)}
`
