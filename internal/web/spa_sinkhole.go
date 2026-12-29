package web

// DNS blocker page (menu Werbeblocker) and its dashboard card. Plain strings
// spliced into spaHTML (no template literals: Go raw string).

const sinkCSS = `
.sk-tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:.8rem;margin-bottom:1rem}
.sk-tile{border:1px solid var(--border);border-radius:10px;padding:.7rem .9rem;background:var(--bg)}
.sk-tile b{display:block;font-size:1.5rem;line-height:1.3}.sk-tile span{color:var(--muted);font-size:.8rem}
.sk-chart{position:relative;margin:.4rem 0 1rem}.sk-chart svg{display:block;width:100%;height:120px}
.sk-chart .bar{fill:var(--accent)}.sk-chart .hit{fill:transparent}.sk-chart .hit:hover,.sk-chart .hit:focus{fill:#ffffff14;outline:none}
.sk-axis{display:flex;justify-content:space-between;color:var(--muted);font-size:.75rem;border-top:1px solid var(--border);padding-top:.2rem}
.sk-tip{position:absolute;top:0;transform:translateX(-50%);background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:.35rem .6rem;font-size:.8rem;pointer-events:none;white-space:nowrap;z-index:5}
.sk-cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,340px),1fr));gap:1rem 1.6rem}
.sk-cols h4,.sk-h4{margin:.8rem 0 .3rem}
.sk-tbl{width:100%;border-collapse:collapse}.sk-tbl td{padding:.35rem .4rem;border-top:1px solid var(--border);font-size:.86rem;overflow-wrap:anywhere;vertical-align:middle}
.sk-tbl td.num{text-align:right;white-space:nowrap}.sk-tbl td.act{text-align:right;width:1%;white-space:nowrap;overflow-wrap:normal}
.sk-scroll{max-height:22em;overflow:auto}
.sk-list{display:flex;flex-wrap:wrap;gap:.2rem .7rem;align-items:center;padding:.5rem 0;border-top:1px solid var(--border)}
.sk-list label{display:flex;gap:.55rem;align-items:center;flex:1 1 260px;cursor:pointer}.sk-list input[type=checkbox]{width:auto;margin:0}
.sk-list .hint{margin:0;font-size:.82rem;flex-basis:100%;padding-left:1.7rem}
.sk-link{background:none;border:0;padding:0;color:var(--accent);cursor:pointer;font:inherit;text-align:left}
.sk-row{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;margin:.6rem 0}
.sk-row input,.sk-row select{padding:.5rem .7rem;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font-size:.9rem;min-width:0}
.sk-form{border:1px solid var(--border);border-radius:10px;padding:1rem;margin-top:.8rem}
@media (max-width:640px){.sk-tbl td.act button{display:block;width:100%;margin:.2rem 0}}
.sk-card-bars{display:flex;align-items:flex-end;gap:2px;height:34px;margin-top:.5rem}.sk-card-bars i{flex:1;background:var(--accent);border-radius:2px 2px 0 0;min-height:1px}
`

const sinkJS = `
// --- DNS blocker ---------------------------------------------------------------
Object.assign(I18N.de,{skTab:'Werbeblocker',skIntro:'Sperrt Werbung, Tracker und Schadsoftware für alle Geräte, die MPVPN als DNS-Server benutzen: Namen auf einer Blockliste bekommen die Adresse 0.0.0.0. Werbung vom selben Server wie der Inhalt (z. B. YouTube) lässt sich so nicht sperren.',
 skOn:'Werbeblocker einschalten (alle Geräte und Netze ohne eigenen Eintrag)',skStats:'Statistik',skLists:'Blocklisten',skTargets:'Geräte, Subnetze und VLANs',skNames:'Ausnahmen und eigene Sperren',
 skOff:'Der Werbeblocker ist aus.',skBlocked:'gesperrt',skShare:'Anteil',skQueries:'DNS-Anfragen',skSince:'seit',skNamesN:'Namen auf den Listen',skDay:'Gesperrt in den letzten 24 Stunden (je 30 Minuten)',skOf:'von',skTable:'Als Tabelle',skTime:'Zeit',
 skTop:'Am häufigsten gesperrt',skDev:'Geräte',skRecent:'Zuletzt gesperrt',skNone:'Noch nichts gesperrt.',skNoStats:'Die Statistik ist aus, weil der No-Log-Modus an oder „Top-Domains zählen“ aus ist (Einstellungen → Spuren & Speicher).',skNoDev:'Geräte werden nicht aufgezeichnet, weil der Geräteverlauf aus ist (Netzwerk).',
 skRam:'Nur im Arbeitsspeicher, nach einem Neustart leer. Gezählt werden A-Anfragen.',skOnly:'Nur {c}',skAll:'Alle Geräte zeigen',skAllow:'Erlauben',skAllowed:'{n} ist jetzt erlaubt.',skReset:'Zurücksetzen',skResetQ:'Statistik des Werbeblockers löschen?',skOwn:'eigene Sperre',
 skPause5:'5 Minuten pausieren',skPause60:'1 Stunde pausieren',skResume:'Fortsetzen',skPaused:'Pausiert bis {t}',skCheck:'Domain prüfen',skCheckB:'Prüfen',skCkNo:'{n} ist nicht gesperrt.',skCkYes:'{n} ist gesperrt durch {l} (Eintrag {r}).',skCkAllow:'{n} ist erlaubt (Ausnahme {r}).',skCkOff:'Der Werbeblocker ist aus oder pausiert.',
 skPresets:'Vorauswahl',skMine:'Eigene Listen',skEntries:'Einträge',skFetched:'Stand',skLoading:'wird geladen …',skUpd:'Listen jetzt aktualisieren',skUpdH:'MPVPN lädt die Listen einmal täglich, nur durch den Tunnel. Schlägt das fehl, bleibt die bisherige Fassung aktiv.',skSrc:'Die Vorauswahl stammt aus „HaGeZi DNS Blocklists“ (GPL-3.0). Statt mehrerer Stufen genügt eine: Jede größere enthält die kleineren weitgehend.',
 skD:{'hagezi-light':'Nur das Nötigste, macht praktisch nichts kaputt.','hagezi-normal':'Empfohlen: Werbung, Tracker, Phishing. Selten Probleme.','hagezi-pro':'Strenger. Ab und zu braucht eine Seite eine Ausnahme.','hagezi-proplus':'Sehr streng. Rechne mit Ausnahmen.','hagezi-threats':'Zusätzlich: Schadsoftware, Phishing, Betrug.','hagezi-doh':'Zusätzlich: verschlüsselte DNS-Dienste, mit denen Geräte den Blocker umgehen.'},
 skAdd:'Eigene Liste hinzufügen',skLName:'Name der Liste',skKind:'Quelle',skByURL:'Adresse (URL)',skByText:'Text einfügen',skURL:'https://…',skText:'Eine Domain pro Zeile, auch hosts- oder AdBlock-Format. Unterdomains sind immer eingeschlossen.',skSaveL:'Liste speichern',skDelL:'Liste „{n}“ löschen?',skInUse:'Die Liste wird noch benutzt und dort entfernt.',
 skAllowL:'Ausnahmen (nie sperren)',skDenyL:'Eigene Sperren (immer sperren)',skNamesH:'Eine Domain pro Zeile, Unterdomains eingeschlossen. Beide gelten für alle und gehen vor den Listen. Der genauere Eintrag gewinnt.',skHost:'Auch Anfragen der Box selbst filtern (nur sinnvoll, wenn MPVPN auf einem einzelnen Rechner läuft)',
 skTH:'Eigene Einstellungen für einzelne Geräte oder Netze. Es gilt der genaueste Eintrag: Gerät, dann Subnetz, dann VLAN, sonst die allgemeine Auswahl.',skTNone:'Keine eigenen Einträge: Für alle gilt die allgemeine Auswahl.',skTAdd:'Eintrag hinzufügen',skWho:'Für wen',skOther:'Andere Adresse …',skOtherH:'MAC, IP, Subnetz (192.168.20.0/24) oder vlan:20',skOwrt:'Auf OpenWrt fragt dnsmasq im Namen aller Geräte im LAN. MPVPN kennt das einzelne Gerät dort nicht: Einträge und Statistik je Gerät gibt es nur in den VLANs von MPVPN.',skMode:'Verhalten',skM:{off:'Nicht sperren',general:'Allgemeine Listen',own:'Eigene Listenauswahl'},skTAllow:'Zusätzliche Ausnahmen',skTEdit:'Bearbeiten',skTDel:'Eintrag für {n} löschen?',skG:{vlan:'VLANs',net:'Subnetze',device:'Geräte'},
 skHint1:'Bitte zuerst eine Liste anhaken.',skMore:'Details'});
Object.assign(I18N.en,{skTab:'Ad blocker',skIntro:'Blocks ads, trackers and malware for every device that uses MPVPN as its DNS server: names on a block list get the address 0.0.0.0. Ads from the same server as the content (e.g. YouTube) cannot be blocked this way.',
 skOn:'Switch the ad blocker on (all devices and networks without an entry of their own)',skStats:'Statistics',skLists:'Block lists',skTargets:'Devices, subnets and VLANs',skNames:'Exceptions and own blocks',
 skOff:'The ad blocker is off.',skBlocked:'blocked',skShare:'share',skQueries:'DNS queries',skSince:'since',skNamesN:'names on the lists',skDay:'Blocked in the last 24 hours (per 30 minutes)',skOf:'of',skTable:'As a table',skTime:'Time',
 skTop:'Blocked most often',skDev:'Devices',skRecent:'Blocked recently',skNone:'Nothing blocked yet.',skNoStats:'Statistics are off because the No-Log mode is on or Top-Domains counting is off (Settings → Traces & storage).',skNoDev:'Devices are not recorded because the device history is off (Network).',
 skRam:'Kept in RAM only, empty after a restart. A queries are counted.',skOnly:'Only {c}',skAll:'Show all devices',skAllow:'Allow',skAllowed:'{n} is allowed now.',skReset:'Reset',skResetQ:'Delete the ad blocker statistics?',skOwn:'own block',
 skPause5:'Pause for 5 minutes',skPause60:'Pause for 1 hour',skResume:'Resume',skPaused:'Paused until {t}',skCheck:'Check a domain',skCheckB:'Check',skCkNo:'{n} is not blocked.',skCkYes:'{n} is blocked by {l} (entry {r}).',skCkAllow:'{n} is allowed (exception {r}).',skCkOff:'The ad blocker is off or paused.',
 skPresets:'Selection',skMine:'Own lists',skEntries:'entries',skFetched:'as of',skLoading:'loading …',skUpd:'Update lists now',skUpdH:'MPVPN downloads the lists once a day, only through the tunnel. If that fails, the previous version stays in use.',skSrc:'The selection comes from “HaGeZi DNS Blocklists” (GPL-3.0). One level is enough: each larger one contains most of the smaller ones.',
 skD:{'hagezi-light':'Only the essentials, breaks practically nothing.','hagezi-normal':'Recommended: ads, trackers, phishing. Rarely a problem.','hagezi-pro':'Stricter. Now and then a site needs an exception.','hagezi-proplus':'Very strict. Expect to add exceptions.','hagezi-threats':'In addition: malware, phishing, scams.','hagezi-doh':'In addition: encrypted DNS services that devices use to get around the blocker.'},
 skAdd:'Add own list',skLName:'Name of the list',skKind:'Source',skByURL:'Address (URL)',skByText:'Paste text',skURL:'https://…',skText:'One domain per line, hosts or AdBlock format works too. Subdomains are always included.',skSaveL:'Save list',skDelL:'Delete the list “{n}”?',skInUse:'The list is still in use and is removed there.',
 skAllowL:'Exceptions (never block)',skDenyL:'Own blocks (always block)',skNamesH:'One domain per line, subdomains included. Both apply to everybody and win over the lists. The more specific entry wins.',skHost:'Also filter the queries of the box itself (only useful when MPVPN runs on a single computer)',
 skTH:'Settings of their own for single devices or networks. The most specific entry applies: device, then subnet, then VLAN, otherwise the general selection.',skTNone:'No entries: the general selection applies to everybody.',skTAdd:'Add entry',skWho:'For whom',skOther:'Other address …',skOtherH:'MAC, IP, subnet (192.168.20.0/24) or vlan:20',skOwrt:'On OpenWrt dnsmasq asks on behalf of all LAN devices. MPVPN does not know the single device there: entries and statistics per device exist only in the VLANs of MPVPN.',skMode:'Behaviour',skM:{off:'Do not block',general:'General lists',own:'Own choice of lists'},skTAllow:'Additional exceptions',skTEdit:'Edit',skTDel:'Delete the entry for {n}?',skG:{vlan:'VLANs',net:'Subnets',device:'Devices'},
 skHint1:'Tick a list first.',skMore:'Details'});
ERR_DE.push([/^not a domain name: "(.*)"$/,'Kein Domainname: „$1“']);
ERR_DE.push([/^(?:allow|deny|list "[^"]*"|target \S+): not a domain name: "(.*)"$/,'Kein Domainname: „$1“']);
ERR_DE.push([/^list address "(.*)": must be an https:\/\/ URL$/,'Adresse „$1“: Es muss eine https://-Adresse sein.']);
ERR_DE.push([/^list name "(.*)" is taken$/,'Der Listenname „$1“ ist schon vergeben.']);
ERR_DE.push([/^list name "(.*)": 1–40 .*$/,'Listenname: 1 bis 40 Zeichen, erlaubt sind Buchstaben, Ziffern, Leerzeichen und . _ -']);
ERR_DE.push([/^list "(.*)" is empty$/,'Die Liste „$1“ ist leer.']);
ERR_DE.push([/^target "(.*)": .*$/,'„$1“: MAC-Adresse, IPv4-Adresse, Subnetz wie 192.168.20.0/24 oder vlan:ID angeben.']);
ERR_DE.push([/^target (\S+) is listed twice$/,'Für $1 gibt es schon einen Eintrag.']);
ERR_DE.push([/^one domain name, e\.g\. .*$/,'Bitte einen Domainnamen angeben, z. B. ads.example.com.']);
ERR_DE.push([/^not a block list \(.*$/,'Das ist keine Blockliste (eine Domain pro Zeile, hosts- oder AdBlock-Format).']);
ERR_DE.push([/^no uplink is up$/,'Kein Uplink verfügbar.']);
document.getElementById('nav-sinkhole').textContent=t('skTab');
const SK={d:null,st:null,client:'',timer:null,edit:null,shown:''};
function skN(v){return num(v).toLocaleString(lang())}
function skPct(a,b){return b?(a/b*100).toLocaleString(lang(),{maximumFractionDigits:1})+' %':'–'}
function skHost(ip){const h=SK.st&&SK.st.hosts[ip];return h?h+' ('+ip+')':ip}
async function renderSinkhole(el){
  const r=await send('GET','/api/sinkhole');if(!r.ok){el.innerHTML='<p class="err">'+esc(trErr(r.error))+'</p>';return}
  SK.d=r.data;SK.edit=null;SK.shown='';const c=SK.d.config;for(const k of ['lists','custom','allow','deny','targets'])c[k]=c[k]||[];
  const grp=(id,title,body,open)=>'<details class="set-group" id="sg-'+id+'"'+(sgOpen(id,open)?' open':'')+' ontoggle="sgSave(this)"><summary>'+title+'</summary><div class="sg-body">'+body+'</div></details>';
  let h='<h2>'+t('skTab')+'</h2><p class="hint">'+t('skIntro')+'</p>';
  h+='<div class="card" style="margin-bottom:.8rem"><div class="sk-row" style="margin-top:0"><label class="check" style="display:flex;gap:.55rem;align-items:center"><input type="checkbox" id="sk-on" style="width:auto;flex:none"'+(c.enabled?' checked':'')+' onchange="skToggle(this)"><strong>'+t('skOn')+'</strong></label></div><div class="sk-row" id="sk-pause"></div>';
  h+='<form class="sk-row" onsubmit="return skCheck(event)"><input id="sk-ck" placeholder="ads.example.com" aria-label="'+t('skCheck')+'" spellcheck="false" autocapitalize="none"><button class="btn-sm btn-ghost" type="submit">'+t('skCheckB')+'</button><span id="sk-ckmsg" role="status"></span></form><span id="sk-msg" role="status"></span></div>';
  h+=grp('skstats',t('skStats'),'<div id="sk-stats" class="muted">…</div>',true);
  h+=grp('sklists',t('skLists'),'<div id="sk-lists"></div>',true);
  h+=grp('sktargets',t('skTargets'),(SK.d.openwrt?'<p class="hint">'+t('skOwrt')+'</p>':'')+'<div id="sk-targets"></div>',true);
  h+=grp('sknames',t('skNames'),'<p class="hint">'+t('skNamesH')+'</p><div class="form-grid two"><label>'+t('skAllowL')+'<textarea id="sk-allow" spellcheck="false">'+esc(c.allow.join('\n'))+'</textarea></label><label>'+t('skDenyL')+'<textarea id="sk-deny" spellcheck="false">'+esc(c.deny.join('\n'))+'</textarea></label><label class="check full"><input type="checkbox" id="sk-host" style="flex:none"'+(c.host?' checked':'')+'>'+t('skHost')+'</label></div><div class="form-actions start"><button type="button" class="btn-sm" id="sk-nsave" onclick="skSaveNames()">'+t('save')+'</button><span id="sk-nmsg" role="status"></span></div>',true);
  el.innerHTML=h;skDrawLists();skDrawTargets();await skStats();
  clearInterval(SK.timer);SK.timer=setInterval(()=>{if(currentTab!=='sinkhole'){clearInterval(SK.timer);return}skStats()},5000)}
// skPut saves a changed copy of the configuration; the page keeps the old one on an error.
async function skPut(change,msgId){const c=JSON.parse(JSON.stringify(SK.d.config));change(c);const r=await send('PUT','/api/sinkhole',c);
  if(!r.ok){msg(msgId,r.error);return false}
  const g=await send('GET','/api/sinkhole');if(g.ok){SK.d=g.data;for(const k of ['lists','custom','allow','deny','targets'])SK.d.config[k]=SK.d.config[k]||[]}
  skDrawLists();skDrawTargets();msg(msgId,t('saved'),true);skStats();setTimeout(skStats,1500);return true}
async function skToggle(b){const on=b.checked;if(!(await skPut(c=>{c.enabled=on},'sk-msg')))b.checked=!on}
async function skSaveNames(){const v=id=>document.getElementById(id).value;
  if(await skPut(c=>{c.allow=[v('sk-allow')];c.deny=[v('sk-deny')];c.host=document.getElementById('sk-host').checked},'sk-nmsg'))skFillNames()}
function skFillNames(){const c=SK.d.config;document.getElementById('sk-allow').value=c.allow.join('\n');document.getElementById('sk-deny').value=c.deny.join('\n')}
async function skAllow(n){// keeps what is typed but not saved in the other fields
  const a=document.getElementById('sk-allow');if(await skPut(c=>{c.allow.push(n);c.deny=c.deny.filter(x=>x!==n)},'sk-msg')){if(!a.value.split(/\s+/).includes(n))a.value=(a.value.trim()+'\n'+n).trim();
    const d=document.getElementById('sk-deny');d.value=d.value.split('\n').filter(x=>x.trim()!==n).join('\n');msg('sk-msg',t('skAllowed').replace('{n}',n),true)}}
async function skCheck(e){e.preventDefault();const n=document.getElementById('sk-ck').value.trim();const r=await send('GET','/api/sinkhole/check?name='+encodeURIComponent(n)+(SK.client?'&client='+encodeURIComponent(SK.client):''));
  if(!r.ok){msg('sk-ckmsg',r.error);return false}const v=r.data.verdict,f=k=>t(k).replace('{n}',r.data.name).replace('{l}',v.list||t('skOwn')).replace('{r}',v.rule||'');
  msg('sk-ckmsg',f(!r.data.on?'skCkOff':v.blocked?'skCkYes':v.allowed?'skCkAllow':'skCkNo'),true);return false}
async function skPauseSet(m){const r=await send('POST','/api/sinkhole/pause',{minutes:m});if(!r.ok)msg('sk-msg',r.error);skStats()}
async function skRefresh(){const r=await send('POST','/api/sinkhole/refresh');if(!r.ok){msg('sk-lmsg',r.error);return}msg('sk-lmsg',t('skLoading'),true);setTimeout(skStats,700)}
async function skReset(){if(!(await ask(t('skResetQ'),t('skReset'))))return;await send('DELETE','/api/sinkhole/stats');SK.client='';skStats()}
function skOnly(ip){SK.client=ip;skStats()}
// ---- statistics
function skBars(slots){const max=Math.max(1,...slots.map(s=>s.blocked)),n=slots.length||1;let b='',hit='';
  slots.forEach((s,i)=>{const hh=s.blocked?Math.max(2,s.blocked/max*110):0,x=i*10;
    if(hh)b+='<rect class="bar" x="'+(x+1)+'" y="'+(120-hh)+'" width="8" height="'+hh+'" rx="1.5"/>';
    hit+='<rect class="hit" x="'+x+'" y="0" width="10" height="120" data-i="'+i+'" onmouseenter="skTip(this)" onclick="skTip(this)" onmouseleave="skTip()"/>'});
  return '<svg viewBox="0 0 '+n*10+' 120" preserveAspectRatio="none" role="img" aria-label="'+esc(t('skDay'))+'">'+b+hit+'</svg>'}
function skHM(v){return fmt24(new Date(v),false).split(' ')[1]}
function skTip(e){const b=document.getElementById('sk-tip');if(!b)return;if(!e){b.hidden=true;return}const s=SK.st.report.slots,i=+e.dataset.i,x=s[i];
  b.textContent=skHM(x.start)+' · '+skN(x.blocked)+' '+t('skBlocked')+' '+t('skOf')+' '+skN(x.total);b.style.left=Math.min(88,Math.max(12,(i+.5)/s.length*100))+'%';b.hidden=false}
async function skStats(){const r=await send('GET','/api/sinkhole/stats'+(SK.client?'?client='+encodeURIComponent(SK.client):''));const el=document.getElementById('sk-stats');if(!el||!r.ok)return;
  SK.st=r.data;const p=r.data.report,s=r.data.status;
  const pa=document.getElementById('sk-pause'),pu=s.paused_until;
  pa.innerHTML=!s.active?'<span class="muted">'+t('skOff')+'</span>':pu?'<span class="badge warn">'+esc(t('skPaused').replace('{t}',skHM(pu)))+'</span><button type="button" class="btn-sm" onclick="skPauseSet(0)">'+t('skResume')+'</button>':'<button type="button" class="btn-sm btn-ghost" onclick="skPauseSet(5)">'+t('skPause5')+'</button><button type="button" class="btn-sm btn-ghost" onclick="skPauseSet(60)">'+t('skPause60')+'</button>';
  const ls=JSON.stringify([s.lists,s.busy]);if(SK.d&&ls!==SK.shown){SK.d.status=s;skListState();SK.shown=ls}
  if(!p.on){el.innerHTML='<p>'+t('skNoStats')+'</p>';return}
  const tile=(a,b)=>'<div class="sk-tile"><b>'+esc(a)+'</b><span>'+b+'</span></div>',tb=el.querySelector('#sk-tab'),open=tb&&tb.open,tops={};el.querySelectorAll('.sk-scroll').forEach(x=>{tops[x.firstChild.id]=x.scrollTop});
  let h='<div class="sk-tiles">'+tile(skN(p.blocked),t('skBlocked'))+tile(skPct(p.blocked,p.total),t('skShare'))+tile(skN(p.total),t('skQueries'))+tile(skN(s.lists.reduce((a,l)=>a+l.entries,0)),t('skNamesN'))+'</div>';
  h+='<div class="sk-h4 small muted">'+t('skDay')+'</div><div class="sk-chart">'+skBars(p.slots)+'<div class="sk-tip" id="sk-tip" hidden></div><div class="sk-axis">'+[0,12,24,36,47].map(i=>'<span>'+(p.slots[i]?skHM(p.slots[i].start):'')+'</span>').join('')+'</div></div>';
  h+='<details id="sk-tab"'+(open?' open':'')+'><summary class="muted small">'+t('skTable')+'</summary><table class="sk-tbl"><tbody>'+p.slots.filter(x=>x.total).map(x=>'<tr><td>'+esc(fmt24(new Date(x.start),false))+'</td><td class="num">'+skN(x.blocked)+' '+t('skBlocked')+' '+t('skOf')+' '+skN(x.total)+'</td></tr>').join('')+'</tbody></table></details>';
  if(SK.client)h+='<div class="sk-row"><span class="badge via" id="sk-filter">'+esc(t('skOnly').replace('{c}',skHost(SK.client)))+'</span><button type="button" class="btn-sm btn-ghost" onclick="skOnly(\'\')">'+t('skAll')+'</button></div>';
  h+='<div class="sk-cols"><div><h4>'+t('skTop')+'</h4><div class="sk-scroll"><table class="sk-tbl" id="sk-top"><tbody>'+(p.names.map(n=>'<tr><td>'+esc(n.name)+'<br><span class="muted small">'+esc(n.list||t('skOwn'))+'</span></td><td class="num">'+skN(n.count)+'</td><td class="act"><button type="button" class="btn-sm btn-ghost" data-n="'+esc(n.name)+'" onclick="skAllow(this.dataset.n)">'+t('skAllow')+'</button></td></tr>').join('')||'<tr><td class="muted">'+t('skNone')+'</td></tr>')+'</tbody></table></div></div>';
  h+='<div><h4>'+t('skDev')+'</h4>'+(p.devices?'<div class="sk-scroll"><table class="sk-tbl" id="sk-dev"><tbody>'+(p.clients.map(c=>'<tr><td><button type="button" class="sk-link" data-c="'+esc(c.ip)+'" onclick="skOnly(this.dataset.c)">'+esc(skHost(c.ip))+'</button></td><td class="num">'+skN(c.blocked)+' '+t('skOf')+' '+skN(c.total)+'</td><td class="num">'+skPct(c.blocked,c.total)+'</td></tr>').join('')||'<tr><td class="muted">–</td></tr>')+'</tbody></table></div>':'<p class="muted">'+t('skNoDev')+'</p>')+'</div></div>';
  h+='<h4 class="sk-h4">'+t('skRecent')+'</h4><div class="sk-scroll"><table class="sk-tbl" id="sk-recent"><tbody>'+(p.recent.map(e=>'<tr><td style="white-space:nowrap">'+esc(fmt24(new Date(e.at)).split(' ')[1])+'</td><td>'+esc(e.name)+'</td><td>'+esc(e.client?skHost(e.client):'')+'</td><td class="muted">'+esc(e.list||t('skOwn'))+'</td></tr>').join('')||'<tr><td class="muted">'+t('skNone')+'</td></tr>')+'</tbody></table></div>';
  h+='<div class="sk-row"><span class="muted small">'+t('skSince')+' '+esc(fmt24(new Date(p.since),false))+'. '+t('skRam')+'</span><button type="button" class="btn-sm btn-ghost" onclick="skReset()">'+t('skReset')+'</button></div>';
  el.className='';el.innerHTML=h;el.querySelectorAll('.sk-scroll').forEach(x=>{x.scrollTop=tops[x.firstChild.id]||0})}
// ---- lists
function skAllLists(){return SK.d.presets.map(p=>({id:p.id,name:p.name,about:p.about,desc:t('skD')[p.id]||''})).concat(SK.d.config.custom.map(c=>({id:c.name,name:c.name,own:c,desc:c.url||''})),SK.d.config.lists.filter(l=>/^https:/.test(l)).map(l=>({id:l,name:l,desc:''})))}
function skDrawLists(){const el=document.getElementById('sk-lists');if(!el)return;const c=SK.d.config;
  const row=l=>'<div class="sk-list"><label><input type="checkbox" class="sk-l" value="'+esc(l.id)+'"'+(c.lists.includes(l.id)?' checked':'')+' onchange="skPick(this)"><span>'+esc(l.name)+'</span></label><span class="muted small sk-state" data-l="'+esc(l.id)+'"></span>'+(l.own?'<button type="button" class="btn-sm btn-ghost" data-n="'+esc(l.id)+'" onclick="skListForm(this.dataset.n)">'+t('edit')+'</button><button type="button" class="btn-sm btn-red" data-n="'+esc(l.id)+'" onclick="skListDel(this.dataset.n)">'+t('del')+'</button>':'')+(l.desc?'<p class="hint">'+esc(l.desc)+'</p>':'')+'</div>';
  const all=skAllLists(),np=SK.d.presets.length;
  let h='<h4>'+t('skPresets')+'</h4>'+all.slice(0,np).map(row).join('')+'<p class="hint small" style="margin-top:.4rem">'+t('skSrc')+'</p><h4 class="sk-h4">'+t('skMine')+'</h4>'+all.slice(np).map(row).join('');
  h+='<div class="form-actions start"><button type="button" class="btn-sm" id="sk-ladd" onclick="skListForm(\'\')">'+t('skAdd')+'</button><button type="button" class="btn-sm btn-ghost" id="sk-lupd" onclick="skRefresh()">'+t('skUpd')+'</button><span id="sk-lmsg" role="status"></span></div><p class="hint small" style="margin-top:.6rem">'+t('skUpdH')+'</p><div id="sk-lform"></div>';
  el.innerHTML=h;skListState()}
function skListState(){const s=SK.d.status,by={};for(const l of s.lists)by[l.id]=l;
  document.querySelectorAll('.sk-state').forEach(e=>{const id=e.dataset.l,l=by[id],p=SK.d.presets.find(x=>x.id===id),c=SK.d.config.custom.find(x=>x.name===id);let x='';
    if(l&&l.entries)x=skN(l.entries)+' '+t('skEntries')+(l.fetched_at?' · '+t('skFetched')+' '+fmt24(new Date(l.fetched_at),false):'');else if(l&&!l.error)x=t('skLoading');
    else if(p)x='ca. '+skN(p.about)+' '+t('skEntries');else if(c&&c.names)x=skN(c.names.length)+' '+t('skEntries');
    e.textContent=x+(l&&l.error?(x?' · ':'')+trErr(l.error):'');e.classList.toggle('err',!!(l&&l.error))})}
async function skPick(b){const on=b.checked;if(!(await skPut(c=>{c.lists=c.lists.filter(x=>x!==b.value);if(on)c.lists.push(b.value)},'sk-lmsg')))b.checked=!on}
function skListForm(n){const o=SK.d.config.custom.find(c=>c.name===n)||{name:'',url:''},txt=!!(o.names&&o.names.length);
  document.getElementById('sk-lform').innerHTML='<form class="sk-form form-grid" style="max-width:none" data-old="'+esc(n)+'" onsubmit="return skListSave(event)"><label>'+t('skLName')+'<input name="lname" required maxlength="40" value="'+esc(o.name)+'"></label><label>'+t('skKind')+'<select name="kind" onchange="skKind(this.form)"><option value="url">'+t('skByURL')+'</option><option value="text"'+(txt?' selected':'')+'>'+t('skByText')+'</option></select></label><label class="sk-u">'+t('skByURL')+'<input name="url" type="url" placeholder="https://…" value="'+esc(o.url||'')+'"></label><label class="sk-t">'+t('skText')+'<textarea name="text" class="conf" spellcheck="false" placeholder="ads.example.com&#10;0.0.0.0 tracker.example.net&#10;||banner.example.org^">'+esc((o.names||[]).join('\n'))+'</textarea></label><div class="form-actions start"><button type="submit" class="btn-sm">'+t('skSaveL')+'</button><button type="button" class="btn-sm btn-ghost" onclick="document.getElementById(\'sk-lform\').innerHTML=\'\'">'+t('cancel')+'</button><span id="sk-fmsg" role="status"></span></div></form>';
  const f=document.querySelector('#sk-lform form');skKind(f);f.elements.lname.focus()}
function skKind(f){const x=f.elements.kind.value==='text';f.querySelector('.sk-u').style.display=x?'none':'';f.querySelector('.sk-t').style.display=x?'':'none'}
async function skListSave(e){e.preventDefault();const f=e.target,E=f.elements,old=f.dataset.old,n=E.lname.value.trim(),o={name:n};
  if(E.kind.value==='text')o.names=[E.text.value];else{o.url=E.url.value.trim();if(!o.url){msg('sk-fmsg','list address "": must be an https:// URL');return false}}
  const ren=l=>l.map(x=>x===old?n:x);
  const ok=await skPut(c=>{const i=c.custom.findIndex(x=>x.name===old);if(old&&i>=0){c.custom[i]=o;c.lists=ren(c.lists);for(const g of c.targets)if(g.lists)g.lists=ren(g.lists)}else{c.custom.push(o);c.lists.push(n)}},'sk-fmsg');
  if(ok)msg('sk-lmsg',t('saved'),true);return false}
async function skListDel(n){const c=SK.d.config,used=c.lists.includes(n)||c.targets.some(x=>(x.lists||[]).includes(n));if(!(await ask(t('skDelL').replace('{n}',n)+(used?' '+t('skInUse'):''),t('askDel'))))return;
  await skPut(c=>{const no=l=>l.filter(x=>x!==n);c.custom=c.custom.filter(x=>x.name!==n);c.lists=no(c.lists);for(const g of c.targets)if(g.lists)g.lists=no(g.lists)},'sk-lmsg')}
// ---- devices, subnets, VLANs
function skWho(tg){const c=SK.d.choices.find(x=>x.target===tg);return c&&c.name?c.name+' ('+(c.kind==='vlan'?tg.replace('vlan:','VLAN '):c.addr||tg)+')':tg.replace(/^vlan:/,'VLAN ')}
function skDrawTargets(){const el=document.getElementById('sk-targets');if(!el)return;const c=SK.d.config,nm=id=>{const l=skAllLists().find(x=>x.id===id);return l?l.name:id};
  let h='<p class="hint">'+t('skTH')+'</p>';if(!c.targets.length)h+='<p class="muted">'+t('skTNone')+'</p>';else{h+='<table class="sk-tbl" id="sk-tt"><tbody>';
    c.targets.forEach((g,i)=>{h+='<tr><td><strong>'+esc(skWho(g.target))+'</strong><br><span class="muted small">'+esc(g.target)+'</span></td><td>'+(!g.enabled?'<span class="badge">'+t('skM').off+'</span>':esc(g.lists?g.lists.map(nm).join(', ')||'–':t('skM').general))+((g.allow||[]).length?'<br><span class="muted small">'+t('skTAllow')+': '+esc(g.allow.join(', '))+'</span>':'')+'</td><td class="act"><button type="button" class="btn-sm" onclick="skTForm('+i+')">'+t('skTEdit')+'</button> <button type="button" class="btn-sm btn-red" onclick="skTDel('+i+')">'+t('del')+'</button></td></tr>'});h+='</tbody></table>'}
  h+='<div class="form-actions start"><button type="button" class="btn-sm" id="sk-tadd" onclick="skTForm(-1)">'+t('skTAdd')+'</button><span id="sk-tmsg" role="status"></span></div><div id="sk-tform"></div>';el.innerHTML=h}
function skTForm(i){const c=SK.d.config,g=i>=0?c.targets[i]:{target:'',enabled:true,lists:[]},mode=!g.enabled?'off':g.lists?'own':'general',taken=c.targets.filter((x,j)=>j!==i).map(x=>x.target);
  const ch=SK.d.choices.filter(x=>!taken.includes(x.target)),known=ch.some(x=>x.target===g.target);let o='';
  for(const k of ['vlan','net','device']){const l=ch.filter(x=>x.kind===k);if(l.length)o+='<optgroup label="'+esc(t('skG')[k])+'">'+l.map(x=>'<option value="'+esc(x.target)+'"'+(x.target===g.target?' selected':'')+'>'+esc((x.name?x.name+' · ':'')+(k==='vlan'?x.target.replace('vlan:','VLAN ')+' · ':'')+(x.addr||x.target))+'</option>').join('')+'</optgroup>'}
  let h='<form class="sk-form form-grid" style="max-width:none" data-i="'+i+'" onsubmit="return skTSave(event)"><label>'+t('skWho')+'<select name="who" onchange="skTSync(this.form)">'+o+'<option value=""'+(g.target&&!known||!ch.length?' selected':'')+'>'+t('skOther')+'</option></select></label><label class="sk-oth">'+t('skOtherH')+'<input name="other" spellcheck="false" autocapitalize="none" value="'+esc(known?'':g.target)+'"></label>';
  h+='<label>'+t('skMode')+'<select name="mode" onchange="skTSync(this.form)">'+['own','general','off'].map(m=>'<option value="'+m+'"'+(m===mode?' selected':'')+'>'+esc(t('skM')[m])+'</option>').join('')+'</select></label>';
  h+='<div class="sk-tl"><div class="vl-ups">'+skAllLists().map(l=>'<label class="vl-chip"><input type="checkbox" name="tl" value="'+esc(l.id)+'"'+((g.lists||[]).includes(l.id)?' checked':'')+'><span>'+esc(l.name)+'</span></label>').join('')+'</div></div>';
  h+='<label class="sk-ta">'+t('skTAllow')+'<textarea name="allow" class="short" spellcheck="false">'+esc((g.allow||[]).join('\n'))+'</textarea></label><div class="form-actions start"><button type="submit" class="btn-sm">'+t('save')+'</button><button type="button" class="btn-sm btn-ghost" onclick="document.getElementById(\'sk-tform\').innerHTML=\'\'">'+t('cancel')+'</button><span id="sk-tfmsg" role="status"></span></div></form>';
  document.getElementById('sk-tform').innerHTML=h;const f=document.querySelector('#sk-tform form');skTSync(f);f.elements.who.focus()}
function skTSync(f){const E=f.elements,show=(q,on)=>{f.querySelector(q).style.display=on?'':'none'};show('.sk-oth',!E.who.value);show('.sk-tl',E.mode.value==='own');show('.sk-ta',E.mode.value!=='off')}
async function skTSave(e){e.preventDefault();const f=e.target,E=f.elements,i=+f.dataset.i,m=E.mode.value,g={target:E.who.value||E.other.value.trim(),enabled:m!=='off'};
  if(m==='own'){g.lists=[...f.querySelectorAll('input[name=tl]:checked')].map(x=>x.value);if(!g.lists.length){msg('sk-tfmsg',t('skHint1'));return false}}
  if(m!=='off'&&E.allow.value.trim())g.allow=[E.allow.value];
  if(await skPut(c=>{if(i>=0)c.targets[i]=g;else c.targets.push(g)},'sk-tfmsg'))msg('sk-tmsg',t('saved'),true);return false}
async function skTDel(i){if(!(await ask(t('skTDel').replace('{n}',skWho(SK.d.config.targets[i].target)),t('askDel'))))return;await skPut(c=>{c.targets.splice(i,1)},'sk-tmsg')}
// ---- dashboard card
async function skCard(){const r=await send('GET','/api/sinkhole/stats');if(!r.ok||!r.data.status||!r.data.status.active)return '';const p=r.data.report,s=r.data.status;
  let h='<div class="card" id="sk-card"><h3>'+t('skTab')+(s.paused_until?' <span class="badge warn">'+esc(t('skPaused').replace('{t}',skHM(s.paused_until)))+'</span>':'')+'</h3>';
  if(p.on){const max=Math.max(1,...p.slots.map(x=>x.blocked));h+=stat(t('skBlocked'),skN(p.blocked)+' ('+skPct(p.blocked,p.total)+')')+stat(t('skTop'),p.names[0]?p.names[0].name:'–');
    if(p.devices&&p.clients[0]){SK.st=r.data;h+=stat(t('skDev'),skHost(p.clients[0].ip)+': '+skN(p.clients[0].blocked))}
    h+='<div class="sk-card-bars" role="img" aria-label="'+esc(t('skDay'))+'" title="'+esc(t('skDay'))+'">'+p.slots.map(x=>'<i style="height:'+Math.round(x.blocked/max*100)+'%"></i>').join('')+'</div>'}
  return h+'<div class="form-actions start"><button type="button" class="btn-sm btn-ghost" onclick="showTab(\'sinkhole\')">'+t('skMore')+'</button></div></div>'}
`
