package web

// Certificates page of the admin UI (certsapi.go, docs/zertifikate.md).
// Plain strings spliced into spaHTML (no template literals: Go raw string).

const certsJS = `
Object.assign(I18N.de,{ceTab:'Zertifikate',ceHint:'Zertifikate von Let\'s Encrypt für diese Box. MPVPN stellt sie aus, erneuert sie rechtzeitig von selbst und setzt sie ohne Neustart ein. Schlüssel und Zugangsdaten liegen verschlüsselt auf der Box.',
 ceNone:'Noch kein Zertifikat angelegt. Das Webinterface nutzt solange sein selbst erstelltes Zertifikat, vor dem der Browser warnt.',ceNew:'Neues Zertifikat',ceEdit:'Zertifikat bearbeiten',
 ceDom:'Domains (mit Komma getrennt)',ceChk:'Prüfung durch Let\'s Encrypt',ceDns:'per DNS (kein offener Port nötig)',ceHttp:'per HTTP (TCP 80 muss die Box aus dem Internet erreichen)',ceProv:'DNS-Anbieter',ceHook:'Eigenes Skript',ceHookP:'Pfad des Skripts',ceTok:'API-Token',ceTokKeep:'gespeichert – leer lassen, um es zu behalten',
 ceUse:'Verwenden für',ceU_admin:'Webinterface',ceU_h3:'Tarnung als HTTPS (HTTP/3)',ceU_obfs:'Obfuscation-Relay',ceTest:'Nur testen (Testzertifikat, wird nirgends eingesetzt)',ceAdv:'DNS-Anbieter nicht in der Liste?',ceAlias:'Prüfung über eine andere Domain (Alias)',
 ceAliasHint:'Lege bei deinem Anbieter einmalig einen CNAME an: _acme-challenge.DEINE-DOMAIN zeigt auf _acme-challenge.ALIAS. Als Alias eignet sich ein kostenloser Name bei deSEC (dedyn.io). Danach läuft jede Erneuerung ohne deinen Anbieter.',
 ceP_cloudflare:'Token mit dem Recht „Zone → DNS → Bearbeiten“ für die Zone.',ceP_hetzner:'Token aus der Hetzner Console (Projekt → Sicherheit → API-Tokens, Lesen & Schreiben). Die Zone muss dort liegen, nicht mehr in der alten DNS Console.',ceP_desec:'Token aus deinem deSEC-Konto.',ceP_duckdns:'Token von der DuckDNS-Startseite. Nur ein Name je Zertifikat.',ceP_hook:'Aufruf: skript present|cleanup _acme-challenge.<domain> <wert>',
 ceAdminHint:'Fürs Webinterface: Der Name muss im Heimnetz auf die LAN-Adresse der Box zeigen (DNS-Eintrag beim Anbieter oder im Router). Das Webinterface bleibt nur aus dem Heimnetz erreichbar. Beim Aufruf über die IP-Adresse warnt der Browser weiterhin. Sicherheitsschlüssel (FIDO2) gelten je Name und müssen unter dem neuen Namen noch einmal angelegt werden.',
 ceCt:'Alle Namen in einem Zertifikat werden öffentlich protokolliert (Certificate Transparency). Mit *.example.org bleibt der einzelne Name verborgen.',
 ceOrder:'Zertifikat ausstellen',ceS_valid:'gültig',ceS_pending:'wartet',ceS_issuing:'wird ausgestellt …',ceS_error:'Fehler',ceS_expiring:'Erneuerung fehlgeschlagen',ceS_expired:'abgelaufen',ceTestB:'Test',ceTestOk:'Test bestanden. Du kannst jetzt das echte Zertifikat ausstellen.',ceReal:'Echtes Zertifikat ausstellen',
 ceUntil:'Gültig bis',ceRenewAt:'Erneuerung ab',ceIss:'Aussteller',ceUsed:'Verwendet für',ceNoUse:'nichts',ceRetry:'Nächster Versuch',ceRenew:'Jetzt erneuern',ceAgain:'Erneut versuchen',ceDelQ:'Zertifikat und Schlüssel löschen? Dienste, die es nutzen, fallen auf ihr bisheriges Zertifikat zurück.',ceOpen:'Webinterface öffnen',
 ceN_h3:'Die Tarnung als HTTPS nutzt jetzt den Namen {n}. Bitte erzeuge die HTTP/3-Links der Geräte neu.',ceN_obfs:'Das Obfuscation-Relay nutzt jetzt den Namen {n}. Das wirkt nach einem Neustart des Dienstes; Geräte brauchen danach den neuen Client-Abschnitt.',ceNoTls:'Das Webinterface läuft ohne TLS (admin.tls: false). Ein Zertifikat dafür hat so keine Wirkung.',ceOff:'aus'});
Object.assign(I18N.en,{ceTab:'Certificates',ceHint:'Let\'s Encrypt certificates for this box. MPVPN issues them, renews them in time by itself and puts them to use without a restart. Keys and credentials are stored encrypted on the box.',
 ceNone:'No certificate yet. Until then the admin UI uses its self-made certificate, which browsers warn about.',ceNew:'New certificate',ceEdit:'Edit certificate',
 ceDom:'Domains (separated by commas)',ceChk:'Check by Let\'s Encrypt',ceDns:'by DNS (no open port needed)',ceHttp:'by HTTP (TCP 80 must reach the box from the internet)',ceProv:'DNS provider',ceHook:'Own script',ceHookP:'Path of the script',ceTok:'API token',ceTokKeep:'stored – leave empty to keep it',
 ceUse:'Use for',ceU_admin:'Admin UI',ceU_h3:'Hide as HTTPS (HTTP/3)',ceU_obfs:'Obfuscation relay',ceTest:'Test only (test certificate, not used anywhere)',ceAdv:'DNS provider not in the list?',ceAlias:'Check through another domain (alias)',
 ceAliasHint:'Create one CNAME at your provider: _acme-challenge.YOUR-DOMAIN points to _acme-challenge.ALIAS. A free name at deSEC (dedyn.io) works well as the alias. After that every renewal runs without your provider.',
 ceP_cloudflare:'Token with the permission “Zone → DNS → Edit” for the zone.',ceP_hetzner:'Token from the Hetzner Console (project → Security → API tokens, read & write). The zone has to be there, not in the old DNS Console.',ceP_desec:'Token from your deSEC account.',ceP_duckdns:'Token from the DuckDNS start page. One name per certificate.',ceP_hook:'Called as: script present|cleanup _acme-challenge.<domain> <value>',
 ceAdminHint:'For the admin UI: the name has to point to the LAN address of the box inside your network (DNS record at the provider or in the router). The admin UI stays reachable from your network only. Opened by IP address, the browser still warns. Security keys (FIDO2) belong to one name and have to be registered again under the new one.',
 ceCt:'All names in a certificate are logged publicly (Certificate Transparency). With *.example.org the individual name stays hidden.',
 ceOrder:'Issue certificate',ceS_valid:'valid',ceS_pending:'waiting',ceS_issuing:'being issued …',ceS_error:'error',ceS_expiring:'renewal failed',ceS_expired:'expired',ceTestB:'test',ceTestOk:'Test passed. You can issue the real certificate now.',ceReal:'Issue real certificate',
 ceUntil:'Valid until',ceRenewAt:'Renewal from',ceIss:'Issuer',ceUsed:'Used for',ceNoUse:'nothing',ceRetry:'Next attempt',ceRenew:'Renew now',ceAgain:'Try again',ceDelQ:'Delete the certificate and its key? Services using it fall back to their previous certificate.',ceOpen:'Open admin UI',
 ceN_h3:'Hiding as HTTPS now uses the name {n}. Please create the HTTP/3 links of the devices again.',ceN_obfs:'The obfuscation relay now uses the name {n}. This applies after a restart of the service; devices then need the new client section.',ceNoTls:'The admin UI runs without TLS (admin.tls: false). A certificate for it has no effect.',ceOff:'off'});
ERR_DE.push([/^certificate: at least one domain is needed$/,'Bitte mindestens eine Domain angeben.'],[/^certificate: at most (\d+) (domains|certificates)$/,'Höchstens $1 Einträge möglich.'],
 [/^certificate: "(.*)" is not a valid domain$/,'„$1“ ist keine gültige Domain.'],[/^certificate: "(.*)" is a local name.*$/,'„$1“ gibt es nur im Heimnetz. Let\'s Encrypt braucht eine öffentliche Domain.'],
 [/^certificate: a wildcard .*$/,'Namen mit *. gehen nur mit der Prüfung per DNS.'],[/^certificate: the API token of the DNS provider is missing$/,'Bitte das API-Token des DNS-Anbieters eintragen.'],[/^certificate: the API token is one line.*$/,'Das API-Token ist eine Zeile ohne Leerzeichen.'],
 [/^certificate: the DNS script needs an absolute path$/,'Der Pfad des Skripts muss mit / beginnen.'],[/^certificate: unknown DNS provider.*$/,'Bitte einen DNS-Anbieter wählen.'],[/^certificate: DuckDNS holds one record only.*$/,'DuckDNS kann nur einen Eintrag speichern: bitte ein Zertifikat je Name.'],[/^certificate: DuckDNS works.*$/,'DuckDNS geht nur für Namen, die auf .duckdns.org enden.'],
 [/^certificate: .* needs a name without \*.*$/,'Für diesen Dienst braucht das Zertifikat auch einen Namen ohne *.'],[/^certificate: there is a real certificate already.*$/,'Hier gibt es schon ein echtes Zertifikat. Zum Testen bitte einen neuen Eintrag anlegen.'],
 [/^certificate: it is being issued right now.*$/,'Das Zertifikat wird gerade ausgestellt. Bitte in ein paar Minuten noch einmal.'],[/^certificate: tried a moment ago.*$/,'Gerade erst versucht. Bitte eine Minute warten.'],[/^certificate: issued less than a day ago.*$/,'Vor weniger als einem Tag ausgestellt. Let\'s Encrypt begrenzt, wie oft das geht.'],
 [/^certificate not found$/,'Das Zertifikat gibt es nicht mehr.'],[/^the HTTP check needs TCP port 80 on this box: .*$/,'Für die Prüfung per HTTP muss TCP-Port 80 auf der Box frei sein. Er ist gerade belegt.'],[/^the certificate management needs the admin database$/,'Die Zertifikatsverwaltung braucht die Admin-Datenbank.'],
 [/^set TXT (\S+): .*HTTP (401|403).*$/,'Der DNS-Anbieter lehnt das API-Token ab (Eintrag $1). Bitte Token und Rechte prüfen.'],[/^set TXT \S+: (cloudflare|hetzner|desec): no (zone|domain).*$/,'Der DNS-Anbieter kennt diese Domain in dem Konto nicht.']);
document.getElementById('nav-certs').textContent=t('ceTab');
const CE={d:null,edit:null,timer:0},CE_P=['cloudflare','hetzner','desec','duckdns','hook'],CE_PN={cloudflare:'Cloudflare',hetzner:'Hetzner',desec:'deSEC',duckdns:'DuckDNS'};
async function renderCerts(el){
  clearInterval(CE.timer);const r=await send('GET','/api/certificates');
  let h='<h2>'+t('ceTab')+'</h2><p class="hint">'+t('ceHint')+'</p>';
  if(!r.ok){el.innerHTML=h+'<p class="err">'+esc(trErr(r.error))+'</p>';return}
  CE.d=r.data;CE.edit=null;
  el.innerHTML=h+'<div id="ce-note" role="status"></div><div id="ce-list"></div><div class="card" id="ce-form" style="margin-top:1rem"></div>';
  ceList();ceForm(null);
  CE.timer=setInterval(async()=>{if(currentTab!=='certs'){clearInterval(CE.timer);return}const x=await send('GET','/api/certificates');if(x.ok&&currentTab==='certs'&&document.getElementById('ce-list')){CE.d=x.data;ceList()}},5000);
}
function ceDay(s){return s?esc(new Date(s).toLocaleDateString()):'–'}
function ceList(){const g=document.getElementById('ce-list'),cs=CE.d.certificates||[];
  if(!cs.length){g.innerHTML='<div class="card"><p class="muted">'+t('ceNone')+'</p></div>';return}
  let h='';
  for(const c of cs){const bad=c.status==='error'||c.status==='expired',cls=c.status==='valid'?'ok':(bad?'bad':'warn'),busy=c.status==='issuing',use=c.use||[],id=esc(c.id);
    h+='<div class="card ce-cert" id="ce-'+id+'"><h3 class="nomono">'+c.domains.map(esc).join(', ')+' <span class="badge '+cls+'">'+t('ceS_'+c.status)+'</span>'+(c.staging?' <span class="badge">'+t('ceTestB')+'</span>':'')+'</h3>';
    if(c.error)h+='<p class="err">'+esc(trErr(c.error))+'</p>';
    if(c.staging&&c.status==='valid')h+='<p class="note">'+t('ceTestOk')+'</p>';
    h+='<table class="kv">';
    if(c.not_after)h+='<tr><th>'+t('ceUntil')+'</th><td>'+ceDay(c.not_after)+'</td></tr><tr><th>'+t('ceRenewAt')+'</th><td>'+ceDay(c.renew_at)+'</td></tr><tr><th>'+t('ceIss')+'</th><td>'+esc(c.issuer)+'</td></tr>';
    if(c.error&&c.next_try)h+='<tr><th>'+t('ceRetry')+'</th><td>'+esc(new Date(c.next_try).toLocaleString())+'</td></tr>';
    h+='<tr><th>'+t('ceChk')+'</th><td>'+(c.challenge==='dns'?'DNS · '+esc(CE_PN[c.provider]||t('ceHook'))+(c.alias?' · '+esc(c.alias):''):'HTTP')+'</td></tr>';
    if(!c.staging)h+='<tr><th>'+t('ceUsed')+'</th><td>'+(use.length?use.map(u=>t('ceU_'+u)+((u==='h3'&&!CE.d.h3.on)||(u==='obfs'&&!CE.d.obfs.on)?' <span class="muted">('+t('ceOff')+')</span>':'')).join(', '):t('ceNoUse'))+'</td></tr>';
    h+='</table>';
    const n=c.domains.find(d=>!d.startsWith('*.'));
    h+='<div class="form-actions start">'+(c.staging&&c.status==='valid'?'<button type="button" class="btn-sm ce-real" onclick="ceReal(\''+id+'\')">'+t('ceReal')+'</button>':'<button type="button" class="btn-sm ce-renew"'+(busy?' disabled':'')+' onclick="ceRenew(\''+id+'\')">'+t(c.error?'ceAgain':'ceRenew')+'</button>');
    h+=' <button type="button" class="btn-sm btn-ghost ce-edit"'+(busy?' disabled':'')+' onclick="ceEdit(\''+id+'\')">'+t('edit')+'</button> <button type="button" class="btn-sm btn-ghost ce-del"'+(busy?' disabled':'')+' onclick="ceDel(\''+id+'\')">'+t('del')+'</button>';
    if(c.status==='valid'&&!c.staging&&use.includes('admin')&&n&&CE.d.admin_port)h+=' <a class="btn-sm btn-ghost" href="https://'+esc(n)+':'+esc(CE.d.admin_port)+'/">'+t('ceOpen')+'</a>';
    h+=' <span id="ce-msg-'+id+'" role="status"></span></div></div>'}
  g.innerHTML=h}
function ceForm(c){CE.edit=c;const f=document.getElementById('ce-form'),o=c||{domains:[],challenge:'dns',provider:'cloudflare',use:['admin']},use=o.use||[];
  const opt=(v,cur,l)=>'<option value="'+v+'"'+(v===cur?' selected':'')+'>'+esc(l)+'</option>';
  let h='<h3 class="nomono">'+t(c?'ceEdit':'ceNew')+'</h3><form class="form-grid two" onsubmit="return ceSave(event)">';
  h+='<label class="full"><span>'+t('ceDom')+'</span><input id="ce-dom" value="'+esc(o.domains.join(', '))+'" placeholder="box.example.org, *.example.org" spellcheck="false" autocapitalize="off"></label>';
  h+='<label><span>'+t('ceChk')+'</span><select id="ce-chk" onchange="ceShow()">'+opt('dns',o.challenge,t('ceDns'))+opt('http',o.challenge,t('ceHttp'))+'</select></label>';
  h+='<label class="ce-dns"><span>'+t('ceProv')+'</span><select id="ce-prov" onchange="ceShow()">'+CE_P.map(p=>opt(p,o.provider,CE_PN[p]||t('ceHook'))).join('')+'</select></label>';
  h+='<label class="full ce-dns ce-tok"><span>'+t('ceTok')+'</span><input id="ce-tok" type="password" autocomplete="new-password" placeholder="'+(o.token_set?esc(t('ceTokKeep')):'')+'"></label>';
  h+='<label class="full ce-dns ce-hk"><span>'+t('ceHookP')+'</span><input id="ce-hook" value="'+esc(o.hook||'')+'" placeholder="/etc/mpvpn/dns-hook.sh"></label>';
  h+='<p class="hint full ce-dns" id="ce-phint"></p>';
  h+='<details class="full ce-dns"'+(o.alias?' open':'')+'><summary>'+t('ceAdv')+'</summary><p class="hint">'+t('ceAliasHint')+'</p><label><span>'+t('ceAlias')+'</span><input id="ce-alias" value="'+esc(o.alias||'')+'" placeholder="meinebox.dedyn.io" spellcheck="false"></label></details>';
  h+='<div class="full"><div class="muted small">'+t('ceUse')+'</div><div class="vl-ups">';
  for(const u of ['admin','h3','obfs']){if(u==='obfs'&&!CE.d.obfs.built_in)continue;h+='<label class="vl-chip"><input type="checkbox" class="ce-use" value="'+u+'"'+(use.includes(u)?' checked':'')+'>'+t('ceU_'+u)+'</label>'}
  h+='</div></div>';
  if(!CE.d.admin_tls)h+='<div class="warnbox full">'+t('ceNoTls')+'</div>';
  if(!c||c.staging)h+='<div class="full"><label class="vl-chip"><input type="checkbox" id="ce-test"'+(o.staging?' checked':'')+'>'+t('ceTest')+'</label></div>';
  h+='<p class="hint full">'+t('ceAdminHint')+'</p><p class="hint full">'+t('ceCt')+'</p>';
  h+='<div class="form-actions start full"><button class="btn" type="submit" id="ce-save">'+t(c?'save':'ceOrder')+'</button>'+(c?' <button type="button" class="btn-sm btn-ghost" onclick="ceForm(null)">'+t('cancel')+'</button>':'')+' <span id="ce-msg" role="status"></span></div></form>';
  f.innerHTML=h;ceShow()}
function ceShow(){const v=i=>document.getElementById(i).value,dns=v('ce-chk')==='dns',p=v('ce-prov');
  document.querySelectorAll('#ce-form .ce-dns').forEach(e=>{e.hidden=!dns||(e.classList.contains('ce-tok')&&p==='hook')||(e.classList.contains('ce-hk')&&p!=='hook');e.style.display=e.hidden?'none':''});
  document.getElementById('ce-phint').textContent=t('ceP_'+p)}
function ceEdit(id){const c=CE.d.certificates.find(x=>x.id===id);if(!c)return;ceForm(c);const f=document.getElementById('ce-form');if(f.scrollIntoView)f.scrollIntoView({behavior:'smooth'})}
async function cePost(b,m){const r=await send('POST','/api/certificates',b);if(!r.ok){msg(m,trErr(r.error));return false}
  const n=(r.data.notes||[]).map(x=>x.startsWith('rw_h3_domain=')?t('ceN_h3').replace('{n}',x.slice(13)):(x.startsWith('obfs_domain=')?t('ceN_obfs').replace('{n}',x.slice(12)):'')).filter(Boolean);
  await renderCerts(document.getElementById('app'));const g=document.getElementById('ce-note');if(g&&n.length)g.innerHTML=n.map(x=>'<div class="warnbox">'+esc(x)+'</div>').join('');return true}
async function ceSave(e){e.preventDefault();const v=i=>document.getElementById(i).value.trim(),b=document.getElementById('ce-save'),dns=v('ce-chk')==='dns',ts=document.getElementById('ce-test');
  const body={id:CE.edit?CE.edit.id:'',domains:[v('ce-dom')],challenge:v('ce-chk'),provider:dns?v('ce-prov'):'',hook:dns?v('ce-hook'):'',alias:dns?v('ce-alias'):'',token:dns?v('ce-tok'):'',staging:!!(ts&&ts.checked),use:[...document.querySelectorAll('.ce-use')].filter(x=>x.checked).map(x=>x.value)};
  b.disabled=true;if(!(await cePost(body,'ce-msg')))b.disabled=false;return false}
async function ceReal(id){const c=CE.d.certificates.find(x=>x.id===id);if(!c)return;
  await cePost({id,domains:c.domains,challenge:c.challenge,provider:c.provider||'',hook:c.hook||'',alias:c.alias||'',token:'',staging:false,use:c.use||[]},'ce-msg-'+id)}
async function ceRenew(id){const r=await send('POST','/api/certificates/renew',{id});if(!r.ok){msg('ce-msg-'+id,trErr(r.error));return}const x=await send('GET','/api/certificates');if(x.ok){CE.d=x.data;ceList()}}
async function ceDel(id){if(!(await ask(t('ceDelQ'),t('askDel'))))return;const r=await send('DELETE','/api/certificates?id='+encodeURIComponent(id));if(!r.ok){msg('ce-msg-'+id,trErr(r.error));return}renderCerts(document.getElementById('app'))}
`
