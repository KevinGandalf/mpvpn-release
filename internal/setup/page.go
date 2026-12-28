package setup

const pinPageHTML = `<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MPVPN Setup – PIN</title>
<style>
:root { --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --acc:#38bdf8; }
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,sans-serif;background:var(--bg);color:var(--text);min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1.25rem}
.card{background:var(--card);border-radius:16px;padding:1.5rem;max-width:420px;width:100%;position:relative}
.logo{display:block;height:88px;width:auto;margin:0 auto 1rem}
.langsw{display:flex;gap:4px;position:absolute;top:12px;right:12px}
.langsw button{background:#334155;color:var(--text);border:0;border-radius:6px;padding:.25rem .55rem;font-weight:700;cursor:pointer;font-size:.75rem}
.langsw button.on{background:var(--acc);color:#0f172a}
h1{font-size:1.3rem;margin-bottom:.4rem}
p{color:var(--muted);margin-bottom:1rem;line-height:1.45}
label{display:block;font-size:.8rem;color:var(--muted);margin-bottom:.3rem}
input{width:100%;padding:.7rem .8rem;border-radius:8px;border:1px solid #334155;background:#0b1220;color:var(--text);font-size:1.2rem;letter-spacing:.2em;text-transform:uppercase}
button{margin-top:1rem;width:100%;background:var(--acc);color:#0f172a;border:0;border-radius:8px;padding:.7rem 1rem;font-weight:700;cursor:pointer}
code{color:var(--acc)}
</style>
</head>
<body>
<form class="card" method="get" action="/">
  <div class="langsw" id="langbar"></div>
  <img class="logo" src="/logo.png" alt="MPVPN">
  <h1 id="ph"></h1>
  <p id="pp"></p>
  <p><code>journalctl -u mpvpn -n 50</code></p>
  <label id="pl"></label>
  <input name="pin" required autofocus autocomplete="one-time-code" placeholder="ABCD1234">
  <button type="submit" id="pb"></button>
</form>
<script>
function lang(){return localStorage.getItem('mpvpn-lang')||((navigator.language||'').toLowerCase().startsWith('de')?'de':'en')}
function setLang(l){localStorage.setItem('mpvpn-lang',l);location.reload()}
const I18N={de:{h:'MPVPN Ersteinrichtung',p:'PIN steht in der Konsole bzw. im Journal:',l:'Setup-PIN',b:'Weiter'},en:{h:'MPVPN first-run setup',p:'PIN is in the console / journal:',l:'Setup PIN',b:'Continue'}};
function t(k){return (I18N[lang()]||I18N.en)[k]}
document.documentElement.lang=lang();
const L=lang();
document.getElementById('langbar').innerHTML='<button type="button" class="'+(L==='de'?'on':'')+'" onclick="setLang(\'de\')">DE</button><button type="button" class="'+(L==='en'?'on':'')+'" onclick="setLang(\'en\')">EN</button>';
ph.textContent=t('h');pp.textContent=t('p');pl.textContent=t('l');pb.textContent=t('b');
</script>
</body>
</html>`

const pageHTML = `<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MPVPN Setup</title>
<style>
:root { --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --acc:#38bdf8; --bad:#ef4444; }
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,sans-serif;background:var(--bg);color:var(--text);padding:1.25rem;line-height:1.45}
h1{font-size:1.4rem;margin-bottom:.25rem}
.muted{color:var(--muted);margin-bottom:1rem}
.card{background:var(--card);border-radius:12px;padding:1rem;margin-bottom:1rem}
label{display:block;font-size:.8rem;color:var(--muted);margin:.6rem 0 .2rem}
input,select,textarea{width:100%;padding:.5rem .6rem;border-radius:8px;border:1px solid #334155;background:#0b1220;color:var(--text)}
textarea{min-height:90px;font-family:ui-monospace,monospace;font-size:.85rem;box-sizing:border-box}
textarea.u-conf{min-height:200px;line-height:1.5;white-space:pre;overflow-x:auto}
.muted{color:var(--muted,#94a3b8);font-weight:400}
input[type=radio],input[type=checkbox]{width:auto;padding:0;margin:0;accent-color:var(--acc)}
.radios{display:flex;flex-wrap:wrap;align-items:center;gap:.4rem 1.1rem;margin:.4rem 0}
.radios label{display:flex;align-items:center;gap:.35rem;margin:0;font-size:.9rem;color:var(--text);cursor:pointer}
.row{display:grid;gap:.6rem;grid-template-columns:repeat(auto-fit,minmax(160px,1fr))}
button{background:var(--acc);color:#0f172a;border:0;border-radius:8px;padding:.6rem 1rem;font-weight:700;cursor:pointer}
button.ghost{background:#334155;color:var(--text);margin-right:.4rem}
.err{color:var(--bad);margin-top:.6rem}
.ok{color:#22c55e}
.uplink{border:1px dashed #334155;border-radius:8px;padding:.7rem;margin-top:.6rem}
button.rm{margin-top:.5rem;font-size:.8rem}
.u-check{margin-top:.4rem;font-size:.85rem}
.chk-head{font-weight:600;margin:.3rem 0}
.chk-head.good{color:#4ade80}.chk-head.bad{color:#f87171}
ul.chk{list-style:none;padding:0;margin:.2rem 0}
ul.chk li{margin:.2rem 0;line-height:1.35}
ul.chk li.error{color:#fca5a5}ul.chk li.warn{color:#fcd34d}ul.chk li.fixed{color:#93c5fd}ul.chk li.info{color:#94a3b8}
ul.chk small{color:#cbd5e1}
.pin{font-size:1.4rem;letter-spacing:.2em;font-weight:700;color:var(--acc)}
.top{display:flex;align-items:center;justify-content:space-between;gap:1rem;margin-bottom:.5rem}
.brand{display:flex;align-items:center;gap:.85rem}
.brand img{height:64px;width:auto}
.langsw{display:flex;gap:4px}
.langsw button{background:#334155;color:var(--text);border:0;border-radius:6px;padding:.25rem .55rem;font-weight:700;cursor:pointer;font-size:.75rem}
.langsw button.on{background:var(--acc);color:#0f172a}
</style>
</head>
<body>
<div class="top"><div class="brand"><img src="/logo.png" alt="MPVPN"><h1 id="t-h">MPVPN</h1></div><div class="langsw" id="langbar"></div></div>
<p class="muted" id="t-intro"></p>
<p class="pin">PIN {{PIN}}</p>
<form id="f">
<div class="card">
  <h2 id="t-vault"></h2>
  <p class="muted" id="t-vaultp"></p>
  <div class="radios">
    <span id="t-len"></span>
    <label><input type="radio" name="pwlen" value="64" checked> 64</label>
    <label><input type="radio" name="pwlen" value="128"> 128</label>
    <label><input type="radio" name="pwlen" value="256"> 256</label>
    <label><input type="radio" name="pwlen" value="512"> 512</label>
  </div>
  <p style="margin:.6rem 0"><button type="button" class="ghost" id="genpw"></button>
     <button type="button" class="ghost" id="copypw"></button></p>
  <label id="t-pw"></label>
  <textarea id="password" required minlength="8" style="min-height:70px;word-break:break-all">{{PASSWORD}}</textarea>
  <label id="t-pw2"></label>
  <textarea id="password2" required minlength="8" style="min-height:70px;word-break:break-all">{{PASSWORD}}</textarea>
</div>
<div class="card">
  <h2 id="t-admin"></h2>
  <p class="muted" id="t-adminp"></p>
  <p style="margin:.6rem 0"><button type="button" class="ghost" id="genadmin"></button>
     <button type="button" class="ghost" id="copyadmin"></button></p>
  <label id="t-apw"></label>
  <textarea id="admin_password" required minlength="8" style="min-height:70px;word-break:break-all">{{ADMIN_PASSWORD}}</textarea>
  <label id="t-apw2"></label>
  <textarea id="admin_password2" required minlength="8" style="min-height:70px;word-break:break-all">{{ADMIN_PASSWORD}}</textarea>
</div>
<div class="card">
  <h2 id="t-tun"></h2>
  <div class="row">
    <div><label>TUN Name</label><input id="tun_name" value="mpvpn0"></div>
    <div><label>MTU</label><input id="tun_mtu" type="number" value="1420"></div>
    <div><label id="t-addr"></label><input id="tun_address" value="10.99.0.1/24"></div>
    <div><label id="t-strat"></label>
      <select id="strategy">
        <option>sticky</option><option>wrr</option><option>leastconn</option>
        <option>lowest-rtt</option><option>failover</option><option>bandwidth</option>
      </select>
    </div>
  </div>
  <label style="margin-top:.8rem;display:flex;gap:.5rem;align-items:center">
    <input id="capture_default_route" type="checkbox" style="width:auto">
    <span id="t-cap"></span>
  </label>
  <div class="row">
    <div><label id="t-listen"></label><input id="listen" value="127.0.0.1:8080"></div>
    <div><label>listen_token</label><input id="listen_token" placeholder="optional"></div>
  </div>
</div>
<div class="card">
  <h2>DNS</h2>
  <p class="muted" id="t-dnsp" style="font-size:.9rem"></p>
  <div class="row">
    <div><label id="t-dnslocal"></label><input id="dns_local" value="{{DNS_LOCAL}}"></div>
    <div><label>Tunnel</label><input id="dns_tunnel" value="1.1.1.1:53"></div>
  </div>
</div>
<div class="card">
  <h2>Uplinks</h2>
  <div id="uplinks"></div>
  <p style="margin-top:.7rem"><button type="button" class="ghost" onclick="addUplink()">+ Uplink</button></p>
</div>
<div class="card">
  <h2 id="t-rules"></h2>
  <div id="rules"></div>
  <p style="margin-top:.7rem"><button type="button" class="ghost" id="t-addrule" onclick="addRule()"></button></p>
</div>
<div class="card">
  <h2 id="t-lists"></h2>
  <p style="color:var(--muted);font-size:.9rem;margin-bottom:.6rem" id="t-listsp"></p>
  <div id="lists"></div>
  <p style="margin-top:.7rem"><button type="button" class="ghost" id="t-addlist" onclick="addList()"></button></p>
</div>
<p><button type="submit" id="t-save"></button></p>
<p id="msg" class="err"></p>
</form>
<script>
function lang(){return localStorage.getItem('mpvpn-lang')||((navigator.language||'').toLowerCase().startsWith('de')?'de':'en')}
function setLang(l){localStorage.setItem('mpvpn-lang',l);location.reload()}
const I18N={
 de:{h:'MPVPN Ersteinrichtung',intro:'Läuft nur einmal. Nach Speichern startet der Dienst neu; der Wizard kommt nicht wieder (auch nicht nach Reboot).',vault:'Vault-Passwort',vaultp:'Generator (A–Z a–z 0–9), damit systemd vault.env beim Boot lesen kann. Zusätzlich im Passwortmanager sichern. Danach öffnet der Dienst den Vault allein über /etc/mpvpn/vault.env.',len:'Länge:',gen:'Neu erzeugen',copy:'Kopieren',copied:'Kopiert',pw:'Passwort',pw2:'Wiederholen',tun:'TUN & Strategie',cap:'Default-Route über MPVPN (Kernel sieht nur mpvpn0). WG-Endpunkte bleiben auf dem WAN. IPv6 wird komplett blockiert (kein Leak). SSH kann kurz reißen.',save:'Verschlüsseln & speichern',keys:'Schlüssel erzeugen',opt:'optional',ipAuto:'leer = aus Address der .conf',wgconf:'WireGuard-Konfiguration (Datei des Anbieters im wg-quick-Format oder UAPI-Text; nur IPv4)',keysDone:'Privatkey gesetzt – our_public_key dem Peer geben, public_key + endpoint eintragen',ok:'Fertig. Vault gespeichert – Dienst startet neu, Wizard ist aus.',admin:'Admin-UI Passwort',adminp:'Login für https://<host>:8443. Getrennt vom Vault-Passwort. Wird als Hash in den Vault geschrieben.',apw:'Admin-Passwort',apw2:'Wiederholen',addr:'Adresse',strat:'Strategie',listen:'Status-Listen',dnslocal:'Lokal',dnstun:'Tunnel',dnsp:'Lokal = DNS-Server von MPVPN; Anfragen gehen durch den Tunnel. Damit Domain-Regeln und Listen greifen, muss /etc/resolv.conf auf diese Adresse zeigen (Port 53).',rules:'Regeln (optional)',addrule:'+ Regel',lists:'Listen',listsp:'Eine Liste = ein Tunnel. Domains und IPs, eine pro Zeile. Regeln gewinnen vor Listen.',addlist:'+ Liste',ldom:'Domains (eine pro Zeile)',remove:'✕ Entfernen',applyClean:'Bereinigte Fassung übernehmen',lip:'IPs / CIDR (eine pro Zeile)'},
 en:{h:'MPVPN first-run setup',intro:'Runs once. After save the service restarts and this wizard will not return (including after reboot).',vault:'Vault password',vaultp:'Generator (A–Z a–z 0–9) so systemd can read vault.env on boot. Also store it in a password manager. After this the service unlocks the vault from /etc/mpvpn/vault.env alone.',len:'Length:',gen:'Generate',copy:'Copy',copied:'Copied',pw:'Password',pw2:'Repeat',tun:'TUN & strategy',cap:'Send default route into MPVPN (kernel sees only mpvpn0). WG endpoints stay on the WAN. IPv6 is blocked entirely (no leak). SSH may drop briefly.',save:'Encrypt & save',keys:'Generate keys',opt:'optional',ipAuto:'empty = from the .conf Address',wgconf:'WireGuard configuration (provider file in wg-quick format or UAPI text; IPv4 only)',keysDone:'Private key set – give our_public_key to the peer, fill public_key + endpoint',ok:'Done. Vault saved – service restarts, wizard stays off.',admin:'Admin UI password',adminp:'Login for https://<host>:8443. Separate from the vault password. Stored as a hash in the vault.',apw:'Admin password',apw2:'Repeat',addr:'Address',strat:'Strategy',listen:'Status listen',dnslocal:'Local',dnstun:'Tunnel',dnsp:'Local = MPVPN\'s DNS server; queries go through the tunnel. For domain rules and lists to match, /etc/resolv.conf must point to this address (port 53).',rules:'Rules (optional)',addrule:'+ Rule',lists:'Lists',listsp:'One list = one tunnel. Domains and IPs, one per line. Rules win over lists.',addlist:'+ List',ldom:'Domains (one per line)',remove:'✕ Remove',applyClean:'Use the cleaned-up version',lip:'IPs / CIDR (one per line)'}
};
function t(k){return (I18N[lang()]||I18N.en)[k]}
document.documentElement.lang=lang();
const L=lang();
document.getElementById('langbar').innerHTML='<button type="button" class="'+(L==='de'?'on':'')+'" onclick="setLang(\'de\')">DE</button><button type="button" class="'+(L==='en'?'on':'')+'" onclick="setLang(\'en\')">EN</button>';
document.getElementById('t-h').textContent=t('h');
document.getElementById('t-intro').textContent=t('intro');
document.getElementById('t-vault').textContent=t('vault');
document.getElementById('t-vaultp').textContent=t('vaultp');
document.getElementById('t-len').textContent=t('len');
document.getElementById('genpw').textContent=t('gen');
document.getElementById('copypw').textContent=t('copy');
document.getElementById('t-pw').textContent=t('pw');
document.getElementById('t-pw2').textContent=t('pw2');
document.getElementById('t-tun').textContent=t('tun');
document.getElementById('t-cap').textContent=t('cap');
document.getElementById('t-admin').textContent=t('admin');
document.getElementById('t-adminp').textContent=t('adminp');
document.getElementById('t-apw').textContent=t('apw');
document.getElementById('t-apw2').textContent=t('apw2');
document.getElementById('genadmin').textContent=t('gen');
document.getElementById('copyadmin').textContent=t('copy');
document.getElementById('t-save').textContent=t('save');
['addr','strat','listen','dnsp','dnslocal','rules','addrule','lists','listsp','addlist'].forEach(k=>{document.getElementById('t-'+k).textContent=t(k)});
const PIN = '{{PIN}}';
const q = '?pin=' + encodeURIComponent(PIN);
// Checks a pasted configuration on the box and shows problems with hints.
async function checkConf(el) {
  const box = el.querySelector('.u-check');
  const ta = el.querySelector('.u-conf');
  if (!ta.value.trim()) { box.innerHTML = ''; return null; }
  let rep;
  try {
    const r = await fetch('/api/checkconf'+q, {method:'POST', headers:{'Content-Type':'application/json','X-Setup-Pin':PIN}, body: JSON.stringify({conf: ta.value})});
    rep = await r.json();
    if (!r.ok) throw new Error(rep.error || r.statusText);
  } catch (e) { box.textContent = e.message; return null; }
  const de = lang() === 'de';
  const esc = x => String(x).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
  const icon = {fixed:'🔧', error:'✗', warn:'⚠', info:'ℹ'};
  const errs = rep.issues.filter(i => i.level === 'error').length;
  let h = '<div class="chk-head '+(errs ? 'bad' : 'good')+'">';
  if (errs) h += esc(de ? errs+' Problem'+(errs>1?'e':'')+' in der Konfiguration' : errs+' problem'+(errs>1?'s':'')+' in the configuration');
  else {
    const parts = [];
    if (rep.local_ip) parts.push((de?'Adresse ':'address ')+rep.local_ip);
    if (rep.endpoint) parts.push('Server '+rep.endpoint);
    if (rep.dns && rep.dns.length) parts.push('DNS '+rep.dns.join(', '));
    if (rep.amneziawg) parts.push('AmneziaWG');
    h += '✓ '+esc((de?'Konfiguration in Ordnung':'Configuration OK')+(parts.length?' – '+parts.join(' · '):''));
  }
  h += '</div><ul class="chk">';
  for (const i of rep.issues) {
    const txt = de ? i.de : i.en, hint = de ? i.hint_de : i.hint_en;
    h += '<li class="'+i.level+'"><span>'+icon[i.level]+'</span> '+esc(txt)+(hint ? '<br><small>→ '+esc(hint)+'</small>' : '')+'</li>';
  }
  h += '</ul>';
  if (rep.changed && rep.clean) h += '<button type="button" class="ghost chk-apply">'+esc(t('applyClean'))+'</button>';
  box.innerHTML = h;
  const ap = box.querySelector('.chk-apply');
  if (ap) ap.onclick = () => { ta.value = rep.clean; checkConf(el); };
  const ip = el.querySelector('.u-ip');
  ip.placeholder = rep.local_ip ? (de ? 'aus Datei: ' : 'from file: ')+rep.local_ip : t('ipAuto');
  return rep;
}
// Every card (uplink, rule, list) gets a remove button.
function removable(el) {
  const b = document.createElement('button');
  b.type = 'button';
  b.className = 'ghost rm';
  b.textContent = t('remove');
  b.onclick = () => el.remove();
  el.appendChild(b);
  return el;
}
function addUplink(d={}) {
  const el = document.createElement('div');
  el.className = 'uplink';
  el.innerHTML = '<div class="row">'+
    '<div><label>Name</label><input class="u-name" value="'+(d.name||'wg-de')+'"></div>'+
    '<div><label>Weight</label><input class="u-weight" type="number" value="'+(d.weight||100)+'"></div>'+
    '<div><label>local_ip <span class="muted">('+t('opt')+')</span></label><input class="u-ip" value="'+(d.ip||'')+'" placeholder="'+t('ipAuto')+'" spellcheck="false"></div></div>'+
    '<label>'+t('wgconf')+'</label><textarea class="u-conf" rows="10" spellcheck="false" placeholder="[Interface]&#10;PrivateKey = …&#10;Address = 10.64.0.2/32&#10;&#10;[Peer]&#10;PublicKey = …&#10;AllowedIPs = 0.0.0.0/0&#10;Endpoint = 1.2.3.4:51820">'+(d.conf||'')+'</textarea>'+
    '<div class="u-check" aria-live="polite"></div>'+
    '<p style="margin-top:.4rem"><button type="button" class="ghost gen">'+t('keys')+'</button></p>';
  const ta0 = el.querySelector('.u-conf');
  let tmr;
  ta0.addEventListener('input', () => { clearTimeout(tmr); tmr = setTimeout(() => checkConf(el), 400); });
  el.querySelector('.gen').onclick = async () => {
    const r = await fetch('/api/wgkey'+q);
    const k = await r.json();
    const ta = el.querySelector('.u-conf');
    if (!ta.value.trim() || /^\s*\[(interface|peer)\]/im.test(ta.value)) {
      // wg-quick: set PrivateKey in [Interface], note our public key for the peer
      let txt = ta.value.trim() ? ta.value : '[Interface]\nPrivateKey =\nAddress = \n\n[Peer]\nPublicKey = \nAllowedIPs = 0.0.0.0/0\nEndpoint = ';
      txt = txt.replace(/^# our public key:.*\n?/m, '');
      if (/^\s*PrivateKey\s*=.*$/im.test(txt)) txt = txt.replace(/^\s*PrivateKey\s*=.*$/im, 'PrivateKey = '+k.private_key);
      else txt = txt.replace(/^\s*\[Interface\]\s*$/im, '[Interface]\nPrivateKey = '+k.private_key);
      ta.value = '# our public key: '+k.public_key+' (give this to the peer)\n'+txt;
      el.querySelector('.gen').textContent = t('keysDone');
      checkConf(el);
      return;
    }
    let lines = (ta.value||'').split('\n').filter(l => !l.startsWith('# our_public_key='));
    const set = (key, val) => {
      const i = lines.findIndex(l => l.startsWith(key+'='));
      if (i>=0) lines[i] = key+'='+val; else lines.unshift(key+'='+val);
    };
    set('private_key', k.private_key);
    lines.splice(1, 0, '# our_public_key='+k.public_key+' (give this to the peer)');
    if (!lines.some(l => l.startsWith('public_key='))) lines.splice(2, 0, 'public_key=PEER_PUBLIC_KEY');
    ta.value = lines.join('\n');
    el.querySelector('.gen').textContent = t('keysDone');
  };
  document.getElementById('uplinks').appendChild(removable(el));
}
function addRule() {
  const el = document.createElement('div');
  el.className = 'uplink';
  el.innerHTML = '<div class="row">'+
    '<div><label>Domain</label><input class="r-domain" placeholder="*.netflix.com"></div>'+
    '<div><label>dst_ip</label><input class="r-ip" placeholder="8.8.8.8"></div>'+
    '<div><label>Port</label><input class="r-port" type="number" value="0"></div>'+
    '<div><label>Uplink</label><input class="r-up" placeholder="wg-de"></div></div>';
  document.getElementById('rules').appendChild(removable(el));
}
function addList() {
  const el = document.createElement('div');
  el.className = 'uplink';
  el.innerHTML = '<div class="row">'+
    '<div><label>Name</label><input class="l-name" placeholder="streaming"></div>'+
    '<div><label>Uplink</label><input class="l-up" placeholder="wg-nl"></div></div>'+
    '<label>'+t('ldom')+'</label><textarea class="l-dom" placeholder="*.netflix.com"></textarea>'+
    '<label>'+t('lip')+'</label><textarea class="l-ip" placeholder="8.8.8.8"></textarea>';
  document.getElementById('lists').appendChild(removable(el));
}
addUplink();
addList();
document.getElementById('genpw').onclick = async () => {
  const n = document.querySelector('input[name=pwlen]:checked').value;
  const r = await fetch('/api/password'+q+'&n='+n);
  const d = await r.json();
  if (!r.ok) { alert(d.error||'generator failed'); return; }
  password.value = d.password;
  password2.value = d.password;
};
document.getElementById('copypw').onclick = async () => {
  await navigator.clipboard.writeText(password.value);
  document.getElementById('copypw').textContent = t('copied');
};
document.getElementById('genadmin').onclick = async () => {
  const r = await fetch('/api/password'+q+'&n=64');
  const d = await r.json();
  if (!r.ok) { alert(d.error||'generator failed'); return; }
  admin_password.value = d.password;
  admin_password2.value = d.password;
};
document.getElementById('copyadmin').onclick = async () => {
  await navigator.clipboard.writeText(admin_password.value);
  document.getElementById('copyadmin').textContent = t('copied');
};
document.querySelectorAll('input[name=pwlen]').forEach(el => el.onchange = () => document.getElementById('genpw').click());
document.getElementById('f').onsubmit = async (e) => {
  e.preventDefault();
  const msg = document.getElementById('msg');
  msg.textContent = '';
  const uplinks = [...document.querySelectorAll('#uplinks .uplink')].map(el => ({
    name: el.querySelector('.u-name').value,
    weight: Number(el.querySelector('.u-weight').value),
    local_ip: el.querySelector('.u-ip').value,
    conf: el.querySelector('.u-conf').value,
  }));
  const rules = [...document.querySelectorAll('#rules .uplink')].map(el => ({
    domain: el.querySelector('.r-domain').value,
    dst_ip: el.querySelector('.r-ip').value,
    dst_port: Number(el.querySelector('.r-port').value)||0,
    uplink: el.querySelector('.r-up').value,
  }));
  const lists = [...document.querySelectorAll('#lists .uplink')].map(el => ({
    name: el.querySelector('.l-name').value,
    uplink: el.querySelector('.l-up').value,
    domains: (el.querySelector('.l-dom').value||'').split('\n').map(s=>s.trim()).filter(Boolean),
    ips: (el.querySelector('.l-ip').value||'').split('\n').map(s=>s.trim()).filter(Boolean),
  }));
  const body = {
    password: password.value, password2: password2.value,
    admin_password: admin_password.value, admin_password2: admin_password2.value,
    tun_name: tun_name.value, tun_mtu: Number(tun_mtu.value), tun_address: tun_address.value,
    capture_default_route: capture_default_route.checked,
    strategy: strategy.value, listen: listen.value, listen_token: listen_token.value,
    dns_local: dns_local.value, dns_tunnel: dns_tunnel.value, uplinks, rules, lists,
  };
  try {
    const r = await fetch('/api/save'+q, {method:'POST', headers:{'Content-Type':'application/json','X-Setup-Pin':PIN}, body: JSON.stringify(body)});
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || r.statusText);
    msg.className = 'ok';
    msg.textContent = t('ok');
  } catch (err) {
    msg.className = 'err';
    msg.textContent = trErr(err.message);
    document.querySelectorAll('#uplinks .uplink').forEach(el => checkConf(el));
  }
};
// German texts for the server's error messages (the server answers in English).
const ERR_DE = [
  [/^uplink (\S+): name missing$/, 'Uplink $1: Name fehlt.'],
  [/^uplink (\S+): WireGuard configuration missing$/, 'Uplink $1: WireGuard-Konfiguration fehlt – Datei des Anbieters einfügen.'],
  [/^uplink (\S+): local_ip missing or invalid.*$/, 'Uplink $1: Keine IPv4-Adresse gefunden. Die Konfiguration braucht im [Interface] eine Zeile „Address = 10.x.x.x/32“ (die Adresse, die der Anbieter zu diesem Schlüssel vergeben hat) – oder die Adresse in das Feld local_ip eintragen.'],
  [/^passwords do not match$/, 'Die Vault-Passwörter stimmen nicht überein.'],
  [/^admin passwords do not match$/, 'Die Admin-Passwörter stimmen nicht überein.'],
  [/^vault password must be at least 8 characters$/, 'Das Vault-Passwort braucht mindestens 8 Zeichen.'],
];
function trErr(m) {
  if (lang() !== 'de') return m;
  for (const [re, de] of ERR_DE) if (re.test(m)) return m.replace(re, de);
  const u = m.match(/^uplink (\S+): /);
  if (u) return 'Uplink '+u[1]+': Konfiguration fehlerhaft – siehe Hinweise unter der Konfiguration.';
  return m;
}
</script>
</body>
</html>`
