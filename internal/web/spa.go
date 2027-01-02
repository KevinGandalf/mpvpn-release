package web

import (
	"fmt"
	"net/http"
)

func (s *AdminServer) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, loginPageHTML)
}

func (s *AdminServer) handleSetupPage(w http.ResponseWriter, r *http.Request) {
	// Once an admin password exists the setup form can only fail (409):
	// send the visitor to the UI (or the login, via the auth middleware).
	if s.auth != nil && s.auth.HasPassword() {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, setupPageHTML)
}

func (s *AdminServer) handleSPA(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, spaHTML)
}

const themeCSS = `
:root{--bg:#0f172a;--card:#1e293b;--text:#e2e8f0;--muted:#94a3b8;--border:#334155;--accent:#38bdf8;--green:#22c55e;--red:#ef4444}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);line-height:1.5}
.langsw{display:flex;gap:4px}
.langsw button{background:#334155;color:var(--text);border:0;border-radius:6px;padding:.25rem .55rem;font-weight:700;cursor:pointer;font-size:.75rem}
.langsw button.on{background:var(--accent);color:#0f172a}
.langsw.fixed{position:fixed;top:12px;right:12px;z-index:300}
`

const langJS = `
function lang(){return localStorage.getItem('mpvpn-lang')||((navigator.language||'').toLowerCase().startsWith('de')?'de':'en')}
function setLang(l){localStorage.setItem('mpvpn-lang',l);location.reload()}
function t(k){const L=I18N[lang()]||I18N.en;return L[k]||I18N.en[k]||k}
function langBar(fixed){const l=lang();return '<div class="langsw'+(fixed?' fixed':'')+'"><button type="button" class="'+(l==='de'?'on':'')+'" onclick="setLang(\'de\')">DE</button><button type="button" class="'+(l==='en'?'on':'')+'" onclick="setLang(\'en\')">EN</button></div>'}
`

const loginPageHTML = `<!DOCTYPE html>
<html><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MPVPN</title>
<style>` + themeCSS + `
.login-box{max-width:380px;margin:10vh auto;padding:2rem;background:var(--card);border-radius:16px;border:1px solid var(--border)}
.login-box img.logo{display:block;height:96px;width:auto;margin:0 auto 1rem}
.login-box h1{margin-bottom:1.5rem;text-align:center;color:var(--accent)}
input[type=password]{width:100%;padding:.75rem 1rem;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font-size:1rem;margin-bottom:1rem}
input:focus{outline:none;border-color:var(--accent)}
.btn{width:100%;padding:.75rem;border:none;border-radius:8px;background:var(--accent);color:#0f172a;font-weight:600;font-size:1rem;cursor:pointer}
.error{color:var(--red);font-size:.85rem;margin-bottom:1rem;display:none}
</style></head><body>
<script>` + langJS + `
const I18N={
 de:{title:'MPVPN Login',ph:'Admin-Passwort',btn:'Anmelden',err:'Fehler',tf:'Zweiter Faktor',tfCode:'6-stelliger Code aus der App',tfBtn:'Bestätigen',tfKey:'Mit Sicherheitsschlüssel anmelden',tfOr:'oder',tfNoKey:'Dieser Browser unterstützt keine Sicherheitsschlüssel.'},
 en:{title:'MPVPN Login',ph:'Admin password',btn:'Sign in',err:'Error',tf:'Second factor',tfCode:'6-digit code from your app',tfBtn:'Verify',tfKey:'Use a security key',tfOr:'or',tfNoKey:'This browser has no security-key support.'}
};
document.documentElement.lang=lang();
function trLogin(m){m=String(m||'');if(lang()!=='de')return m;return m.replace(/^invalid password$/,'Falsches Passwort.').replace(/^too many attempts, locked for (.*)$/,'Zu viele Fehlversuche – gesperrt für $1.').replace(/^too many attempts at once.*$/,'Zu viele Versuche gleichzeitig. Bitte gleich noch einmal versuchen.').replace(/^wrong setup PIN.*$/,'Falsche Setup-PIN (steht im MPVPN-Log bzw. in der Konsole).').replace(/^password must be at least 8 characters$/,'Das Passwort muss mindestens 8 Zeichen haben.')}
</script>
<div id="bar"></div>
<div class="login-box">
<img class="logo" src="/logo.png" alt="MPVPN">
<h1 id="h">MPVPN</h1>
<div id="error" class="error"></div>
<form id="pwform" onsubmit="return doLogin(event)">
<input type="password" id="pw" autofocus required>
<button class="btn" type="submit" id="btn"></button>
</form>
<form id="tfform" onsubmit="return doTotp(event)" style="display:none">
<h1 id="tfh" style="font-size:1.1rem"></h1>
<input type="text" id="tfcode" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]*" maxlength="6">
<button class="btn" type="submit" id="tfbtn"></button>
<p id="tfkeywrap" style="text-align:center;margin-top:1rem;display:none"><span class="muted" id="tfor"></span><br><button type="button" class="btn" id="tfkey" style="margin-top:.6rem;background:var(--card);border:1px solid var(--border);color:var(--text)"></button></p>
</form>
</div>
<script>
document.getElementById('bar').innerHTML=langBar(true);
document.getElementById('h').textContent=t('title');
document.getElementById('pw').placeholder=t('ph');
document.getElementById('btn').textContent=t('btn');
let PENDING='';
function b64uToBuf(s){s=s.replace(/-/g,'+').replace(/_/g,'/');const pad=s.length%4?'='.repeat(4-s.length%4):'';const b=atob(s+pad);const u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u.buffer}
function bufToB64u(b){const u=new Uint8Array(b);let s='';for(const c of u)s+=String.fromCharCode(c);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')}
function showErr(m){error.style.display='block';error.textContent=trLogin(m)||t('err')}
async function doLogin(e){
  e.preventDefault();
  const r=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw.value})});
  const d=await r.json().catch(()=>({}));
  if(r.ok&&d.status==='ok'){window.location='/';return false}
  if(r.ok&&d.status==='2fa'){PENDING=d.pending;startTwoFactor(d.methods||[]);return false}
  showErr(d.error);return false;
}
function startTwoFactor(methods){
  document.getElementById('pwform').style.display='none';error.style.display='none';
  const f=document.getElementById('tfform');f.style.display='block';
  document.getElementById('tfh').textContent=t('tf');
  const code=document.getElementById('tfcode');code.placeholder=t('tfCode');document.getElementById('tfbtn').textContent=t('tfBtn');
  if(methods.includes('totp')){code.style.display='';code.focus()}else{code.style.display='none'}
  if(methods.includes('webauthn')&&window.PublicKeyCredential){
    const wrap=document.getElementById('tfkeywrap');wrap.style.display='block';
    document.getElementById('tfor').textContent=methods.includes('totp')?t('tfOr'):'';
    const kb=document.getElementById('tfkey');kb.textContent=t('tfKey');kb.onclick=doWebAuthn;
    if(!methods.includes('totp'))doWebAuthn();
  }
}
async function doTotp(e){
  e.preventDefault();
  const r=await fetch('/api/auth/2fa',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pending:PENDING,code:document.getElementById('tfcode').value})});
  const d=await r.json().catch(()=>({}));
  if(r.ok){window.location='/';return false}
  showErr(d.error);return false;
}
async function doWebAuthn(){
  try{
    const br=await fetch('/api/auth/webauthn/login/begin',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pending:PENDING})});
    if(!br.ok){showErr((await br.json()).error);return}
    const opt=(await br.json()).publicKey;
    opt.challenge=b64uToBuf(opt.challenge);
    (opt.allowCredentials||[]).forEach(c=>c.id=b64uToBuf(c.id));
    const cred=await navigator.credentials.get({publicKey:opt});
    const body={id:cred.id,rawId:bufToB64u(cred.rawId),type:cred.type,response:{authenticatorData:bufToB64u(cred.response.authenticatorData),clientDataJSON:bufToB64u(cred.response.clientDataJSON),signature:bufToB64u(cred.response.signature),userHandle:cred.response.userHandle?bufToB64u(cred.response.userHandle):null}};
    const fr=await fetch('/api/auth/webauthn/login/finish?pending='+encodeURIComponent(PENDING),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    if(fr.ok){window.location='/';return}
    showErr((await fr.json()).error);
  }catch(err){showErr(String(err.message||err))}
}
</script></body></html>`

const setupPageHTML = `<!DOCTYPE html>
<html><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MPVPN Setup</title>
<style>` + themeCSS + `
.login-box{max-width:420px;margin:10vh auto;padding:2rem;background:var(--card);border-radius:16px;border:1px solid var(--border)}
.login-box img.logo{display:block;height:96px;width:auto;margin:0 auto 1rem}
.login-box h1{margin-bottom:.5rem;text-align:center;color:var(--accent)}
.login-box p{color:var(--muted);text-align:center;margin-bottom:1.5rem;font-size:.9rem}
input[type=password],input#pin{box-sizing:border-box;width:100%;padding:.75rem 1rem;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font-size:1rem;margin-bottom:1rem}
input:focus{outline:none;border-color:var(--accent)}
input#pin{font-family:ui-monospace,monospace;letter-spacing:.15em;text-transform:uppercase}
input#pin::placeholder{letter-spacing:normal;text-transform:none;font-family:inherit}
.btn{width:100%;padding:.75rem;border:none;border-radius:8px;background:var(--accent);color:#0f172a;font-weight:600;font-size:1rem;cursor:pointer}
.error{color:var(--red);font-size:.85rem;margin-bottom:1rem;display:none}
</style></head><body>
<script>` + langJS + `
const I18N={
 de:{h:'MPVPN Setup',p:'Admin-Passwort festlegen (min. 8 Zeichen)',pin:'Setup-PIN (steht im MPVPN-Log bzw. in der Konsole)',ph1:'Neues Passwort',ph2:'Passwort wiederholen',btn:'Konto erstellen',mismatch:'Passwörter stimmen nicht überein',err:'Fehler'},
 en:{h:'MPVPN Setup',p:'Set an admin password (min. 8 characters)',pin:'Setup PIN (shown in the MPVPN log or console)',ph1:'New password',ph2:'Repeat password',btn:'Create account',mismatch:'Passwords do not match',err:'Error'}
};
document.documentElement.lang=lang();
function trLogin(m){m=String(m||'');if(lang()!=='de')return m;return m.replace(/^invalid password$/,'Falsches Passwort.').replace(/^too many attempts, locked for (.*)$/,'Zu viele Fehlversuche – gesperrt für $1.').replace(/^too many attempts at once.*$/,'Zu viele Versuche gleichzeitig. Bitte gleich noch einmal versuchen.').replace(/^wrong setup PIN.*$/,'Falsche Setup-PIN (steht im MPVPN-Log bzw. in der Konsole).').replace(/^password must be at least 8 characters$/,'Das Passwort muss mindestens 8 Zeichen haben.')}
</script>
<div id="bar"></div>
<div class="login-box">
<img class="logo" src="/logo.png" alt="MPVPN">
<h1 id="h"></h1>
<p id="p"></p>
<div id="error" class="error"></div>
<form onsubmit="return doSetup(event)">
<input type="text" id="pin" required autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" maxlength="16">
<input type="password" id="pw" required minlength="8">
<input type="password" id="pw2" required>
<button class="btn" type="submit" id="btn"></button>
</form>
</div>
<script>
document.getElementById('bar').innerHTML=langBar(true);
h.textContent=t('h');p.textContent=t('p');document.getElementById('pin').placeholder=t('pin');pw.placeholder=t('ph1');pw2.placeholder=t('ph2');btn.textContent=t('btn');
async function doSetup(e){
  e.preventDefault();
  if(pw.value!==pw2.value){showErr(t('mismatch'));return false}
  const r=await fetch('/api/auth/setup',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw.value,pin:document.getElementById('pin').value})});
  if(r.ok){window.location='/'}
  else{const d=await r.json();showErr(trLogin(d.error)||t('err'))}
  return false;
}
function showErr(m){error.style.display='block';error.textContent=m}
</script></body></html>`

const spaHTML = `<!DOCTYPE html>
<html><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MPVPN Admin</title>
<style>` + themeCSS + cssSPA + netCSS + provCSS + connCSS + osuCSS + sinkCSS + `</style></head><body>
<nav class="topnav">
<img src="/logo.png" alt="MPVPN" class="navlogo">
<div class="nav-links">
<a href="#" onclick="showTab('dashboard')" class="nav-link active" id="nav-dashboard"></a>
<a href="#" onclick="showTab('uplinks')" class="nav-link" id="nav-uplinks"></a>
<a href="#" onclick="showTab('connection')" class="nav-link" id="nav-connection"></a>
<a href="#" onclick="showTab('providers')" class="nav-link" id="nav-providers"></a>
<a href="#" onclick="showTab('rules')" class="nav-link" id="nav-rules"></a>
<a href="#" onclick="showTab('lists')" class="nav-link" id="nav-lists"></a>
<a href="#" onclick="showTab('sinkhole')" class="nav-link" id="nav-sinkhole"></a>
<a href="#" onclick="showTab('leak')" class="nav-link" id="nav-leak"></a>
<a href="#" onclick="showTab('obfs')" class="nav-link" id="nav-obfs"></a>
<a href="#" onclick="showTab('rotation')" class="nav-link" id="nav-rotation"></a>
<a href="#" onclick="showTab('network')" class="nav-link" id="nav-network"></a>
<a href="#" onclick="showTab('dhcp')" class="nav-link" id="nav-dhcp"></a>
<a href="#" onclick="showTab('proxy')" class="nav-link" id="nav-proxy"></a>
<a href="#" onclick="showTab('telegram')" class="nav-link" id="nav-telegram"></a>
<a href="#" onclick="showTab('certs')" class="nav-link" id="nav-certs"></a>
<a href="#" onclick="showTab('backup')" class="nav-link" id="nav-backup"></a>
<a href="#" onclick="showTab('settings')" class="nav-link" id="nav-settings"></a>
<a href="#" onclick="showTab('audit')" class="nav-link" id="nav-audit"></a>
</div>
<div class="langsw" id="langbar"></div>
<button class="btn-sm" onclick="logout()" id="nav-logout"></button>
<button class="pbtn" type="button" onclick="pOpen()" id="nav-panic" aria-haspopup="dialog">P</button>
</nav>
<div class="povl" id="aovl" hidden role="dialog" aria-modal="true" aria-labelledby="aovl-x"><div class="pbox"><p id="aovl-x"></p><div id="aovl-pw" hidden><input type="password" id="aovl-pwi" class="full" autocomplete="current-password"><p class="err" id="aovl-pwe"></p></div><div class="pbtns"><button type="button" class="btn-sm btn-ghost" id="aovl-no"></button><button type="button" class="btn" id="aovl-yes"></button></div></div></div>
<div class="povl" id="povl" hidden role="dialog" aria-modal="true" aria-labelledby="povl-t"><div class="pbox"><h3 id="povl-t"></h3><p id="povl-x"></p><div id="povl-msg" role="status"></div><div class="pbtns"><button type="button" class="btn-sm btn-ghost" id="povl-no" onclick="pClose()"></button><button type="button" class="btn btn-red" id="povl-yes" onclick="pFire(this)"></button></div></div></div>
<main id="app"></main>
<a class="build-badge" id="build-badge" target="_blank" rel="noopener noreferrer" hidden></a>
<script>` + langJS + `
const I18N={
 de:{
  dash:'Dashboard',topd:'Top-Domains',topSince:'seit',topReset:'Zählung zurücksetzen',topNone:'Noch keine DNS-Anfragen gezählt.',topQ:'Anfragen',topSites:'Seiten',ups:'Uplinks',rules:'Regeln',lists:'Split DNS',set:'Einstellungen',audit:'Protokoll',logout:'Abmelden',buildTip:'Installierte Version, Commit und Build-Datum – öffnet das Release (Quellcode und Prüfsummen)',live:'live',paused:'pausiert',pause:'Pausieren',resume:'Fortsetzen',
  total:'Gesamt',strategy:'Strategie',active:'Aktive',req:'Anfragen',tin:'Traffic In',tout:'Traffic Out',dns:'DNS-Cache',
  weight:'Gewicht',addUp:'+ Uplink',addRule:'+ Regel',name:'Name',status:'Status',actions:'Aktionen',
  on:'Aktiv',off:'Deaktiviert',save:'Speichern',saved:'Gespeichert',delUp:'Uplink wirklich löschen?',delRule:'Regel löschen?',
  ip:'IP',edit:'Bearbeiten',del:'Löschen',prio:'Prio',port:'Port',proto:'Proto',time:'Zeit',action:'Aktion',obj:'Objekt',details:'Details',
  tun:'TUN Name',mtu:'MTU',addr:'TUN-Adresse',dnsl:'DNS lokal',dnst:'DNS Tunnel (wenn der Provider keinen eigenen hat)',accTitle:'Zugriff: Webinterface & SSH',admMoved:'Webinterface läuft jetzt auf Port ',accHint:'Wirkt sofort, ohne Neustart. Webinterface, DNS, Status und SSH sind nur aus lokalen Netzen erreichbar (Firewall). Bei SSH prüft MPVPN die Konfiguration mit sshd -t, bevor es sie übernimmt – nur mit Schlüssel geht erst, wenn ein Schlüssel hinterlegt ist. Offene SSH-Sitzungen bleiben bestehen.',admListen:'Webinterface-Adresse',sshPort:'SSH-Port',sshPortPh:'leer = unverändert (22)',sshPw:'SSH-Anmeldung',sshUnchanged:'unverändert',sshPwYes:'Passwort oder Schlüssel',sshPwNo:'nur mit Schlüssel',sshUser:'SSH-Benutzer für die Schlüssel',sshKeys:'Öffentliche SSH-Schlüssel (RSA ≥ 2048 Bit oder Ed25519), einer pro Zeile',dnsd:'DNS für Direkt (WAN)',dnsdPh:'leer = System/Router · 9.9.9.9 · tls://9.9.9.9#dns.quad9.net · https://dns.quad9.net/dns-query',dnsdPre:'Vorlagen:',dnsdHint:'Nur für Domains, die du auf „Direkt“ gelegt hast. DoT/DoH verschlüsselt die Anfragen im offenen Internet.',probe:'Health-Probe',ival:'Health-Intervall',restart:'nach Neustart',restartNote:'Gespeichert. Wirksam nach Neustart: ',saveErr:'Nicht gespeichert: ',
  upName:'Uplink-Name',locIP:'Local IP',locIPAuto:'leer = aus Address der .conf',upHint:'WireGuard-Datei des Anbieters (wg-quick, [Interface]/[Peer]) oder OpenVPN-Profil (.ovpn mit Zertifikaten und Schlüsseln inline) einfügen oder laden. Bei Anmeldung mit Benutzername/Passwort beides als <auth-user-pass>Name / Passwort</auth-user-pass> ins Profil schreiben. Nur IPv4 wird übernommen; Schlüssel und Passwörter werden verschlüsselt gespeichert.',upFile:'Datei laden (.conf / .ovpn)',upMissing:'Name und Konfiguration sind Pflicht.',wg:'WireGuard- oder OpenVPN-Konfiguration',wprompt:'Gewicht (1–100)',optional:'optional',
  newW:'Neues Gewicht (1–100):',domain:'Domain (z.B. *.netflix.com, leer = egal):',dst:'Dst IP CIDR (oder leer):',
  dport:'Dst Port (0=alle):',upn:'Uplink-Name:',priop:'Priorität (0=höchste):',
  addList:'Neue Split-DNS-Liste',listName:'Name',listUp:'Ziel',listDom:'Domains',listIP:'IP-Bereiche (eine pro Zeile, optional)',listSave:'Liste speichern',listCreate:'Liste anlegen',listDel:'Split-DNS-Liste löschen?',listHint:'Split DNS schickt Domains über einen bestimmten Uplink. Einzelne Dienste oder Domains einer Liste können über einen anderen Uplink laufen. Regeln (Tab Regeln) gewinnen vor Split DNS.',tplPick:'Vorlage wählen – sie ist nur der Startpunkt: Dienste lassen sich danach entfernen, hinzufügen oder umleiten.',tplEmpty:'Leere Liste',tplEmptyHint:'Dienste und Domains selbst zusammenstellen',services:'Dienste',patterns:'Muster',via:'über',asList:'wie Liste',mixed:'gemischt',remove:'Entfernen',ownDomains:'Eigene Domains',addDomain:'+ Domain',addService:'+ Dienst aus Vorlagen…',dhcpTab:'DHCP',dhNA:'Der DHCP-Server braucht die Admin-Datenbank.',dhHint:'MPVPN vergibt Adressen im LAN und gibt jedem Gerät automatisch sich selbst als Gateway und DNS mit – kein Gerät muss mehr von Hand umgestellt werden. Es darf nur einen DHCP-Server im Netz geben: schalte den des Routers ab, bevor du diesen einschaltest.',dhOnOff:'DHCP-Server ein/aus',dhServer:'DHCP-Server',dhRunning:'läuft',dhError:'Fehler',dhSettings:'Einstellungen',dhIface:'Interface (LAN)',dhStart:'Bereich von',dhEnd:'Bereich bis',dhLease:'Lease-Dauer',dhRouter:'Gateway',dhDNS:'DNS-Server',dhDomain:'Lokale Domain',dhNTP:'NTP-Server',dhRoutes:'Zusätzliche Routen (Option 121), eine pro Zeile',dhLeases:'Vergebene Adressen',dhStatic:'Feste Zuweisungen',dhStaticHint:'Ein Gerät (MAC) bekommt immer dieselbe Adresse, der Name ist im LAN auflösbar (z. B. nas.lan).',dhName:'Name',dhAdd:'+ Zuweisung',dhExpires:'läuft ab in',dhType:'Art',dhFixed:'fest',dhDyn:'dynamisch',dhMakeFixed:'fest machen',dhRelease:'freigeben',dhNoLeases:'Noch keine Adressen vergeben.',dhNoStatic:'Keine festen Zuweisungen.',dhDelStatic:'Feste Zuweisung löschen?',dhRelQ:'Adresse freigeben? Das Gerät bekommt bei der nächsten Anfrage eine neue.',dhRogueT:'Achtung, weiterer DHCP-Server im Netz:',dhOffers:'bietet',dhRogueHint:'Geräte bekommen dann zufällig das falsche Gateway (am VPN vorbei). Schalte den anderen DHCP-Server ab, z. B. FritzBox: Heimnetz → Netzwerk → Netzwerkeinstellungen → IPv4-Einstellungen → „DHCP-Server aktivieren“ aus.',dhLastScan:'Zuletzt geprüft:',dhScan:'Netz nach DHCP-Servern durchsuchen',dhScanning:'suche…',sdOv:'Umleitungen',mapTitle:'Traffic-Ziele',mapLoading:'Karte wird geladen…',mapLocating:'Standort wird ermittelt…',mapConns:'Verbindungen',mapPath:'Weg',mapExit:'Ausgang',mapTotal:'gesamt',mapAll:'Alle Wege',mapRefresh:'Aktualisieren',mapClearSel:'Hervorhebung aufheben',mapOnOff:'Karte ein/aus',stPixel:'Pixel (2D-Art)',stHolo:'Hologramm',stPirate:'Piratenkarte',stBinary:'Binär only',stAntique:'Antik',mapStyle:'Stil',stClassic:'Klassisch',stMinimal:'Minimal (ohne Animation)',viewMap:'Karte',viewNet:'Netz',viewNerds:'Nerds',netTitle:'Netz-Ansicht',netLan:'LAN-Geräte',netUp:'Uplinks aktiv',mapFit:'Auf alle Wege einpassen',mapHint:'Live: die Punkte auf den Linien zeigen den aktuellen Durchsatz. Die Chips oben blenden Wege ein/aus (beliebig kombinierbar). Klick auf Ausgänge oder Tabellenzeilen hebt sie hervor – mehrere möglich, Mausrad/Buttons zoomen, ziehen verschiebt. Standorte werden über den jeweiligen Weg selbst ermittelt (ipinfo.io).',wanDev:'WAN-Device (am VPN vorbei)',wanCounters:'Gerät gesamt',wanIf:'Interface',wanIP:'Öffentliche IP',wanLoc:'Standort',wanDNS:'DNS für Direkt',wanDNSsys:'System/Router',directOpt:'Direkt (WAN, ohne VPN)',tplRefresh:'Vorlagen aktualisieren',tplVersion:'Vorlagen',tplBuiltin:'eingebaut',tplCache:'zuletzt geladen (offline)',tplRepo:'zentrales Repository mpvpn-lists',tplErr:'letzter Abruf fehlgeschlagen',tplUpdated:'Neue Vorlagen geladen.',tplCurrent:'Vorlagen sind aktuell.',tplLinked:'Folgt der Vorlage „{t}“: neue Dienste und Domains aus dem zentralen Repository gelten automatisch.',tplGone:'Vorlage „{t}“ gibt es im Repository nicht mehr.',svcGone:'nicht mehr in den Vorlagen',migrated:'Aus einer älteren Version: kopierte Vorlagen-Domains werden beim Speichern zu Diensten, die aktuell gehalten werden.',unsaved:'Ungespeicherte Änderungen',listNeedTpl:'Vorlage wählen (oder „Leere Liste“ und danach Dienste/Domains hinzufügen).',confKeep:'leer = unverändert',confLoading:'Konfiguration wird geladen…',mtuAuto:'0 oder leer = automatisch',revealKey:'Schlüssel anzeigen',revealLose:'Deine ungespeicherten Änderungen an der Konfiguration gehen dabei verloren. Fortfahren?',heals:'Selbstheilungen',cancel:'Abbrechen',ruleHint:'Eine Regel schickt Verbindungen zu einer Domain oder IP über einen bestimmten Uplink. Regeln gewinnen vor Split DNS.',any:'alle',highest:'höchste',ruleMissing:'Domain oder Dst IP angeben.',pwTitle:'Admin-Passwort ändern',pwCur:'Aktuelles Passwort',pwNew:'Neues Passwort (min. 8 Zeichen)',pwRep:'Neues Passwort wiederholen',pwSave:'Passwort ändern',pwMismatch:'Die neuen Passwörter stimmen nicht überein.',pwDone:'Passwort geändert. Alle anderen Sitzungen wurden abgemeldet.'
 },
 en:{
  dash:'Dashboard',topd:'Top domains',topSince:'since',topReset:'Reset counts',topNone:'No DNS queries counted yet.',topQ:'queries',topSites:'sites',ups:'Uplinks',rules:'Rules',lists:'Split DNS',set:'Settings',audit:'Audit',logout:'Log out',buildTip:'Installed version, commit and build date – opens the release (source and checksums)',live:'live',paused:'paused',pause:'Pause',resume:'Resume',
  total:'Total',strategy:'Strategy',active:'Active',req:'Requests',tin:'Traffic in',tout:'Traffic out',dns:'DNS cache',
  weight:'Weight',addUp:'+ Uplink',addRule:'+ Rule',name:'Name',status:'Status',actions:'Actions',
  on:'Enabled',off:'Disabled',save:'Save',saved:'Saved',delUp:'Delete this uplink?',delRule:'Delete this rule?',
  ip:'IP',edit:'Edit',del:'Delete',prio:'Prio',port:'Port',proto:'Proto',time:'Time',action:'Action',obj:'Object',details:'Details',
  tun:'TUN name',mtu:'MTU',addr:'TUN address',dnsl:'DNS local',dnst:'DNS tunnel (if the provider has none)',accTitle:'Access: admin UI & SSH',admMoved:'Admin UI moved to port ',accHint:'Applies right away, no restart. Admin UI, DNS, status and SSH answer only local networks (firewall). For SSH, MPVPN checks the configuration with sshd -t before using it – keys only needs at least one key. Open SSH sessions stay.',admListen:'Admin UI address',sshPort:'SSH port',sshPortPh:'empty = unchanged (22)',sshPw:'SSH login',sshUnchanged:'unchanged',sshPwYes:'password or key',sshPwNo:'keys only',sshUser:'SSH user for the keys',sshKeys:'SSH public keys (RSA ≥ 2048 bit or Ed25519), one per line',dnsd:'DNS for Direct (WAN)',dnsdPh:'empty = system/router · 9.9.9.9 · tls://9.9.9.9#dns.quad9.net · https://dns.quad9.net/dns-query',dnsdPre:'Presets:',dnsdHint:'Only for domains you set to “Direct”. DoT/DoH encrypts the queries on the open internet.',probe:'Health probe',ival:'Health interval',restart:'after restart',restartNote:'Saved. Takes effect after restart: ',saveErr:'Not saved: ',
  upName:'Uplink name',locIP:'Local IP',locIPAuto:'empty = from the .conf Address',upHint:'Paste or load the provider\'s WireGuard file (wg-quick, [Interface]/[Peer]) or OpenVPN profile (.ovpn with certificates and keys inline). For user name/password logins add both as <auth-user-pass>name / password</auth-user-pass> to the profile. IPv4 only; keys and passwords are stored encrypted.',upFile:'Load file (.conf / .ovpn)',upMissing:'Name and configuration are required.',wg:'WireGuard or OpenVPN configuration',wprompt:'Weight (1–100)',optional:'optional',
  newW:'New weight:',domain:'Domain (e.g. *.netflix.com, empty = any):',dst:'Dst IP CIDR (or empty):',
  dport:'Dst port (0=all):',upn:'Uplink name:',priop:'Priority (0=highest):',
  addList:'New Split DNS list',listName:'Name',listUp:'Target',listDom:'Domains',listIP:'IP ranges (one per line, optional)',listSave:'Save list',listCreate:'Create list',listDel:'Delete this Split DNS list?',listHint:'Split DNS sends domains through a chosen uplink. Single services or domains of a list can use another uplink. Rules (Rules tab) win over Split DNS.',tplPick:'Pick a template – it is only the starting point: services can be removed, added or redirected afterwards.',tplEmpty:'Empty list',tplEmptyHint:'Put services and domains together yourself',services:'services',patterns:'patterns',via:'via',asList:'as list',mixed:'mixed',remove:'Remove',ownDomains:'Own domains',addDomain:'+ Domain',addService:'+ Service from templates…',dhcpTab:'DHCP',dhNA:'The DHCP server needs the admin database.',dhHint:'MPVPN hands out addresses in the LAN and gives every device itself as gateway and DNS – no device has to be set up by hand. There must be only one DHCP server in a network: switch off the router\'s before turning this on.',dhOnOff:'DHCP server on/off',dhServer:'DHCP server',dhRunning:'running',dhError:'error',dhSettings:'Settings',dhIface:'Interface (LAN)',dhStart:'Range from',dhEnd:'Range to',dhLease:'Lease time',dhRouter:'Gateway',dhDNS:'DNS servers',dhDomain:'Local domain',dhNTP:'NTP servers',dhRoutes:'Extra routes (option 121), one per line',dhLeases:'Leases',dhStatic:'Static assignments',dhStaticHint:'A device (MAC) always gets the same address; its name resolves in the LAN (e.g. nas.lan).',dhName:'Name',dhAdd:'+ Assignment',dhExpires:'expires in',dhType:'Type',dhFixed:'static',dhDyn:'dynamic',dhMakeFixed:'make static',dhRelease:'release',dhNoLeases:'No addresses handed out yet.',dhNoStatic:'No static assignments.',dhDelStatic:'Delete this static assignment?',dhRelQ:'Release the address? The device gets a new one on its next request.',dhRogueT:'Warning, another DHCP server in this network:',dhOffers:'offers',dhRogueHint:'Devices then randomly get the wrong gateway (past the VPN). Switch the other DHCP server off, e.g. in the router\'s LAN / IPv4 settings.',dhLastScan:'Last check:',dhScan:'Scan the network for DHCP servers',dhScanning:'scanning…',sdOv:'redirects',mapTitle:'Traffic destinations',mapLoading:'Loading map…',mapLocating:'Locating…',mapConns:'connections',mapPath:'Path',mapExit:'Exit',mapTotal:'total',mapAll:'All paths',mapRefresh:'Refresh',mapClearSel:'Clear highlight',mapOnOff:'Map on/off',stPixel:'Pixel (2D art)',stHolo:'Hologram',stPirate:'Pirate chart',stBinary:'Binary only',stAntique:'Antique',mapStyle:'Style',stClassic:'Classic',stMinimal:'Minimal (no animation)',viewMap:'Map',viewNet:'Network',viewNerds:'Nerds',netTitle:'Network view',netLan:'LAN devices',netUp:'uplinks up',mapFit:'Fit all paths',mapHint:'Live: the dots on each line show the current throughput. The chips show/hide paths in any combination. Click exits or table rows to highlight them – several at once, mouse wheel/buttons zoom, drag pans. Locations are looked up through each path itself (ipinfo.io).',wanDev:'WAN device (past the VPN)',wanCounters:'device total',wanIf:'Interface',wanIP:'Public IP',wanLoc:'Location',wanDNS:'DNS for Direct',wanDNSsys:'system/router',directOpt:'Direct (WAN, no VPN)',tplRefresh:'Update templates',tplVersion:'Templates',tplBuiltin:'built in',tplCache:'last download (offline)',tplRepo:'central repository mpvpn-lists',tplErr:'last download failed',tplUpdated:'New templates loaded.',tplCurrent:'Templates are up to date.',tplLinked:'Follows the template “{t}”: new services and domains from the central repository apply automatically.',tplGone:'The template “{t}” is no longer in the repository.',svcGone:'no longer in the templates',migrated:'From an older version: copied template domains become services that are kept up to date once you save.',unsaved:'Unsaved changes',listNeedTpl:'Pick a template (or “Empty list”, then add services/domains).',confKeep:'empty = unchanged',confLoading:'Loading configuration…',mtuAuto:'0 or empty = automatic',revealKey:'Show key',revealLose:'Your unsaved changes to the configuration will be lost. Continue?',heals:'Self-heals',cancel:'Cancel',ruleHint:'A rule sends connections to a domain or IP through a specific uplink. Rules win over Split DNS.',any:'any',highest:'highest',ruleMissing:'Enter a domain or a destination IP.',pwTitle:'Change admin password',pwCur:'Current password',pwNew:'New password (min. 8 characters)',pwRep:'Repeat new password',pwSave:'Change password',pwMismatch:'The new passwords do not match.',pwDone:'Password changed. All other sessions were signed out.'
 }
};
Object.assign(I18N.de,{"bkTab": "Backup", "bkHint": "Ein Backup enthält alles, was hier eingestellt ist (Uplinks samt WireGuard-Schlüsseln, Regeln, Split-DNS-Listen, DHCP, Einstellungen) und die Konfigurationsdatei. Das Admin-Passwort ist nicht enthalten. Jedes Backup ist verschlüsselt.", "bkCreate": "Backup erstellen", "bkLockPass": "Passphrase", "bkLockKeys": "Öffentlicher Schlüssel", "bkPass": "Passphrase (mindestens 12 Zeichen)", "bkPass2": "Passphrase wiederholen", "bkGenPass": "Sichere Passphrase erzeugen", "bkPassShown": "Erzeugte Passphrase – notiere sie jetzt, ohne sie lässt sich das Backup nicht öffnen:", "bkKeys": "Öffentliche Schlüssel (age1pq1… post-quanten-sicher, age1…, ssh-ed25519, ssh-rsa), einer pro Zeile", "bkGenKey": "Schlüsselpaar erzeugen (post-quanten-sicher)", "bkKeyShown": "Privater Schlüssel – nur jetzt sichtbar und nicht auf dem Gateway gespeichert. Sichere ihn offline (Passwortmanager, USB-Stick):", "bkKeySave": "Als Datei speichern", "bkComment": "Notiz (optional)", "bkDownload": "Backup herunterladen", "bkStore": "Auf dem Gateway speichern", "bkCrypto": "Verschlüsselung im age-Format: Passphrase über scrypt, Schlüssel über ML-KEM-768 + X25519 (hybrid, post-quanten-sicher), Inhalt mit ChaCha20-Poly1305 authentifiziert. Öffnen geht auch ohne MPVPN:", "bkMismatch": "Die Passphrasen stimmen nicht überein.", "bkDone": "Backup erstellt:", "bkStored": "Auf dem Gateway gespeichert:", "bkRestore": "Wiederherstellen", "bkFile": "Backup-Datei (.age)", "bkIdent": "Privater Schlüssel (bei Schlüssel-Backups)", "bkIdentFile": "oder Schlüsseldatei wählen", "bkCheck": "Backup prüfen", "bkFrom": "Backup vom", "bkHost": "Gateway", "bkVer": "Version", "bkContains": "Inhalt", "bkUplinks": "Uplinks", "bkRules": "Regeln", "bkLists": "Listen", "bkSettings": "Einstellungen", "bkStatics": "feste DHCP-Zuweisungen", "bkDoRestore": "Jetzt wiederherstellen", "bkRestoreWarn": "Ersetzt Uplinks, Regeln, Listen, feste DHCP-Zuweisungen und Einstellungen dieses Gateways durch die des Backups. Das Admin-Passwort bleibt.", "bkRestored": "Wiederhergestellt. Die Einstellungen sind aktiv.", "bkNeedFile": "Bitte eine Backup-Datei wählen.", "bkSelected": "Gewählt: gespeichertes Backup", "bkAuto": "Automatische Backups", "bkAutoHint": "Automatische Backups werden nur mit öffentlichen Schlüsseln verschlüsselt – auf dem Gateway liegt so nie etwas, womit man sie öffnen könnte.", "bkAutoOnOff": "Automatische Backups ein/aus", "bkInterval": "Intervall", "bkDaily": "täglich", "bkWeekly": "wöchentlich", "bkHour": "Uhrzeit (Stunde)", "bkKeep": "Aufbewahren (Anzahl)", "bkNext": "Nächstes Backup", "bkDir": "Ordner", "bkRunNow": "Jetzt sichern", "bkFiles": "Gespeicherte Backups", "bkNoFiles": "Noch keine Backups auf dem Gateway.", "bkDelQ": "Dieses Backup löschen?", "bkUseKeys": "Schlüssel von oben übernehmen", "bkLastErr": "Letzter Fehler"});
Object.assign(I18N.en,{"bkTab": "Backup", "bkHint": "A backup holds everything set up here (uplinks with their WireGuard keys, rules, Split DNS lists, DHCP, settings) and the config file. The admin password is not included. Every backup is encrypted.", "bkCreate": "Create a backup", "bkLockPass": "Passphrase", "bkLockKeys": "Public key", "bkPass": "Passphrase (at least 12 characters)", "bkPass2": "Repeat passphrase", "bkGenPass": "Generate a strong passphrase", "bkPassShown": "Generated passphrase – write it down now, the backup cannot be opened without it:", "bkKeys": "Public keys (age1pq1… post-quantum, age1…, ssh-ed25519, ssh-rsa), one per line", "bkGenKey": "Generate a key pair (post-quantum)", "bkKeyShown": "Private key – shown only now and not stored on the gateway. Keep it offline (password manager, USB stick):", "bkKeySave": "Save as file", "bkComment": "Note (optional)", "bkDownload": "Download backup", "bkStore": "Keep on the gateway", "bkCrypto": "Encrypted in the age format: passphrase via scrypt, keys via ML-KEM-768 + X25519 (hybrid, post-quantum), content authenticated with ChaCha20-Poly1305. It opens without MPVPN too:", "bkMismatch": "The passphrases do not match.", "bkDone": "Backup created:", "bkStored": "Kept on the gateway:", "bkRestore": "Restore", "bkFile": "Backup file (.age)", "bkIdent": "Private key (for key backups)", "bkIdentFile": "or choose a key file", "bkCheck": "Check backup", "bkFrom": "Backup of", "bkHost": "Gateway", "bkVer": "Version", "bkContains": "Contents", "bkUplinks": "uplinks", "bkRules": "rules", "bkLists": "lists", "bkSettings": "settings", "bkStatics": "static DHCP assignments", "bkDoRestore": "Restore now", "bkRestoreWarn": "Replaces the uplinks, rules, lists, static DHCP assignments and settings of this gateway with those of the backup. The admin password stays.", "bkRestored": "Restored. The settings are active.", "bkNeedFile": "Please choose a backup file.", "bkSelected": "Selected: stored backup", "bkAuto": "Automatic backups", "bkAutoHint": "Automatic backups are encrypted with public keys only – nothing on the gateway can open them.", "bkAutoOnOff": "Automatic backups on/off", "bkInterval": "Interval", "bkDaily": "daily", "bkWeekly": "weekly", "bkHour": "Time (hour)", "bkKeep": "Keep (count)", "bkNext": "Next backup", "bkDir": "Folder", "bkRunNow": "Back up now", "bkFiles": "Stored backups", "bkNoFiles": "No backups on the gateway yet.", "bkDelQ": "Delete this backup?", "bkUseKeys": "Use the keys from above", "bkLastErr": "Last error"});
Object.assign(I18N.de,{"ikeTitle":"IPsec/IKEv2-Uplink einrichten","ikeHint":"Für Anbieter, die Router-Zugänge per IPsec/IKEv2 ausgeben (z. B. AdGuard VPN: Konto → Router konfigurieren → Protokoll IPsec/IKEv2). IKEv2 und ESP laufen in MPVPN selbst (Userspace), nicht im Kernel. Passwort und Schlüssel werden verschlüsselt gespeichert.","ikeAuth":"Anmeldung","ikeEAP":"Benutzername + Passwort (EAP-MSCHAPv2)","ikePSK":"Pre-Shared Key","ikeServer":"Server (IP-Adresse oder Name)","ikeRemote":"ID des Servers (Remote-ID)","ikeLocal":"Eigene ID (Local-ID)","ikeCA":"CA-Zertifikat des Anbieters","ikeCASys":"leer = System-Zertifikate; ohne Remote-ID muss das Zertifikat dann zur Server-Adresse passen","ikeTest":"Verbindung testen","ikeTesting":"teste …","ikeOK":"Verbunden: Tunnel-Adresse {ip} von {srv} in {t}.","ikeFail":"Verbindung fehlgeschlagen"});
Object.assign(I18N.en,{"ikeTitle":"Set up an IPsec/IKEv2 uplink","ikeHint":"For providers that hand out IPsec/IKEv2 router logins (e.g. AdGuard VPN: account → configure router → protocol IPsec/IKEv2). IKEv2 and ESP run inside MPVPN (userspace), not in the kernel. Password and keys are stored encrypted.","ikeAuth":"Authentication","ikeEAP":"User name + password (EAP-MSCHAPv2)","ikePSK":"Pre-shared key","ikeServer":"Server (IP address or name)","ikeRemote":"Server ID (remote ID)","ikeLocal":"Own ID (local ID)","ikeCA":"Provider's CA certificate","ikeCASys":"empty = system certificates; without a remote ID the certificate must then match the server address","ikeTest":"Test connection","ikeTesting":"testing …","ikeOK":"Connected: tunnel address {ip} from {srv} in {t}.","ikeFail":"Connection failed"});
Object.assign(I18N.de,{"impHint": "Konfigurationen der Anbieter importieren: WireGuard (.conf), OpenVPN (.ovpn) und IKEv2 ([IKEv2]-Profil), auch mehrere auf einmal – dazu das Zertifikat des Anbieters (.crt, .cer, .der, .pem) für IKEv2. MPVPN liest sie ein, schlägt Namen vor und legt die Uplinks selbst an.", "impPick": "Dateien auswählen", "impDrop": "oder hierher ziehen (.conf, .ovpn, .ikev2, Zertifikat)", "impCA": "Zertifikat", "impCAUse": "wird in die IKEv2-Profile übernommen", "impCASys": "System-Zertifikate", "impCAInline": "im Profil", "impCAFile": "aus der Datei", "impCADrop": "entfernen", "impFile": "Datei", "impType": "Typ", "impServer": "Server", "impOK": "bereit", "impUse": "importieren", "impIgnored": "ignoriert", "impAuthHint": "Diese OpenVPN-Profile verlangen eine Anmeldung. Benutzername und Passwort gelten für alle Profile ohne eigene Zugangsdaten und werden verschlüsselt gespeichert.", "impUser": "Benutzername", "impPass": "Passwort", "impCheck": "Prüfen", "impGo": "{n} Uplinks importieren", "impDone": "Uplinks importiert.", "impManual": "Manuell einfügen"});
Object.assign(I18N.en,{"impHint": "Import provider configurations: WireGuard (.conf), OpenVPN (.ovpn) and IKEv2 ([IKEv2] profile), several at once – plus the provider's certificate (.crt, .cer, .der, .pem) for IKEv2. MPVPN reads them, suggests names and creates the uplinks itself.", "impPick": "Choose files", "impDrop": "or drop them here (.conf, .ovpn, .ikev2, certificate)", "impCA": "Certificate", "impCAUse": "is put into the IKEv2 profiles", "impCASys": "system certificates", "impCAInline": "in the profile", "impCAFile": "from the file", "impCADrop": "remove", "impFile": "File", "impType": "Type", "impServer": "Server", "impOK": "ready", "impUse": "import", "impIgnored": "ignored", "impAuthHint": "These OpenVPN profiles need a login. User name and password apply to every profile without its own credentials and are stored encrypted.", "impUser": "User name", "impPass": "Password", "impCheck": "Check", "impGo": "Import {n} uplinks", "impDone": "uplinks imported.", "impManual": "Paste manually"});
Object.assign(I18N.de,{"rbText":"Änderung übernommen – bitte bestätigen, sonst wird nach","rbKeep":"Beibehalten","rbKept":"Übernommen.","rbReverted":"Nicht bestätigt – Änderung wurde zurückgenommen.","rbWarn":"wieder zurückgesetzt."});
Object.assign(I18N.en,{"rbText":"Change applied – confirm it, otherwise it is reverted in","rbKeep":"Keep","rbKept":"Kept.","rbReverted":"Not confirmed – the change was reverted.","rbWarn":"reverted."});
Object.assign(I18N.de,{"privTitle":"Spuren & Speicher","privHint":"No-Log schaltet die Top-Domains-Statistik ab und unterdrückt anfragenbezogene Protokollzeilen. Die letzten Logzeilen hält MPVPN zusätzlich im Arbeitsspeicher (unten). Ganz ohne Logdatei auf der Platte: MPVPN_LOG=\"none\" in /etc/conf.d/mpvpn (die RAM-Disk schreibt ohnehin nur in den RAM).","logTitle":"Protokoll (RAM)","logLoad":"Laden","logEmpty":"Keine Einträge.","privNoLog":"No-Log-Modus","privTop":"Top-Domains zählen","privOn":"an","privOff":"aus"});
Object.assign(I18N.en,{"privTitle":"Traces & storage","privHint":"No-Log turns the Top-Domains statistics off and suppresses per-query log lines. MPVPN also keeps the latest log lines in RAM (below). No log file on disk at all: MPVPN_LOG=\"none\" in /etc/conf.d/mpvpn (the RAM-disk writes to RAM only anyway).","logTitle":"Log (RAM)","logLoad":"Load","logEmpty":"No entries.","privNoLog":"No-Log mode","privTop":"Count top domains","privOn":"on","privOff":"off"});
Object.assign(I18N.de,{"ltTab":"Leak-Test"});
Object.assign(I18N.en,{"ltTab":"Leak test"});
Object.assign(I18N.de,{"obTab":"Obfuscation","obIntro":"Obfuscation tarnt WireGuard als gewöhnlichen HTTPS-Verkehr (WebSocket oder TLS auf Port 443) – für Netze, die VPN blockieren oder erkennen. Dafür braucht es einen eigenen Relay-Server (z. B. ein VPS mit MPVPN), der den Verkehr wieder auspackt.","obNoBuild":"Dieses Programm enthält keine Obfuscation (z. B. das RAM-Disk-Image). Nutze das reguläre mpvpn-pro-Programm.","obUpTitle":"Uplinks tarnen","obUpHint":"Pro WireGuard-Uplink: Adresse des Relays, gemeinsames Token, Modus. „auto“ versucht zuerst normales UDP und schaltet nur um, wenn UDP blockiert ist; „always“ geht immer über HTTPS. Wird sofort übernommen.","obName":"Uplink","obState":"Transport","obURL":"Relay-URL","obMode":"Modus","obToken":"Token","obTokenKeep":"leer = bisheriges behalten","obPin":"Zertifikat-Pin (SHA-256, optional)","obSNI":"SNI (optional)","obEdit":"Tarnen …","obChange":"Ändern","obRemove":"Tarnung entfernen","obSave":"Speichern","obNone":"–","obOVPN":"OpenVPN: eigene TCP-/Proxy-Optionen im Profil","obSrvTitle":"Relay-Server (diese Box als VPS)","obSrvHint":"Nur nötig, wenn diese Box selbst das Relay für andere ist. Wird nach einem Neustart des Dienstes aktiv.","obEnabled":"Relay","obListen":"Lauschen auf","obTarget":"Ziel (WireGuard)","obPath":"Geheimer Pfad","obDomain":"Domain für Let’s-Encrypt-Zertifikat (leer = selbstsigniert)","obDecoy":"Tarn-Webseite (Verzeichnis)","obSrvToken":"Neues Token (leer = bisheriges)","obSaved":"Gespeichert – nach Neustart des Dienstes aktiv.","obUpSaved":"Gespeichert – Uplink wird neu aufgebaut.","obHasToken":"Token gesetzt","obNoToken":"kein Token"});
Object.assign(I18N.en,{"obTab":"Obfuscation","obIntro":"Obfuscation disguises WireGuard as ordinary HTTPS traffic (WebSocket or TLS on port 443) – for networks that block or detect VPNs. It needs your own relay server (e.g. a VPS running MPVPN) that unwraps the traffic again.","obNoBuild":"This program does not contain obfuscation (e.g. the RAM-disk image). Use the regular mpvpn-pro program.","obUpTitle":"Disguise uplinks","obUpHint":"Per WireGuard uplink: relay address, shared token, mode. 'auto' tries plain UDP first and only switches when UDP is blocked; 'always' always goes over HTTPS. Applies at once.","obName":"Uplink","obState":"Transport","obURL":"Relay URL","obMode":"Mode","obToken":"Token","obTokenKeep":"empty = keep the current one","obPin":"Certificate pin (SHA-256, optional)","obSNI":"SNI (optional)","obEdit":"Disguise …","obChange":"Change","obRemove":"Remove disguise","obSave":"Save","obNone":"–","obOVPN":"OpenVPN: own TCP/proxy options in the profile","obSrvTitle":"Relay server (this box as the VPS)","obSrvHint":"Only needed when this box itself is the relay for others. Takes effect after a service restart.","obEnabled":"Relay","obListen":"Listen on","obTarget":"Target (WireGuard)","obPath":"Secret path","obDomain":"Domain for a Let’s Encrypt certificate (empty = self-signed)","obDecoy":"Decoy website (directory)","obSrvToken":"New token (empty = keep)","obSaved":"Saved – active after a service restart.","obUpSaved":"Saved – the uplink is rebuilt.","obHasToken":"token set","obNoToken":"no token"});
Object.assign(I18N.de,{"pTitle":"Panik – Verkehr sofort kappen","pText":"Trennt sofort alle Uplinks und schließt den Kill-Switch hart – danach geht kein Byte mehr ins Internet. Auf der RAM-Disk werden zusätzlich die Schlüssel aus dem Arbeitsspeicher gelöscht und die Box schaltet ab. Zurück nur durch Neustart des Dienstes bzw. der Box.","pYes":"Ja, jetzt kappen","pNo":"Abbrechen","pDone":"Notfall ausgelöst: Uplinks getrennt, Kill-Switch geschlossen.","gRouting":"Routing & Strategie","gDNS":"DNS","gPriv":"Datenschutz","gAccess":"Zugang (Webinterface & SSH)","gSecurity":"Sicherheit (Passwort & 2FA)","gLicUpd":"Updates","gEmergency":"Notfall (Totmannschalter & Paranoid-Modus)","gLogs":"Protokoll (RAM)","stInfo":"Strategien erklärt","st_sticky":"<b>sticky</b> – jedes Gerät (Quell-IP) bleibt fest auf einem Uplink. Webseiten sehen pro Gerät immer dieselbe IP; fällt ein Uplink aus, wandern nur dessen Geräte um und kommen danach zurück. Gut für Logins, Banking, Streaming.","st_wrr":"<b>wrr</b> – gewichtetes Round-Robin: neue Verbindungen reihum nach Gewicht verteilt. Gleichmäßige Last, aber eine Webseite kann mehrere IPs sehen.","st_leastconn":"<b>leastconn</b> – der Uplink mit den wenigsten aktiven Verbindungen (im Verhältnis zum Gewicht) bekommt die nächste.","st_lowest-rtt":"<b>lowest-rtt</b> – immer der Uplink mit der kürzesten Antwortzeit; die anderen springen nur bei Ausfall ein.","st_failover":"<b>failover</b> – alles über den ersten gesunden Uplink in der Reihenfolge; die nächsten sind nur Ersatz.","st_bandwidth":"<b>bandwidth</b> – der gerade am wenigsten ausgelastete Uplink (Datenrate durch Gewicht) bekommt die nächste Verbindung."});
Object.assign(I18N.en,{"pTitle":"Panic – cut all traffic now","pText":"Tears down every uplink at once and hard-closes the kill switch – not a single byte reaches the internet afterwards. On the RAM disk the keys are also wiped from memory and the box powers off. Recovery only by restarting the service or the box.","pYes":"Yes, cut it now","pNo":"Cancel","pDone":"Emergency triggered: uplinks down, kill switch closed.","gRouting":"Routing & strategy","gDNS":"DNS","gPriv":"Privacy","gAccess":"Access (web UI & SSH)","gSecurity":"Security (password & 2FA)","gLicUpd":"Updates","gEmergency":"Emergency (dead-man switch & paranoid mode)","gLogs":"Log (RAM)","stInfo":"Strategies explained","st_sticky":"<b>sticky</b> – every device (source IP) stays on one uplink. Websites always see the same IP per device; if an uplink fails only its devices move and come back afterwards. Good for logins, banking, streaming.","st_wrr":"<b>wrr</b> – weighted round-robin: new connections are spread in turn by weight. Even load, but one website may see several IPs.","st_leastconn":"<b>leastconn</b> – the uplink with the fewest active connections (relative to its weight) gets the next one.","st_lowest-rtt":"<b>lowest-rtt</b> – always the uplink with the shortest response time; the others only step in on failure.","st_failover":"<b>failover</b> – everything over the first healthy uplink in order; the next ones are standby only.","st_bandwidth":"<b>bandwidth</b> – the least loaded uplink right now (data rate divided by weight) gets the next connection."});
Object.assign(I18N.de,{"pmTitle":"Paranoid-Modus","pmHint":"Ein Totmannschalter mit kurzer Frist (Minuten bis Tage): Die Box legt sich still (wie der Panik-Knopf), wenn sie nicht rechtzeitig ein Lebenszeichen bekommt. Das Lebenszeichen ist ein „Anklopfen“ von außen – für Beobachter ein fehlgeschlagener Mail-Login (IMAP/SMTP) oder eine DNS-Anfrage, die es nicht gibt. Du schickst es z. B. per Cronjob von deinem Server oder Handy: mpvpn-pro -knock. Bleibt es aus – weil du es nicht mehr ausführen kannst – wird die Box getötet.","pmOn":"Aktiv","pmOff":"Aus","pmListen":"Lauscht auf","pmLast":"Letztes Lebenszeichen","pmDue":"fällig in {r}","pmDueAt":"am {t}","pmInterval":"Frist (z. B. 15m, 6h, 2d)","pmGrace":"Anlaufzeit nach Neustart","pmProtos":"Anklopfen über","pmBind":"Lauschen auf Adresse (leer = alle)","pmEnable":"Paranoid-Modus","pmSave":"Übernehmen","pmKey":"Schlüssel","pmKeyShow":"Schlüssel anzeigen","pmKeyNew":"Neuen Schlüssel erzeugen","pmKeyConfirm":"Alter Schlüssel wird ungültig – erneut klicken","pmKeyNone":"Noch kein Schlüssel – erzeuge einen, bevor du den Modus einschaltest.","pmUse":"So klopfst du an (Cron alle paar Minuten, kürzer als die Frist):","pmFired":"Ausgelöst – kein Lebenszeichen in der Frist.","pmDash":"Paranoid-Modus: Lebenszeichen {r}","pmDueH":"Nächstes Lebenszeichen","pmDashLast":"zuletzt {t} ({f})","pmSaved":"Gespeichert – sofort aktiv.","pmFwd":"Hinter einem Router den Port an die Box weiterleiten (TCP bzw. UDP für DNS).","pmAction":"Wenn das Lebenszeichen ausbleibt","pmActLock":"Totmannschalter auslösen (Verkehr kappen)","pmActWipe":"KOMPLETTER WIPE (alles löschen, ausschalten)","pmLockHint":"Wie der Panik-Knopf: Kill-Switch zu, Uplinks getrennt; RAM-Disk: Schlüssel aus dem RAM löschen und ausschalten. Neustart stellt alles wieder her.","pmWipeWarn":"Unwiderruflich: Konfiguration, Schlüssel, Admin-Datenbank, Backups und Logs werden überschrieben und gelöscht, die Box schaltet ab. Auf der RAM-Disk wird zusätzlich der USB-Schlüssel zerstört. Danach ist eine Neueinrichtung nötig."});
Object.assign(I18N.en,{"pmTitle":"Paranoid mode","pmHint":"A dead-man switch with a short interval (minutes to days): the box shuts itself down (like the panic button) unless it gets a sign of life in time. The sign of life is a 'knock' from outside – to an observer a failed mail login (IMAP/SMTP) or a DNS lookup for a name that does not exist. Send it e.g. from a cron job on your server or phone: mpvpn-pro -knock. If it stops – because you can no longer run it – the box is killed.","pmOn":"On","pmOff":"Off","pmListen":"Listening on","pmLast":"Last sign of life","pmDue":"due in {r}","pmDueAt":"on {t}","pmInterval":"Interval (e.g. 15m, 6h, 2d)","pmGrace":"Grace after a restart","pmProtos":"Knock via","pmBind":"Listen on address (empty = all)","pmEnable":"Paranoid mode","pmSave":"Apply","pmKey":"Key","pmKeyShow":"Show key","pmKeyNew":"Generate new key","pmKeyConfirm":"The old key stops working – click again","pmKeyNone":"No key yet – generate one before switching the mode on.","pmUse":"How to knock (cron every few minutes, shorter than the interval):","pmFired":"Fired – no sign of life in time.","pmDash":"Paranoid mode: sign of life {r}","pmDueH":"Next sign of life","pmDashLast":"last {t} ({f})","pmSaved":"Saved – active now.","pmFwd":"Behind a router, forward the port to the box (TCP, UDP for DNS).","pmAction":"When the sign of life stops","pmActLock":"Trigger the dead-man switch (cut traffic)","pmActWipe":"COMPLETE WIPE (delete everything, power off)","pmLockHint":"Like the panic button: kill switch closed, uplinks down; RAM disk: keys wiped from RAM, power off. A restart brings everything back.","pmWipeWarn":"Irreversible: configuration, keys, admin database, backups and logs are overwritten and deleted, the box powers off. On the RAM disk the USB key is destroyed too. A fresh setup is needed afterwards."});
Object.assign(I18N.de,{"updTitle":"Updates","updHint":"MPVPN lädt neue Versionen aus den signierten Releases des Open-Source-Projekts (GitHub, ohne Konto, ohne Geräte-ID). Jede Datei wird vor dem Einspielen gegen den Release-Schlüssel geprüft.","updCur":"Installiert","updLatest":"Neueste","updChecked":"Zuletzt geprüft","updMode":"Installation","updModeBinary":"Programm ersetzen, Dienst startet neu","updModeImage":"Image auf das Boot-Medium schreiben, aktiv nach Neustart","updModeManual":"nur Hinweis","updCheck":"Jetzt prüfen","updApply":"Jetzt installieren","updNew":"Neue Version verfügbar","updNone":"Aktuell","updLog":"Änderungen","updAutoL":"Automatisch installieren","updCheckL":"Nach Updates suchen","updSave":"Übernehmen","updBusy":{"checking":"prüfe …","downloading":"lade herunter","verifying":"prüfe Signatur und Prüfsumme","installing":"installiere"},"updDone":"Installiert – Dienst startet neu …","updReboot":"Neues Image geschrieben – Neustart nötig, um es zu starten","updGo":"Zu den Updates","updConfirm":"Version installieren? Klicke erneut zum Bestätigen."});
Object.assign(I18N.en,{"updTitle":"Updates","updHint":"MPVPN downloads new versions from the signed releases of the open-source project (GitHub, no account, no machine ID). Every file is checked against the release key before it is installed.","updCur":"Installed","updLatest":"Latest","updChecked":"Last check","updMode":"Install","updModeBinary":"replace the program, the service restarts","updModeImage":"write the image to the boot medium, active after a reboot","updModeManual":"notice only","updCheck":"Check now","updApply":"Install now","updNew":"New version available","updNone":"Up to date","updLog":"Changes","updAutoL":"Install automatically","updCheckL":"Check for updates","updSave":"Apply","updBusy":{"checking":"checking …","downloading":"downloading","verifying":"checking signature and checksum","installing":"installing"},"updDone":"Installed – the service restarts …","updReboot":"New image written – reboot to start it","updGo":"Go to updates","updConfirm":"Install this version? Click again to confirm."});
Object.assign(I18N.de,{"persOn":"Persistent (USB-Key)","persOff":"Flüchtig (RAM)","imgOk":"Image geprüft","imgFailed":"Image verändert!","imgUnsigned":"Image unsigniert","imgUnverifiable":"Image nicht prüfbar","imgOff":"Image-Prüfung aus","imgUntrusted":"USB-Key nicht entsperrt"});
Object.assign(I18N.en,{"persOn":"Persistent (USB key)","persOff":"Volatile (RAM)","imgOk":"Image verified","imgFailed":"Image modified!","imgUnsigned":"Image unsigned","imgUnverifiable":"Image not verifiable","imgOff":"Image check off","imgUntrusted":"USB key not unlocked"});
Object.assign(I18N.de,{"tfaTitle":"Zwei-Faktor-Authentisierung","tfaHint":"Zusätzlicher Schutz beim Anmelden: eine Authenticator-App (TOTP) und/oder Sicherheitsschlüssel (WebAuthn/Passkey). WebAuthn braucht einen Hostnamen (nicht nur eine IP) und HTTPS.","tfaApp":"Authenticator-App","tfaKeys":"Sicherheitsschlüssel","tfaOn":"aktiv","tfaSetup":"Einrichten","tfaRemove":"Entfernen","tfaRemoveQ":"TOTP wirklich entfernen?","tfaAddKey":"Schlüssel hinzufügen","tfaNoWa":"Dieser Browser unterstützt keine Sicherheitsschlüssel.","tfaScan":"Mit der Authenticator-App scannen:","tfaSecret":"Geheimnis:","tfaConfirm":"Code bestätigen","tfaDone":"Gespeichert.","tfaKeyName":"Name für diesen Schlüssel:","tfaKeyDelQ":"Diesen Schlüssel entfernen?"});
Object.assign(I18N.en,{"tfaTitle":"Two-factor authentication","tfaHint":"Extra protection at login: an authenticator app (TOTP) and/or security keys (WebAuthn/passkey). WebAuthn needs a hostname (not just an IP) and HTTPS.","tfaApp":"Authenticator app","tfaKeys":"Security keys","tfaOn":"active","tfaSetup":"Set up","tfaRemove":"Remove","tfaRemoveQ":"Really remove TOTP?","tfaAddKey":"Add a key","tfaNoWa":"This browser has no security-key support.","tfaScan":"Scan with your authenticator app:","tfaSecret":"Secret:","tfaConfirm":"Confirm code","tfaDone":"Saved.","tfaKeyName":"Name for this key:","tfaKeyDelQ":"Remove this key?"});
Object.assign(I18N.de,{"ltPartial":"Kein Leak gefunden – Austritts-IP bei {n} Uplink(s) nicht bestimmbar","ltUnknown":"unbestimmt","ltUnknownHint":"Kein Leak-Hinweis: Die Anfrage ging durch den Tunnel, aber alle IP-Dienste haben abgelehnt (z. B. HTTP 429 bei geteilten VPN-Austritts-IPs). Später erneut testen."});
Object.assign(I18N.en,{"ltPartial":"No leak found – exit IP of {n} uplink(s) not determined","ltUnknown":"unknown","ltUnknownHint":"No sign of a leak: the request went through the tunnel, but every IP service refused (e.g. HTTP 429 on shared VPN exit IPs). Test again later."});
Object.assign(I18N.de,{"ltTitle":"Leak-Schutz","ltRun":"Test starten","ltRunning":"Teste alle Uplinks …","ltHint":"Prüft, ob wirklich der gesamte Verkehr durch einen Tunnel geht: die Austritts-IP jedes Uplinks darf nicht der WAN-IP entsprechen.","ltOk":"Kein Leak gefunden","ltLeak":"Achtung: möglicher Leak","ltWan":"WAN-IP (ISP)","ltKs":"Kill-Switch","ltOn":"aktiv","ltOff":"aus","ltDns":"Tunnel-DNS","ltUp":"Uplink","ltExit":"Austritts-IP","ltLeakBadge":"Leak","ltResult":"Ergebnis"});
Object.assign(I18N.en,{"ltTitle":"Leak protection","ltRun":"Run test","ltRunning":"Testing every uplink …","ltHint":"Checks that all traffic really goes through a tunnel: each uplink's exit IP must not equal the WAN IP.","ltOk":"No leak found","ltLeak":"Warning: possible leak","ltWan":"WAN IP (ISP)","ltKs":"Kill switch","ltOn":"active","ltOff":"off","ltDns":"Tunnel DNS","ltUp":"Uplink","ltExit":"Exit IP","ltLeakBadge":"Leak","ltResult":"Result"});
Object.assign(I18N.de,{"pqReq": "Post-Quantum erzwingen", "pqReqT": "Nur Verbindungen mit hybridem Post-Quantum-Schlüsselaustausch (X25519MLKEM768). Bietet der Server das nicht an, kommt keine Verbindung zustande.", "pqYes": "Post-Quantum-Schlüsselaustausch", "pqNo": "Klassischer Schlüsselaustausch, nicht Post-Quantum", "pqNoShort": "kein PQ"});
Object.assign(I18N.en,{"pqReq": "Require post-quantum", "pqReqT": "Only connections with a hybrid post-quantum key exchange (X25519MLKEM768). If the server does not offer it, the uplink does not connect.", "pqYes": "Post-quantum key exchange", "pqNo": "Classic key exchange, not post-quantum", "pqNoShort": "no PQ"});
Object.assign(I18N.de,{"pqReqIKE": "Nur mit hybridem Post-Quantum-Schlüsselaustausch der IKE-SA (X25519 + ML-KEM nach RFC 9370). Bietet der Server das nicht an, kommt keine Verbindung zustande. Entspricht PQ = require im Profil.", "ikePQ": "Post-Quantum", "ikePQAuto": "automatisch (anbieten)", "ikePQReq": "erzwingen", "ikePQOff": "aus", "ikePQT": "Hybrider Schlüsselaustausch X25519 + ML-KEM (RFC 9370, IKE_INTERMEDIATE). Automatisch: wird angeboten, ohne Unterstützung beim Server verbindet der Uplink klassisch. Erzwingen: ohne ML-KEM keine Verbindung. Server: z. B. strongSwan ab 6.0 mit ke1_mlkem768."});
Object.assign(I18N.en,{"pqReqIKE": "Only with a hybrid post-quantum key exchange for the IKE SA (X25519 + ML-KEM, RFC 9370). If the server does not offer it, the uplink does not connect. Same as PQ = require in the profile.", "ikePQ": "Post-quantum", "ikePQAuto": "automatic (offer)", "ikePQReq": "require", "ikePQOff": "off", "ikePQT": "Hybrid key exchange X25519 + ML-KEM (RFC 9370, IKE_INTERMEDIATE). Automatic: offered; if the server does not support it, the uplink connects classically. Require: no connection without ML-KEM. Server: e.g. strongSwan 6.0 or later with ke1_mlkem768."});
Object.assign(I18N.de,{"pskT": "Fester Zusatzschlüssel (PresharedKey) aus der Config. Quantensicher, wenn der Anbieter ihn per Post-Quantum-KEM erzeugt hat (z. B. IVPN „Quantum Resistance“) – MPVPN kann das nicht prüfen, er bleibt bis zur nächsten Config gleich."});
Object.assign(I18N.en,{"pskT": "Static pre-shared key from the config. Post-quantum safe if the provider derived it with a post-quantum KEM (e.g. IVPN \"Quantum Resistance\") – MPVPN cannot check that; it stays the same until the next config."});
Object.assign(I18N.de,{"pqReqWG": "Post-Quantum-Zusatzschlüssel (PSK) per ML-KEM-1024 über den Ephemeral-Peer-Dienst des Servers – derzeit bei Mullvad. Ohne erfolgreiche Aushandlung wird der Uplink nicht benutzt."});
Object.assign(I18N.en,{"pqReqWG": "Post-quantum pre-shared key via ML-KEM-1024 from the server's ephemeral peer service – currently Mullvad. Without a successful negotiation the uplink is not used."});
Object.assign(I18N.de,{"pwAsk":"Bitte zur Bestätigung das Admin-Passwort eingeben.","pwAskOk":"Bestätigen","tfaPw": "Admin-Passwort (zum Entfernen eines zweiten Faktors)", "tfaPwNeed": "Bitte zuerst das Admin-Passwort eingeben – ohne geht kein zweiter Faktor weg."});
Object.assign(I18N.en,{"pwAsk":"Please enter the admin password to confirm.","pwAskOk":"Confirm","tfaPw": "Admin password (to remove a second factor)", "tfaPwNeed": "Enter the admin password first – no second factor can be removed without it."});
Object.assign(I18N.de,{"emTitle":"Notfall","emHint":"Kappt im Notfall sofort jeden Verkehr: alle Uplinks werden getrennt und der Kill-Switch hart geschlossen, sodass nichts mehr am VPN vorbei nach außen geht. Auf der RAM-Disk-Appliance löscht der Panik-Knopf zusätzlich die Schlüssel aus dem RAM und schaltet das Gerät ab.","emPanic":"Panik: Verkehr sofort kappen","emArm":"Zum Bestätigen erneut klicken","emConfirm":"Wirklich kappen? Zum Ausführen bestätigen.","emCancel":"Abbrechen","emDone":"Notfall ausgelöst: Uplinks getrennt, Kill-Switch geschlossen.","emFail":"Notfall-Aktion fehlgeschlagen: ","emDm":"Totmannschalter","emDmOff":"Totmannschalter aus","emDmOn":"Aktiv: löst nach {d} Tagen ohne Lebenszeichen aus.","emDmCheckin":"Einchecken","emDmLeft":"Totmannschalter: löst aus in {r}","emDmAt":"am {t}","emDmSetup":"einrichten","emDmHint":"Der Totmannschalter löst den Notfall (wie der Panik-Knopf) automatisch aus, wenn sich so viele Tage lang niemand gemeldet hat. Gedacht für den Fall, dass du nicht mehr an die Box kommst – z. B. wenn sie beschlagnahmt wurde. Melden = „Einchecken“ im Dashboard (oder mpvpn-deadman --checkin auf der Konsole). Einschalten startet die Frist neu, 0 schaltet ihn aus.","emDmDays":"Tage ohne Lebenszeichen (0 = aus)","emDmSave":"Übernehmen","emDmSaved":"Gespeichert – sofort aktiv.","emDmLast":"Zuletzt eingecheckt","emPanicked":"NOTFALL AKTIV – Verkehr gekappt. Wiederherstellen: Dienst neu starten oder Box neu booten.","emDash":"Kappt sofort jeden Verkehr (alle Uplinks getrennt, Kill-Switch zu). RAM-Disk: löscht zusätzlich die Schlüssel und schaltet ab.","emDmDone":"Bestätigt – Timer zurückgesetzt.","emDmFail":"Konnte nicht bestätigen: "});
Object.assign(I18N.en,{"emTitle":"Emergency","emHint":"Cuts off all traffic at once in an emergency: every uplink is torn down and the kill switch is hard-closed so nothing can leave past the VPN. On the RAM-disk appliance the panic button also wipes the keys from RAM and powers the device off.","emPanic":"Panic: cut all traffic now","emArm":"Click again to confirm","emConfirm":"Really cut off? Confirm to run.","emCancel":"Cancel","emDone":"Emergency triggered: uplinks down, kill switch closed.","emFail":"Emergency action failed: ","emDm":"Dead-man switch","emDmOff":"Dead-man switch off","emDmOn":"Armed: fires after {d} days without a check-in.","emDmCheckin":"Check in","emDmLeft":"Dead-man switch: fires in {r}","emDmAt":"on {t}","emDmSetup":"set up","emDmHint":"The dead-man switch triggers the emergency (like the panic button) automatically when nobody has checked in for that many days – for the case that you can no longer reach the box, e.g. it was seized. Check in on the dashboard (or mpvpn-deadman --checkin on the console). Switching it on starts a fresh period, 0 turns it off.","emDmDays":"Days without a check-in (0 = off)","emDmSave":"Apply","emDmSaved":"Saved – active now.","emDmLast":"Last check-in","emPanicked":"EMERGENCY ACTIVE – traffic cut. Recover: restart the service or reboot the box.","emDash":"Cuts all traffic at once (uplinks down, kill switch closed). RAM disk: also wipes the keys and powers off.","emDmDone":"Checked in – timer reset.","emDmFail":"Could not check in: "});
document.documentElement.lang=lang();
Object.assign(I18N.de,{"roTab": "Rotation", "roIntro": "Netz-Fingerprint verwischen: Die Box wechselt regelmäßig, über welche VPN-Verbindungen sie nach außen geht – von Hand oder automatisch. Wer den Verkehr beobachtet, sieht nicht dauerhaft dieselben Server. Aus einem Pool von Uplinks sind immer nur einige aktiv; bei WireGuard-Uplinks kann zusätzlich der Server (Endpunkt) gewechselt werden.", "roState": "Status", "roStatus": "Rotation", "roAuto": "automatisch", "roManual": "von Hand", "roActive": "Aktiv", "roLast": "Zuletzt gewechselt", "roNext": "Nächster Wechsel", "roNow": "Jetzt rotieren", "roDone": "Gewechselt – aktiv: {a}", "roCfg": "Einstellungen", "roEnable": "Rotation", "roMode": "Betrieb", "roInterval": "Abstand (automatisch, ±10 % Zufall)", "roCount": "Gleichzeitig aktive Uplinks", "roOrder": "Reihenfolge", "roRandom": "zufällig", "roSeq": "der Reihe nach", "roEp": "Server der WireGuard-Uplinks mitwechseln", "roPool": "Pool", "roPoolHint": "Nur diese Uplinks werden ein- und ausgeschaltet; alle anderen bleiben, wie sie sind. Alle angehakt = alle Uplinks.", "roOn": "gerade an", "roPoolEmpty": "Mindestens einen Uplink in den Pool nehmen.", "roSaved": "Gespeichert – sofort aktiv.", "roSrv": "Alternative Server", "roSrvHint": "Je WireGuard-Uplink weitere Server desselben Anbieters, eine Zeile pro Server: öffentlicher Schlüssel, Adresse:Port. Beim Rotieren wird der nächste genutzt (Abschnitt [Rotation] in der Uplink-Konfiguration).", "roSrvCount": "Server", "roCur": "Aktuell", "roOVPN": "OpenVPN: mehrere remote-Zeilen mit remote-random in der Konfiguration", "roPeersSaved": "{n} Server gespeichert.", "roHist": "Verlauf", "roNoHist": "Noch nicht rotiert.", "roWhen": "Zeit", "roWhy": "Auslöser", "roShell": "Shell: mpvpn-pro -rotate (jetzt wechseln), mpvpn-pro -set rotation=yes -set rotation_mode=auto -set rotation_interval=6h; Konfiguration: Abschnitt rotation: in config.yaml."});
Object.assign(I18N.en,{"roTab": "Rotation", "roIntro": "Blur the network fingerprint: the box regularly changes which VPN connections it uses to reach the internet – by hand or automatically. Someone watching the traffic does not see the same servers all the time. From a pool of uplinks only some are active at once; for WireGuard uplinks the server (endpoint) can be changed too.", "roState": "Status", "roStatus": "Rotation", "roAuto": "automatic", "roManual": "manual", "roActive": "Active", "roLast": "Last change", "roNext": "Next change", "roNow": "Rotate now", "roDone": "Rotated – active: {a}", "roCfg": "Settings", "roEnable": "Rotation", "roMode": "Mode", "roInterval": "Interval (automatic, ±10 % jitter)", "roCount": "Uplinks active at once", "roOrder": "Order", "roRandom": "random", "roSeq": "sequential", "roEp": "Also change the server of WireGuard uplinks", "roPool": "Pool", "roPoolHint": "Only these uplinks are switched on and off; all others stay as they are. All ticked = all uplinks.", "roOn": "on now", "roPoolEmpty": "Put at least one uplink into the pool.", "roSaved": "Saved – active now.", "roSrv": "Alternative servers", "roSrvHint": "For each WireGuard uplink, more servers of the same provider, one line each: public key, address:port. Rotating uses the next one (section [Rotation] in the uplink configuration).", "roSrvCount": "Servers", "roCur": "Current", "roOVPN": "OpenVPN: several remote lines with remote-random in the configuration", "roPeersSaved": "{n} servers saved.", "roHist": "History", "roNoHist": "Not rotated yet.", "roWhen": "Time", "roWhy": "Trigger", "roShell": "Shell: mpvpn-pro -rotate (change now), mpvpn-pro -set rotation=yes -set rotation_mode=auto -set rotation_interval=6h; configuration: section rotation: in config.yaml."});
Object.assign(I18N.de,{"roEnable": "Rotation einschalten", "roUnit": "Wechseln nach", "roUnitUp": "einzelnen Uplinks", "roUnitProv": "ganzen Anbietern (Gruppen)", "roUnitHint": "Bei Anbietern gehen alle Uplinks einer Gruppe gemeinsam an und aus.", "roCount": "Wie viele gleichzeitig aktiv", "roCountHint": "Uplinks bzw. Anbieter. 0 = alle aktiv lassen, nur die Server wechseln (Multipath bleibt voll erhalten).", "roMode": "Wechsel auslösen", "roAutoT": "automatisch nach Zeit", "roInterval": "Abstand (±10 % Zufall)", "roPoolHint": "Angehakte Uplinks wechseln sich ab; nicht angehakte bleiben unverändert. Gruppen werden nach Anbieter gebildet (Namensanfang) – in der Spalte „Gruppe“ änderbar.", "roType": "Typ", "roGroup": "Gruppe", "roGrpN": "{n} Uplink(s)", "roOutside": "nicht im Pool", "roIsOn": "aktiv", "roRests": "ruht", "roOffHint": "Rotation ist aus – alle Uplinks laufen wie eingestellt.", "roSum": "Aktiv: {a} ({k} von {n} im Pool). Die übrigen ruhen bis zum nächsten Wechsel.", "roSumAll": "Alle {n} Uplinks im Pool bleiben aktiv; gewechselt werden nur die Server."});
Object.assign(I18N.en,{"roEnable": "Enable rotation", "roUnit": "Switch by", "roUnitUp": "single uplinks", "roUnitProv": "whole providers (groups)", "roUnitHint": "With providers, all uplinks of a group go on and off together.", "roCount": "How many active at once", "roCountHint": "Uplinks or providers. 0 = keep all active, change only the servers (full multipath).", "roMode": "Trigger", "roAutoT": "automatically by time", "roInterval": "Interval (±10 % jitter)", "roPoolHint": "Ticked uplinks take turns; unticked ones stay as they are. Groups are formed by provider (start of the name) – changeable in the column “Group”.", "roType": "Type", "roGroup": "Group", "roGrpN": "{n} uplink(s)", "roOutside": "not in pool", "roIsOn": "active", "roRests": "resting", "roOffHint": "Rotation is off – all uplinks run as configured.", "roSum": "Active: {a} ({k} of {n} in the pool). The others rest until the next switch.", "roSumAll": "All {n} uplinks in the pool stay active; only the servers change."});
Object.assign(I18N.de,{"roGrpAuto": "automatisch", "roGrpNew": "Neue Gruppe …", "roGrpName": "Name der Gruppe"});
Object.assign(I18N.en,{"roGrpAuto": "automatic", "roGrpNew": "New group …", "roGrpName": "Group name"});
Object.assign(I18N.de,{"updRolled": "Zurückgerollt", "updRolledHint": "Diese Version startete nicht und wurde automatisch durch die vorige ersetzt; sie wird nicht erneut automatisch installiert."});
Object.assign(I18N.en,{"updRolled": "Rolled back", "updRolledHint": "This version did not start and was replaced by the previous one automatically; it is not installed automatically again."});
Object.assign(I18N.de,{"mullvadApi": "Mullvad im Anbieter-Assistenten", "mullvadApiHint": "Mullvad im Anbieter-Assistenten: MPVPN nutzt Mullvads API für Serverliste, Schlüsselanmeldung, Multihop und SOCKS5-Ausgänge. Aus: der Assistent zeigt für Mullvad nur einen Hinweis und ruft die API nicht auf; bestehende und importierte Mullvad-Uplinks laufen weiter. Gilt sofort.", "pqAuto": "Post-Quantum automatisch (WireGuard)", "pqAutoHint": "Erkennt Mullvad-Uplinks (Tunneladresse 10.64.0.0/10 bzw. DNS 10.64.0.1) und handelt den Post-Quantum-Schlüssel (ML-KEM-1024) ohne Schalter aus; der Uplink wartet darauf bis zu 30 s, danach läuft er klassisch weiter und verhandelt im Hintergrund. Bietet der Server nichts an, bleibt er klassisch. OpenVPN bietet PQ (X25519MLKEM768) ohnehin immer zuerst an. „PQ erzwingen“ pro Uplink lässt einen Uplink ohne PQ gar nicht erst zu. Gilt nach einem Dienst-Neustart."});
Object.assign(I18N.en,{"mullvadApi": "Mullvad in the provider assistant", "mullvadApiHint": "Mullvad in the provider assistant: MPVPN uses Mullvad's API for the server list, key registration, multihop and SOCKS5 exits. Off: the assistant shows only a note for Mullvad and does not call the API; existing and imported Mullvad uplinks keep running. Applies at once.", "pqAuto": "Post-quantum automatically (WireGuard)", "pqAutoHint": "Detects Mullvad uplinks (tunnel address 10.64.0.0/10 or DNS 10.64.0.1) and negotiates the post-quantum key (ML-KEM-1024) without a switch; the uplink waits up to 30 s for it, then carries traffic classically and keeps negotiating in the background. If the server offers none, it stays classic. OpenVPN always offers PQ (X25519MLKEM768) first anyway. “Require PQ” per uplink never lets an uplink run without PQ. Applies after a service restart."});
Object.assign(I18N.de,{"obCliTitle": "Client-Abschnitt (Mac/Laptop mit mpvpn-obfs)", "obCliHint": "Für Geräte, die diesen Relay-Server nutzen sollen: Der Abschnitt kommt unten in die WireGuard-Datei des Geräts. Er enthält den Token – nur an eigene Geräte weitergeben.", "obCliHost": "Öffentlicher Name oder Adresse dieses Servers", "obCliShow": "Abschnitt anzeigen", "obCliOk": "Kopieren und an die WireGuard-Datei des Geräts anhängen.", "obCliNoRun": "Relay läuft noch nicht – Pin fehlt; nach dem Start erneut anzeigen.", "obCliMac": "Mac: mpvpn-obfs aus dem Release laden, dann „mpvpn-obfs -conf mac.conf“ – es schreibt mac-wireguard.conf für die WireGuard-App (Endpoint 127.0.0.1). Anleitung: docs/obfuscation-mac.md."});
Object.assign(I18N.en,{"obCliTitle": "Client section (Mac/laptop with mpvpn-obfs)", "obCliHint": "For devices that should use this relay: the section goes at the end of the device's WireGuard file. It contains the token – only give it to your own devices.", "obCliHost": "Public name or address of this server", "obCliShow": "Show section", "obCliOk": "Copy it and append it to the device's WireGuard file.", "obCliNoRun": "The relay is not running yet – no pin; show it again after the start.", "obCliMac": "Mac: download mpvpn-obfs from the release, then “mpvpn-obfs -conf mac.conf” – it writes mac-wireguard.conf for the WireGuard app (Endpoint 127.0.0.1). Guide: docs/obfuscation-mac.md."});
Object.assign(I18N.de,{"tsTitle":"Unterwegs über MPVPN: Exit-Node im Tailnet (Tailscale/Headscale)","tsHint":"Die Box wird Knoten deines Tailnets – angemeldet an deinem Headscale-Server oder bei Tailscale – und bietet sich als Exit-Node an. Wählst du sie auf Handy oder Laptop in der Tailscale-App als Exit-Node, läuft dein gesamter Verkehr von unterwegs durch MPVPN und seine Uplinks (Kill-Switch, Regeln, Split DNS). Optional erreichst du auch dein LAN (Subnet-Router). Voraussetzung: Paket tailscale (Alpine: apk add tailscale; im RAM-Disk-Image enthalten) und Capture-Modus.","tsAddr":"Im Tailnet","tsPeers":"Geräte online","tsLogin":"Anmeldung nötig","tsHealth":"Hinweise","tsKeySet":"gespeichert","tsKeyNone":"keiner – Anmeldung über den Link","tsNoCapture":"Der Exit-Node braucht den Capture-Modus (tun.capture_default_route: true), sonst würde der Verkehr des Tailnets die Box am Tunnel vorbei verlassen.","tsOn":"Exit-Node-Dienst (tailscaled)","tsExitQ":"Als Exit-Node anbieten","tsPort":"UDP-Port (optional am Router weiterleiten)","tsRoutes":"LAN ins Tailnet (Subnet-Routen, kommagetrennt)","tsSnat":"LAN-Zugriffe mit Box-Adresse (SNAT)","tsAdmin":"Webinterface/SSH aus dem Tailnet","tsNote":"Im Tailnet freigeben: Headscale – headscale nodes approve-routes --identifier ID --routes 0.0.0.0/0 (und die Subnet-Routen); Tailscale – Admin-Konsole → Maschine → Edit route settings. IPv6 bleibt aus: die Box nimmt nur IPv4 an. Von der Shell: mpvpn-pro -set tailscale=yes, -tailscale-key, -tailscale-status.","tsKeyPh":"Pre-Auth-Key (leer = entfernen)","tsKeyHint":"Den Pre-Auth-Key stellt dein Tailnet-Server aus, ein selbst ausgedachter oder zufälliger Schlüssel wird dort abgelehnt. Headscale: headscale preauthkeys create --user ID; Tailscale: Admin-Konsole → Settings → Keys. Ohne Schlüssel meldest du die Box über den Link an, der hier erscheint. Mit WireGuard hat er nichts zu tun: Beim Zugang für unterwegs erzeugt MPVPN den Preshared Key je Gerät selbst.","tsLogout":"Abmelden","tsLoggedOut":"abgemeldet","gRemote": "Fernzugang", "mgTitle": "Zugriff über Management-WireGuard", "mgHint": "Webinterface und SSH von unterwegs erreichen, ohne sie ins Internet zu stellen: Die Box betreibt einen eigenen kleinen WireGuard-Server (Schnittstelle mpvpn-mgmt). Deine Geräte (Laptop, Handy) bekommen je einen eigenen Schlüssel; nur durch diesen Tunnel ist das Webinterface von außen erreichbar. Am Router muss dafür der UDP-Port an die Box weitergeleitet werden. Optional – aus lässt alles wie bisher.", "mgState": "Tunnel", "mgRun": "läuft", "mgKey": "Schlüssel der Box", "mgLan": "Webinterface aus dem LAN", "mgLanYes": "erlaubt", "mgLanNo": "gesperrt – nur über den Tunnel", "mgOn": "Management-WireGuard", "mgPort": "UDP-Port (am Router weiterleiten)", "mgAddr": "Adresse der Box im Tunnelnetz", "mgEp": "Öffentlicher Name/Adresse (für die Gerätedateien)", "mgLanQ": "Webinterface aus dem LAN", "mgLanHint": "„Gesperrt“ geht erst, wenn mindestens ein Gerät schon einmal über den Tunnel verbunden war – sonst könntest du dich aussperren. Notausgang an der Konsole der Box: mpvpn-pro -set mgmt_wg_lan=yes.", "mgDev": "Geräte", "mgNoDev": "Noch kein Gerät.", "mgHs": "Letzte Verbindung", "mgNever": "noch nie", "mgNew": "Neues Gerät", "mgAdd": "Gerät anlegen", "mgOnce": "Diese Datei (mit dem privaten Schlüssel des Geräts) wird nur jetzt angezeigt. In der WireGuard-App: Handy – QR-Code scannen; Mac/PC – „Tunnel aus Datei/Text hinzufügen“.", "mgEpMissing": "Öffentlicher Name fehlt – in der Datei steht ein Platzhalter bei Endpoint; oben eintragen und das Gerät neu anlegen oder Endpoint von Hand ändern.", "mgUse": "Nur das Tunnelnetz läuft über die Verbindung, der übrige Verkehr des Geräts bleibt unverändert. Danach ist das Webinterface unter der oben in der Datei genannten Adresse erreichbar."});
Object.assign(I18N.en,{"tsTitle":"On the road through MPVPN: exit node in the tailnet (Tailscale/Headscale)","tsHint":"The box becomes a node of your tailnet – logged in at your Headscale server or at Tailscale – and offers itself as exit node. Pick it as exit node in the Tailscale app on your phone or laptop and all your traffic on the road goes through MPVPN and its uplinks (kill switch, rules, Split DNS). Optionally your LAN is reachable too (subnet router). Needs the tailscale package (Alpine: apk add tailscale; included in the RAM-disk image) and capture mode.","tsAddr":"In the tailnet","tsPeers":"devices online","tsLogin":"Login needed","tsHealth":"Notes","tsKeySet":"stored","tsKeyNone":"none – log in through the link","tsNoCapture":"The exit node needs capture mode (tun.capture_default_route: true), otherwise the tailnet's traffic would leave the box outside the tunnel.","tsOn":"Exit node service (tailscaled)","tsExitQ":"Offer as exit node","tsPort":"UDP port (optionally forward it on the router)","tsRoutes":"LAN into the tailnet (subnet routes, comma-separated)","tsSnat":"LAN access with the box's address (SNAT)","tsAdmin":"Admin UI/SSH from the tailnet","tsNote":"Approve in the tailnet: Headscale – headscale nodes approve-routes --identifier ID --routes 0.0.0.0/0 (and the subnet routes); Tailscale – admin console → machine → Edit route settings. IPv6 stays off: the box only takes IPv4. From the shell: mpvpn-pro -set tailscale=yes, -tailscale-key, -tailscale-status.","tsKeyPh":"Pre-auth key (empty = remove)","tsKeyHint":"Your tailnet server issues the pre-auth key; it rejects a made-up or random one. Headscale: headscale preauthkeys create --user ID; Tailscale: admin console → Settings → Keys. Without a key you log the box in through the link shown here. It has nothing to do with WireGuard: for access on the move MPVPN creates the preshared key of each device itself.","tsLogout":"Log out","tsLoggedOut":"logged out","gRemote": "Remote access", "mgTitle": "Access through a management WireGuard", "mgHint": "Reach the admin UI and SSH from anywhere without exposing them to the internet: the box runs its own small WireGuard server (interface mpvpn-mgmt). Your devices (laptop, phone) each get their own key; only through this tunnel is the admin UI reachable from outside. Forward the UDP port to the box on your router. Optional – off leaves everything as before.", "mgState": "Tunnel", "mgRun": "running", "mgKey": "Box key", "mgLan": "Admin UI from the LAN", "mgLanYes": "allowed", "mgLanNo": "locked – only through the tunnel", "mgOn": "Management WireGuard", "mgPort": "UDP port (forward it on the router)", "mgAddr": "Box address in the tunnel network", "mgEp": "Public name/address (for the device files)", "mgLanQ": "Admin UI from the LAN", "mgLanHint": "“Locked” only works once at least one device has connected through the tunnel – otherwise you could lock yourself out. Way back in at the box's console: mpvpn-pro -set mgmt_wg_lan=yes.", "mgDev": "Devices", "mgNoDev": "No device yet.", "mgHs": "Last connection", "mgNever": "never", "mgNew": "New device", "mgAdd": "Add device", "mgOnce": "This file (with the device's private key) is shown only now. In the WireGuard app: phone – scan the QR code; Mac/PC – “Add tunnel from file/text”.", "mgEpMissing": "Public name missing – the file has a placeholder at Endpoint; enter it above and add the device again, or edit Endpoint by hand.", "mgUse": "Only the tunnel network goes through the connection; the device's other traffic is unchanged. Then the admin UI is at the address named at the top of the file."});
Object.assign(I18N.de,{"h3Title": "Tarnung als HTTPS (HTTP/3 auf 443)", "h3Hint": "Dieselben Geräte zusätzlich getarnt: Der Zugang sieht von außen aus wie eine normale Webseite mit HTTP/3. Wer sich nicht anmeldet – Browser, Scanner, Zensur-Sonde – bekommt nur die Webseite. Das Protokoll ist Hysteria-2-kompatibel; auf dem Handy z. B. mit sing-box, Shadowrocket, Stash oder Hiddify. Am Router UDP und TCP 443 an die Box weiterleiten.", "h3On": "HTTP/3-Zugang", "h3Port": "Port (UDP für QUIC, TCP für HTTPS)", "h3Domain": "Domain für das echte Zertifikat (leer = selbst signiert)", "h3Mask": "Webseite für Fremde (leer = eingebaute Seite, https://… = echte Seite durchreichen, /pfad = Verzeichnis)", "h3Https": "Webseite auch über TCP (für Let's-Encrypt nötig)", "h3Pin": "Zertifikat (selbst signiert, Pin)", "h3Seen": "HTTP/3 zuletzt", "h3Link": "HTTP/3-Link", "h3LinkNew": "Neuen HTTP/3-Link erzeugen", "h3Once": "Link mit Passwort, wird nur jetzt angezeigt. In sing-box/Shadowrocket/Stash/Hiddify: „Profil aus QR-Code/Zwischenablage“. Ein neuer Link macht den alten ungültig.", "h3NoPin": "Der Server läuft noch nicht – im Link fehlt der Zertifikats-Pin. Erst speichern, dann den Link neu erzeugen.", "h3NoHost": "Öffentlicher Name fehlt – im Link steht ein Platzhalter.", "h3LE": "Für das echte Zertifikat muss der Name auf deine öffentliche Adresse zeigen. Wie Let's Encrypt das prüft, stellst du unten ein."});
Object.assign(I18N.de,{"rwPsk": "PSK-Dienst (für MPVPN und MPVPN Lite)", "rwPskHint": "Geräte mit MPVPN oder MPVPN Lite holen sich im Tunnel jede Stunde einen neuen Schlüssel und Preshared Key (TLS 1.3 mit X25519MLKEM768). Die WireGuard-App kann das nicht; sie behält den festen Preshared Key aus ihrer Datei, der auch schon gegen Quantenrechner schützt.", "rwPskCol": "Preshared Key", "rwPskFile": "fest (Datei)", "rwPskNew": "PSK-Dienst, seit", "rwTitle": "Zugang für unterwegs (Road Warrior)", "rwHint": "Handy oder Laptop über 4G/5G oder fremdes WLAN mit der Box verbinden: Der gesamte Verkehr des Geräts läuft verschlüsselt zur Box und von dort über die MPVPN-Uplinks ins Internet. Jedes Gerät bekommt einen eigenen Schlüssel plus Preshared Key (Schutz gegen späteres Entschlüsseln mit Quantenrechnern); die MTU ist für Mobilfunk klein gewählt. Am Router muss der UDP-Port an die Box weitergeleitet werden.", "rwOn": "Zugang für unterwegs", "rwPort": "UDP-Port (am Router weiterleiten)", "rwAddr": "Adresse der Box im Netz für unterwegs", "rwEp": "Öffentlicher Name/Adresse (für die Gerätedateien)", "rwMtu": "MTU (1280 empfohlen für Mobilfunk)", "rwDns": "DNS für die Geräte (leer = MPVPN-Resolver der Box)", "rwKa": "Keepalive in Sekunden (0 = aus, spart Akku)", "rwLan": "Zugriff aufs LAN", "rwLanNo": "nein – nur Internet über die Uplinks", "rwLanYes": "ja – auch Geräte im LAN", "rwNoCapture": "Achtung: tun.capture_default_route ist aus. Geräte erreichen dann die Box, aber nicht das Internet (die Firewall lässt sie nie am Tunnel vorbei).", "rwOnce": "Diese Datei enthält den privaten Schlüssel und den Preshared Key des Geräts und wird nur jetzt angezeigt. Handy: in der WireGuard-App „Aus QR-Code erstellen“; Laptop: Datei herunterladen und importieren.", "rwUse": "Danach läuft der gesamte Verkehr des Geräts über die Box. IPv6 wird im Tunnel verworfen, damit nichts am Tunnel vorbei geht.", "rwDl": "Datei herunterladen", "rwNew": "Neues Gerät"});
Object.assign(I18N.de,{"gRemote": "Fernzugang", "mgTitle": "Zugriff über Management-WireGuard", "mgHint": "Webinterface und SSH von unterwegs erreichen, ohne sie ins Internet zu stellen: Die Box betreibt einen eigenen kleinen WireGuard-Server (Schnittstelle mpvpn-mgmt). Deine Geräte (Laptop, Handy) bekommen je einen eigenen Schlüssel; nur durch diesen Tunnel ist das Webinterface von außen erreichbar. Am Router muss dafür der UDP-Port an die Box weitergeleitet werden. Optional – aus lässt alles wie bisher.", "mgState": "Tunnel", "mgRun": "läuft", "mgKey": "Schlüssel der Box", "mgLan": "Webinterface aus dem LAN", "mgLanYes": "erlaubt", "mgLanNo": "gesperrt – nur über den Tunnel", "mgOn": "Management-WireGuard", "mgPort": "UDP-Port (am Router weiterleiten)", "mgAddr": "Adresse der Box im Tunnelnetz", "mgEp": "Öffentlicher Name/Adresse (für die Gerätedateien)", "mgLanQ": "Webinterface aus dem LAN", "mgLanHint": "„Gesperrt“ geht erst, wenn mindestens ein Gerät schon einmal über den Tunnel verbunden war – sonst könntest du dich aussperren. Notausgang an der Konsole der Box: mpvpn-pro -set mgmt_wg_lan=yes.", "mgDev": "Geräte", "mgNoDev": "Noch kein Gerät.", "mgHs": "Letzte Verbindung", "mgNever": "noch nie", "mgNew": "Neues Gerät", "mgAdd": "Gerät anlegen", "mgOnce": "Diese Datei (mit dem privaten Schlüssel des Geräts) wird nur jetzt angezeigt. In der WireGuard-App: Handy – QR-Code scannen; Mac/PC – „Tunnel aus Datei/Text hinzufügen“.", "mgEpMissing": "Öffentlicher Name fehlt – in der Datei steht ein Platzhalter bei Endpoint; oben eintragen und das Gerät neu anlegen oder Endpoint von Hand ändern.", "mgUse": "Nur das Tunnelnetz läuft über die Verbindung, der übrige Verkehr des Geräts bleibt unverändert. Danach ist das Webinterface unter der oben in der Datei genannten Adresse erreichbar."});
Object.assign(I18N.en,{"h3Title": "Hide as HTTPS (HTTP/3 on 443)", "h3Hint": "The same devices, additionally hidden: from outside the access looks like an ordinary website with HTTP/3. Anyone who does not log in – browser, scanner, censor's probe – just gets the website. The protocol is Hysteria 2 compatible; on the phone e.g. sing-box, Shadowrocket, Stash or Hiddify. Forward UDP and TCP 443 to the box on your router.", "h3On": "HTTP/3 access", "h3Port": "Port (UDP for QUIC, TCP for HTTPS)", "h3Domain": "Domain for a real certificate (empty = self-signed)", "h3Mask": "Website for strangers (empty = built-in page, https://… = proxy a real site, /path = directory)", "h3Https": "Website over TCP too (needed for Let's Encrypt)", "h3Pin": "Certificate (self-signed, pin)", "h3Seen": "HTTP/3 last", "h3Link": "HTTP/3 link", "h3LinkNew": "New HTTP/3 link", "h3Once": "Link with password, shown only now. In sing-box/Shadowrocket/Stash/Hiddify: “profile from QR code/clipboard”. A new link invalidates the old one.", "h3NoPin": "The server is not running yet – the link lacks the certificate pin. Save first, then create the link again.", "h3NoHost": "Public name missing – the link has a placeholder.", "h3LE": "For a real certificate the name must point at your public address. How Let's Encrypt checks it is set below."});
Object.assign(I18N.de,{"h3Err": "Eigene Fehlerseite (HTML-Datei, {{status}} = Code; leer = wie nginx)", "h3Srv": "Server-Kopfzeile (leer = nginx, - = keine)", "h3Cert": "Zertifikat", "h3Until": "gültig bis", "h3Src_letsencrypt": "Let's Encrypt", "h3Src_acme": "ACME", "h3Src_files": "eigene Dateien","h3Src_managed": "aus „Zertifikate“", "h3Src_self-signed": "selbst signiert", "h3CertT": "Zertifikat (Let's Encrypt)", "h3Acme": "Prüfung durch Let's Encrypt", "h3AcAuto": "automatisch (TLS auf 443, sonst HTTP)", "h3AcAlpn": "TLS-ALPN – TCP 443 muss die Box erreichen", "h3AcHttp": "HTTP – TCP 80 muss die Box erreichen", "h3AcDns": "DNS – TXT-Eintrag, kein offener Port nötig (CGNAT)", "h3Mail": "E-Mail für Let's Encrypt (optional)", "h3MailPh": "leer = ohne", "h3Dns": "DNS-Anbieter (nur bei DNS)", "h3Hook": "eigenes Skript", "h3Tok": "API-Token des DNS-Anbieters", "h3TokSet": "gespeichert – leer lassen zum Behalten, none = löschen", "h3TokNone": "nicht gesetzt", "h3HookP": "Skript (bei „eigenes Skript“: present|cleanup FQDN WERT)", "h3Stg": "Testzertifikate (Let's-Encrypt-Staging)", "h3CF": "Eigenes Zertifikat (Datei, statt Let's Encrypt)", "h3KF": "Eigener Schlüssel (Datei)", "h3CertHint": "Das Zertifikat wird beim Start geholt und rechtzeitig vor Ablauf erneuert. Hinter CGNAT oder ohne Portweiterleitung für TCP: DNS wählen. Der Token wird verschlüsselt gespeichert und nie wieder angezeigt."});
Object.assign(I18N.en,{"h3Err": "Own error page (HTML file, {{status}} = code; empty = like nginx)", "h3Srv": "Server header (empty = nginx, - = none)", "h3Cert": "Certificate", "h3Until": "valid until", "h3Src_letsencrypt": "Let's Encrypt", "h3Src_acme": "ACME", "h3Src_files": "own files","h3Src_managed": "from “Certificates”", "h3Src_self-signed": "self-signed", "h3CertT": "Certificate (Let's Encrypt)", "h3Acme": "Let's Encrypt check", "h3AcAuto": "automatic (TLS on 443, otherwise HTTP)", "h3AcAlpn": "TLS-ALPN – TCP 443 must reach the box", "h3AcHttp": "HTTP – TCP 80 must reach the box", "h3AcDns": "DNS – TXT record, no open port needed (CGNAT)", "h3Mail": "E-mail for Let's Encrypt (optional)", "h3MailPh": "empty = none", "h3Dns": "DNS provider (DNS only)", "h3Hook": "own script", "h3Tok": "API token of the DNS provider", "h3TokSet": "stored – leave empty to keep, none = delete", "h3TokNone": "not set", "h3HookP": "Script (for “own script”: present|cleanup FQDN VALUE)", "h3Stg": "Test certificates (Let's Encrypt staging)", "h3CF": "Own certificate (file, instead of Let's Encrypt)", "h3KF": "Own key (file)", "h3CertHint": "The certificate is fetched at start and renewed well before it expires. Behind CGNAT or without TCP port forwarding: choose DNS. The token is stored encrypted and never shown again."});
Object.assign(I18N.en,{"rwPsk": "PSK service (for MPVPN and MPVPN Lite)", "rwPskHint": "Devices running MPVPN or MPVPN Lite fetch a new key and preshared key inside the tunnel every hour (TLS 1.3 with X25519MLKEM768). The WireGuard app cannot do that; it keeps the fixed preshared key of its file, which already protects against quantum computers.", "rwPskCol": "Preshared key", "rwPskFile": "fixed (file)", "rwPskNew": "PSK service, since", "rwTitle": "Access on the move (road warrior)", "rwHint": "Connect a phone or laptop over 4G/5G or a foreign Wi-Fi to the box: all of the device's traffic goes encrypted to the box and from there over the MPVPN uplinks to the internet. Each device gets its own key plus a preshared key (protects against later decryption by quantum computers); the MTU is small for mobile networks. Forward the UDP port to the box on your router.", "rwOn": "Access on the move", "rwPort": "UDP port (forward it on the router)", "rwAddr": "Box address in the road-warrior network", "rwEp": "Public name/address (for the device files)", "rwMtu": "MTU (1280 recommended for mobile)", "rwDns": "DNS for the devices (empty = the box's MPVPN resolver)", "rwKa": "Keepalive in seconds (0 = off, saves battery)", "rwLan": "Access to the LAN", "rwLanNo": "no – internet over the uplinks only", "rwLanYes": "yes – LAN devices too", "rwNoCapture": "Note: tun.capture_default_route is off. Devices reach the box but not the internet (the firewall never lets them past the tunnel).", "rwOnce": "This file holds the device's private key and preshared key and is shown only now. Phone: WireGuard app → “Create from QR code”; laptop: download the file and import it.", "rwUse": "Then all of the device's traffic goes through the box. IPv6 is dropped in the tunnel, so nothing bypasses it.", "rwDl": "Download file", "rwNew": "New device"});
Object.assign(I18N.en,{"gRemote": "Remote access", "mgTitle": "Access through a management WireGuard", "mgHint": "Reach the admin UI and SSH from anywhere without exposing them to the internet: the box runs its own small WireGuard server (interface mpvpn-mgmt). Your devices (laptop, phone) each get their own key; only through this tunnel is the admin UI reachable from outside. Forward the UDP port to the box on your router. Optional – off leaves everything as before.", "mgState": "Tunnel", "mgRun": "running", "mgKey": "Box key", "mgLan": "Admin UI from the LAN", "mgLanYes": "allowed", "mgLanNo": "locked – only through the tunnel", "mgOn": "Management WireGuard", "mgPort": "UDP port (forward it on the router)", "mgAddr": "Box address in the tunnel network", "mgEp": "Public name/address (for the device files)", "mgLanQ": "Admin UI from the LAN", "mgLanHint": "“Locked” only works once at least one device has connected through the tunnel – otherwise you could lock yourself out. Way back in at the box's console: mpvpn-pro -set mgmt_wg_lan=yes.", "mgDev": "Devices", "mgNoDev": "No device yet.", "mgHs": "Last connection", "mgNever": "never", "mgNew": "New device", "mgAdd": "Add device", "mgOnce": "This file (with the device's private key) is shown only now. In the WireGuard app: phone – scan the QR code; Mac/PC – “Add tunnel from file/text”.", "mgEpMissing": "Public name missing – the file has a placeholder at Endpoint; enter it above and add the device again, or edit Endpoint by hand.", "mgUse": "Only the tunnel network goes through the connection; the device's other traffic is unchanged. Then the admin UI is at the address named at the top of the file."});
Object.assign(I18N.de,{"roByHand": "von Hand (Knopf „Jetzt rotieren“)", "roEvery": "automatisch alle {i} (±10 %)", "roActiveNow": "Aktiv", "roOfN": "{k} von {n} im Pool", "roResting": "Ruhen bis zum Wechsel", "roNoneAll": "keine – alle im Pool aktiv, gewechselt werden nur Server", "roOutside2": "Nicht im Pool (unverändert)", "mgNet": "Tunnel", "mgCfg": "Einstellungen", "mgQR": "Mit der WireGuard-App scannen", "mgCopy": "Kopieren", "mgCopied": "Kopiert ✓"});
Object.assign(I18N.en,{"roByHand": "by hand (button “Rotate now”)", "roEvery": "automatically every {i} (±10 %)", "roActiveNow": "Active", "roOfN": "{k} of {n} in the pool", "roResting": "Resting until the switch", "roNoneAll": "none – all of the pool active, only servers change", "roOutside2": "Not in the pool (unchanged)", "mgNet": "Tunnel", "mgCfg": "Settings", "mgQR": "Scan with the WireGuard app", "mgCopy": "Copy", "mgCopied": "Copied ✓"});
Object.assign(I18N.de,{"askYes": "Ja", "askNo": "Abbrechen", "askDel": "Löschen"});
Object.assign(I18N.en,{"askYes": "Yes", "askNo": "Cancel", "askDel": "Delete"});
document.getElementById('langbar').innerHTML=langBar(false);
['dashboard','uplinks','rules','lists','leak','obfs','rotation','dhcp','backup','settings','audit'].forEach(id=>{
  const map={dashboard:'dash',uplinks:'ups',rules:'rules',lists:'lists',leak:'ltTab',obfs:'obTab',rotation:'roTab',dhcp:'dhcpTab',backup:'bkTab',settings:'set',audit:'audit'};
  document.getElementById('nav-'+id).textContent=t(map[id]);
});
document.getElementById('nav-logout').textContent=t('logout');
buildBadge();
document.getElementById('nav-panic').title=t('pTitle');

let currentTab='dashboard';
// In-page confirmation (no window.confirm: blocked in embedded/app browsers,
// where a delete then silently did nothing). Resolves true/false; only=OK.
function ask(text,yes,only){return new Promise(res=>{const o=document.getElementById('aovl'),y=document.getElementById('aovl-yes'),n=document.getElementById('aovl-no');
  document.getElementById('aovl-x').textContent=text;y.textContent=yes||t('askYes');n.textContent=t('askNo');n.hidden=!!only;
  const done=v=>{o.hidden=true;y.onclick=n.onclick=null;document.removeEventListener('keydown',kd);res(v)};
  const kd=e=>{if(e.key==='Escape')done(false)};document.addEventListener('keydown',kd);
  y.onclick=()=>done(true);n.onclick=()=>done(false);o.hidden=false;(only?y:n).focus()})}
// askPw: admin password for a protected action; resolves to null on cancel.
async function askPw(err){const b=document.getElementById('aovl-pw'),i=document.getElementById('aovl-pwi');i.value='';i.setAttribute('aria-label',t('pwAsk'));
  document.getElementById('aovl-pwe').textContent=err?trErr(err):'';b.hidden=false;
  i.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();document.getElementById('aovl-yes').click()}};
  const p=ask(t('pwAsk'),t('pwAskOk'));i.focus();const ok=await p;const v=i.value;i.value='';b.hidden=true;return ok?v:null}
// pwFetch: like fetch; when the server wants the admin password it asks for it
// and sends the request again.
async function pwFetch(path,opts){opts=opts||{};let r=await fetch(path,opts),first=true;
  while(r.status===403&&r.headers&&r.headers.get('X-Need-Password')){let j={};try{j=await r.clone().json()}catch(e){}
    const pw=await askPw(first?'':j.error);if(pw===null)return r;first=false;
    const b=btoa(String.fromCharCode(...new TextEncoder().encode(pw)));
    r=await fetch(path,Object.assign({},opts,{headers:Object.assign({},opts.headers,{'X-Admin-Password':b})}))}
  return r}
async function delReq(path){const r=await send('DELETE',path);if(!r.ok)await ask(trErr(r.error||'error'),'OK',true);return r.ok}
function pOpen(){const o=document.getElementById('povl');document.getElementById('povl-t').textContent=t('pTitle');document.getElementById('povl-x').textContent=t('pText');
  const y=document.getElementById('povl-yes');y.textContent=t('pYes');y.disabled=false;document.getElementById('povl-no').textContent=t('pNo');document.getElementById('povl-msg').textContent='';
  o.hidden=false;document.getElementById('povl-no').focus()}
function pClose(){document.getElementById('povl').hidden=true}
async function pFire(btn){btn.disabled=true;const r=await send('POST','/api/panic');const m=document.getElementById('povl-msg');
  if(r.ok){m.className='ok-msg';m.textContent=t('pDone');emLastMsg=t('pDone');setTimeout(()=>{pClose();if(currentTab==='dashboard')render()},1500)}
  else{btn.disabled=false;m.className='err';m.textContent=t('emFail')+r.error}}
document.addEventListener('keydown',e=>{if(e.key==='Escape'){const o=document.getElementById('povl');if(o&&!o.hidden)pClose()}});
function showTab(tab){currentTab=tab;document.querySelectorAll('.nav-link').forEach(l=>l.classList.remove('active'));document.getElementById('nav-'+tab).classList.add('active');render()}
async function api(path,opts){const r=await fetch(path,opts);if(r.status===401){window.location='/login';return null}const j=await r.json();return j===null?[]:j}
// esc makes any server value safe to put into HTML (text and attribute values).
function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function num(v){return Number(v)||0}
// localTime turns the database's UTC "YYYY-MM-DD HH:MM:SS" into the viewer's local time.
// always 24h, local time: 03.11.2026 20:08:15 (de) / 2026-11-03 20:08:15 (en)
function fmt24(d,withSec){const p=n=>String(n).padStart(2,'0');const tm=p(d.getHours())+':'+p(d.getMinutes())+(withSec===false?'':':'+p(d.getSeconds()));
  return lang()==='de'?p(d.getDate())+'.'+p(d.getMonth()+1)+'.'+d.getFullYear()+' '+tm:d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+' '+tm}
function localTime(v){const d=new Date(String(v||'').replace(' ','T')+'Z');return isNaN(d)?String(v||''):fmt24(d)}
// send: JSON request; returns {ok, data, error} and never throws.
async function send(method,path,body){
  try{const r=await pwFetch(path,{method,headers:{'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});
    if(r.status===401){window.location='/login';return {ok:false,error:'unauthorized'}}
    let j={};try{j=await r.json()}catch(e){}
    return r.ok?{ok:true,data:j}:{ok:false,data:j,error:(j&&j.error)||(r.status+' '+r.statusText)};
  }catch(e){return {ok:false,error:String(e)}}
}
// Server errors are English (API stays stable for scripts); the German UI
// translates the common ones and keeps the rest as they are.
const ERR_DE=[
 [/^an operating system update is already running$/,'Eine Systemaktualisierung läuft bereits.'],
 [/^updates cannot be installed on this system$/,'Auf diesem System lassen sich Updates nicht einspielen.'],
 [/^the planned time is in the past$/,'Der geplante Zeitpunkt liegt in der Vergangenheit.'],
 [/^planned time: YYYY-MM-DD HH:MM$/,'Bitte Datum und Uhrzeit angeben.'],
 [/^os_update_days: .*$/,'Bitte mindestens einen Wochentag oder Monatstage von 1 bis 28 angeben.'],
 [/^os_update_time: .*$/,'Bitte eine Uhrzeit angeben (HH:MM).'],
 [/^not enough free space on (.*): (.*) MB, needs (.*) MB$/,'Zu wenig freier Speicher auf $1: $2 MB, nötig sind $3 MB.'],
 [/^package lists could not be loaded: /,'Paketlisten nicht ladbar: '],
 [/^updates could not be listed: /,'Updates nicht ermittelbar: '],
 [/^the update process ended unexpectedly.*$/,'Der Update-Vorgang wurde unerwartet beendet – bitte erneut starten.'],
 [/^the update process did not start/,'Der Update-Vorgang startete nicht'],
 [/^the update planned for (.*) was skipped.*$/,'Das für $1 geplante Update wurde ausgelassen (Box aus oder zu der Zeit beschäftigt).'],
 [/^connect at least one device through the management tunnel first.*$/,'Verbinde zuerst mindestens ein Gerät über den Management-Tunnel (noch keine Verbindung) – sonst könntest du dich aussperren.'],
 [/^the admin UI can only be locked.*$/,'Das Webinterface lässt sich nur auf den Tunnel beschränken, wenn er an ist und mindestens ein Gerät hat.'],
 [/^this is the last device while.*$/,'Das ist das letzte Gerät, während das Webinterface nur über den Tunnel erreichbar ist – erst den LAN-Zugang erlauben.'],
 [/^enter the public name or address of this server$/,'Trage den öffentlichen Namen oder die Adresse dieses Servers ein.'],
 [/^the relay has no token yet$/,'Der Relay-Server hat noch keinen Token.'],
 [/^set the address range first$/,'Lege zuerst den Adressbereich fest.'],
 [/^static (\S+): (\S+) is not in (\S+)$/,'Feste Zuweisung $1: $2 liegt nicht im Netz $3 – erst anpassen oder löschen.'],
 [/^static (\S+) and (\S+) have the same address (\S+)$/,'$1 und $2 hätten dieselbe Adresse $3.'],
 [/^range (\S+)-(\S+) is not inside the network (\S+)$/,'Der Bereich $1–$2 liegt nicht im Netz $3.'],
 [/^the range contains this host's own address (\S+)$/,'Der Bereich enthält die eigene Adresse von MPVPN ($1).'],
 [/^dhcp: cannot listen on (\S+):67: .*$/,'DHCP kann auf $1 (Port 67) nicht starten – läuft dort schon ein anderer DHCP-Server (z. B. dnsmasq)?'],
 [/^keys-only login needs at least one public key.*$/,'Nur mit Schlüssel geht erst, wenn mindestens ein öffentlicher Schlüssel hinterlegt ist – trage zuerst deinen Schlüssel ein.'],
 [/^sshd rejected the configuration, nothing changed: /,'sshd hat die Konfiguration abgelehnt, es wurde nichts geändert: '],
 [/^ssh_keys: not an SSH public key \(ssh-ed25519 \/ ssh-rsa …\): /,'Kein öffentlicher SSH-Schlüssel (ssh-ed25519 / ssh-rsa …): '],
 [/^ssh_keys: RSA keys need at least 2048 bits$/,'RSA-Schlüssel brauchen mindestens 2048 Bit.'],
 [/^admin_listen (\S+): .*address already in use$/,'Adresse $1 ist schon belegt.'],
 [/^ssh_port: number between 1 and 65535$/,'SSH-Port: Zahl zwischen 1 und 65535.'],
 [/^dns_direct: /,'DNS für Direkt: '],
 [/^name "(.*)": 1-64 characters.*$/,'Name „$1“: 1–64 Zeichen aus A–Z a–z 0–9 . _ - (beginnend mit Buchstabe oder Ziffer)'],
 [/^name and conf are required$/,'Name und Konfiguration sind Pflicht.'],
 [/^local_ip missing or invalid.*$/,'Local IP fehlt oder ist ungültig (eine wg-quick-Datei mit IPv4-Address füllt sie automatisch).'],
 [/^weight must be between 1 and 1000$/,'Gewicht muss zwischen 1 und 1000 liegen.'],
 [/wg-quick: \[Interface\] has no PrivateKey/,'Die WireGuard-Datei hat im Abschnitt [Interface] keinen PrivateKey.'],
 [/wg-quick: no \[Peer\]/,'Die WireGuard-Datei hat keinen Abschnitt [Peer].'],
 [/wg-quick: \[Peer\] (\d+) has no IPv4 AllowedIPs.*/,'[Peer] $1 hat keine IPv4-AllowedIPs (IPv6 ist auf MPVPN-Hosts abgeschaltet).'],
 [/wg-quick: line without '=': (.*)/,'Zeile ohne „=“ in der WireGuard-Datei: $1'],
 [/wg-quick: unknown section (.*)/,'Unbekannter Abschnitt in der WireGuard-Datei: $1'],
 [/wg-quick: (.*) outside \[Interface\]\/\[Peer\]/,'$1 steht außerhalb von [Interface]/[Peer].'],
 [/wg-quick: Address (.*?): .*/,'Ungültige Address in der WireGuard-Datei: $1'],
 [/wg-quick: AllowedIPs (.*?): .*/,'Ungültige AllowedIPs in der WireGuard-Datei: $1'],
 [/key must be 32-byte hex or base64/,'Schlüssel muss 32 Byte (Hex oder Base64) lang sein.'],
 [/uapi (\S+) is empty or placeholder/,'$1 ist leer oder noch ein Platzhalter.'],
 [/^invalid password$/,'Falsches Passwort.'],
 [/^admin password required$/,'Ohne Admin-Passwort geht das nicht.'],
 [/^too many attempts at once, try again in a moment$/,'Zu viele Versuche gleichzeitig. Bitte gleich noch einmal versuchen.'],
 [/^too many attempts, locked for (.*)$/,'Zu viele Fehlversuche – gesperrt für $1.'],
 [/^password must be at least 8 characters$/,'Das Passwort muss mindestens 8 Zeichen haben.'],
 [/^the new password must differ from the current one$/,'Das neue Passwort muss sich vom aktuellen unterscheiden.'],
 [/^wrong setup PIN.*$/,'Falsche Setup-PIN (steht im MPVPN-Log bzw. in der Konsole).'],
 [/^invalid strategy .*$/,'Ungültige Strategie.'],
 [/^health_interval must be longer than the health timeout \((.*)\)$/,'Health-Intervall muss länger sein als das Health-Timeout ($1).'],
 [/^health_interval: .*$/,'Health-Intervall: Dauer von mindestens 1s, z. B. 5s.'],
 [/^tun_address: .*$/,'TUN-Adresse: CIDR wie 10.99.0.1/24.'],
 [/^tun_mtu: .*$/,'MTU: Zahl zwischen 576 und 9000.'],
 [/^tun_name: .*$/,'TUN-Name: 1–15 Zeichen aus A–Z a–z 0–9 _ . -'],
 [/^(\w+): want host:port, got (.*)$/,'$1: erwartet Host:Port, erhalten $2'],
 [/^unknown uplink "(.*)"$/,'Unbekannter Uplink „$1“.'],
 [/^uplink_name is required$/,'Uplink muss angegeben werden.'],
 [/^invalid dst_port (\d+)$/,'Ungültiger Port $1.'],
 [/^not found$/,'Nicht gefunden.'],
 [/^invalid JSON$|^invalid request$/,'Ungültige Anfrage.'],
];
function trErr(m){m=String(m||'');if(lang()!=='de')return m;for(const [re,de] of ERR_DE){if(re.test(m))return m.replace(re,de)}return m}
function msg(id,text,ok){const e=document.getElementById(id);if(!e)return;e.textContent=ok?(text||''):trErr(text);e.className=ok?'okmsg':'err'}
async function buildBadge(){const el=document.getElementById('build-badge');if(!el)return;const r=await send('GET','/api/status');if(r.ok&&r.data&&typeof nwNavCount==='function')nwNavCount(r.data.new_devices||0);if(!r.ok||!r.data||!r.data.build)return;const b=r.data.build,v=String(b.version||'dev');
  let txt='MPVPN '+v;if(b.commit)txt+=' · '+b.commit;const d=b.built&&b.built!=='unknown'?new Date(b.built):null;if(d&&!isNaN(d))txt+=' · '+fmt24(d,false).split(' ')[0];
  el.textContent=txt;el.title=t('buildTip');
  el.href=/^[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[0-9]+$/.test(v)?'https://github.com/KevinGandalf/mpvpn-release/releases/tag/v'+encodeURIComponent(v):(b.commit?'https://github.com/KevinGandalf/mpvpn-release/commit/'+encodeURIComponent(b.commit):'https://github.com/KevinGandalf/mpvpn-release');
  el.hidden=false}
async function logout(){await fetch('/api/auth/logout',{method:'POST'});window.location='/login'}

// ---- Map ----------------------------------------------------------------
// Where traffic leaves: home (WAN location) and the exit of every uplink,
// with live traffic as dots running along each connection. Polls /api/map.
const MAP={world:null,data:null,prev:null,prevT:0,rates:{},sel:new Set(),hidden:new Set(),timer:0,raf:0,vb:null,parts:[],drag:null,view:(()=>{try{return localStorage.getItem('mpvpn-map-view')||'map'}catch(e){return 'map'}})(),blocks:[],on:mapPref('on','1')!=='0',style:mapPref('style','matrix')};
function mShown(n){return !MAP.hidden.has(n)}
function mDim(n){return MAP.sel.size>0&&!MAP.sel.has(n)}
function mapPref(k,d){try{return localStorage.getItem('mpvpn-map-'+k)||d}catch(e){return d}}
function mapSetPref(k,v){try{localStorage.setItem('mpvpn-map-'+k,v)}catch(e){}}
const MAP_TOP=84,MAP_BOT=-58,MAP_W=1000;
function millerY(lat){lat=Math.max(Math.min(lat,89),-89);return 1.25*Math.log(Math.tan(Math.PI/4+0.4*lat*Math.PI/180))}
function mapXY(lat,lon){const k=MAP_W/(2*Math.PI);return [(lon+180)/360*MAP_W,(millerY(MAP_TOP)-millerY(Math.max(lat,MAP_BOT)))*k]}
const MX_GLYPHS='01アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワン'.split('');
const MX={cols:null,last:0,w:0,h:0};
// faint digital rain behind the map (skipped with reduced motion)
function mxRain(ts){const cv=document.getElementById('map-rain');if(!cv||!cv.getContext||MAP.style!=='matrix')return;
  if(window.matchMedia&&matchMedia('(prefers-reduced-motion: reduce)').matches)return;
  if(ts-MX.last<55)return;MX.last=ts;let ctx=null;try{ctx=cv.getContext('2d')}catch(e){}if(!ctx)return;
  const r=cv.getBoundingClientRect(),W=Math.round(r.width),H=Math.round(r.height);if(!W||!H)return;
  if(cv.width!==W||cv.height!==H||!MX.cols){cv.width=W;cv.height=H;MX.cols=Array.from({length:Math.ceil(W/14)},()=>Math.random()*H/14);ctx.fillStyle='#000';ctx.fillRect(0,0,W,H)}
  ctx.fillStyle='rgba(0,0,0,0.12)';ctx.fillRect(0,0,W,H);ctx.font='13px monospace';
  MX.cols.forEach((y,i)=>{ctx.fillStyle=Math.random()<0.05?'#b6ffc4':'#00b32c';ctx.fillText(MX_GLYPHS[Math.floor(Math.random()*MX_GLYPHS.length)],i*14,y*14);
    MX.cols[i]=y*14>H&&Math.random()>0.975?0:y+1})}
function stopMap(){clearInterval(MAP.timer);MAP.timer=0;if(MAP.raf&&window.cancelAnimationFrame)cancelAnimationFrame(MAP.raf);MAP.raf=0}
function roman(n){n=Math.round(n);if(n<=0)return 'N';if(n>=4000)return String(n);const r=[[1000,'M'],[900,'CM'],[500,'D'],[400,'CD'],[100,'C'],[90,'XC'],[50,'L'],[40,'XL'],[10,'X'],[9,'IX'],[5,'V'],[4,'IV'],[1,'I']];let o='';for(const [v,c] of r)while(n>=v){o+=c;n-=v}return o}
function mBase(n){n=Math.round(n);return MAP.style==='binary'?n.toString(2):MAP.style==='hex'?'0x'+n.toString(16).toUpperCase():String(n)}
function mN(n){return (MAP.style==='binary'||MAP.style==='hex')?mBase(n):num(n)}
function mB(b){if(MAP.style!=='binary'&&MAP.style!=='hex')return fmtB(b);const u=[['GB',1073741824],['MB',1048576],['KB',1024]];for(const [n,v] of u)if(b>=v)return mBase(b/v)+' '+n;return mBase(b)+' B'}
function mIP(ip){if(!ip||(MAP.style!=='binary'&&MAP.style!=='hex'))return ip;const o=ip.split('.').map(Number);if(o.length!==4||o.some(isNaN))return ip;
  return MAP.style==='hex'?'0x'+o.map(x=>x.toString(16).toUpperCase().padStart(2,'0')).join(''):o.map(x=>x.toString(2).padStart(8,'0')).join('.')}
function fmtRate(b){b=b*8;if(MAP.style==='binary'||MAP.style==='hex'){if(b<1000)return mBase(b)+' bit/s';if(b<1e6)return mBase(b/1e3)+' kbit/s';if(b<1e9)return mBase(b/1e6)+' Mbit/s';return mBase(b/1e9)+' Gbit/s'}if(MAP.style==='antique'){if(b<1000)return roman(b)+' bit/s';if(b<1e6)return roman(b/1e3)+' kbit/s';if(b<1e9)return roman(b/1e6)+' Mbit/s';return roman(b/1e9)+' Gbit/s'}if(b<1000)return Math.round(b)+' bit/s';if(b<1e6)return (b/1e3).toFixed(1)+' kbit/s';if(b<1e9)return (b/1e6).toFixed(1)+' Mbit/s';return (b/1e9).toFixed(2)+' Gbit/s'}
// short label for a DNS upstream: DoH host, DoT name or plain IP
function dnsLabel(x){if(/^https:\/\//.test(x)){try{return 'DoH · '+new URL(x).host}catch(e){return x}}const m=/^tls:\/\/([^#]+)(?:#(.+))?$/.exec(x);if(m)return 'DoT · '+(m[2]||m[1]);return 'UDP · '+x.replace(/:53$/,'')}
function pathLabel(p){return p.kind==='direct'?t('directOpt'):p.name}
function geoText(g){if(!g)return t('mapLocating');return [g.city,g.country].filter(Boolean).join(', ')}
async function mapLoad(){
  if(!MAP.world){const r=await fetch('/assets/world.json');if(r.ok)MAP.world=await r.json()}
  const d=await api('/api/map');if(!d)return;
  const now=Date.now();
  if(MAP.prev&&MAP.prevT){const dt=(now-MAP.prevT)/1000;
    for(const p of d.paths){const o=MAP.prev.paths.find(x=>x.name===p.name);
      MAP.rates[p.name]=o&&dt>0?{down:Math.max(0,(p.bytes_in-o.bytes_in)/dt),up:Math.max(0,(p.bytes_out-o.bytes_out)/dt)}:{down:0,up:0}}}
  MAP.prev=d;MAP.prevT=now;MAP.data=d;
}
function arcD(a,b){const dx=b[0]-a[0],dy=b[1]-a[1],len=Math.hypot(dx,dy);if(len<0.5)return '';
  const bend=Math.min(0.3*len,120),mx=(a[0]+b[0])/2,my=(a[1]+b[1])/2,nx=-dy/len,ny=dx/len,sg=ny>0?-1:1;
  return 'M'+a[0].toFixed(2)+','+a[1].toFixed(2)+' Q'+(mx+nx*bend*sg).toFixed(2)+','+(my+ny*bend*sg).toFixed(2)+' '+b[0].toFixed(2)+','+b[1].toFixed(2)}
// unit: user units per screen-ish pixel at the current zoom (1 = world view)
function mapUnit(){const w=MAP.world;return (MAP.vb?MAP.vb[2]:(w?w.w:MAP_W))/MAP_W}
// position of each exit; exits in the same place fan out around it
function mapPoints(d){const home=d.home&&d.home.geo?mapXY(d.home.geo.lat,d.home.geo.lon):null;const pts={},groups={};
  for(const p of d.paths){const g=p.kind==='direct'?(d.home&&d.home.geo):p.geo;if(!g)continue;
    const xy=mapXY(g.lat,g.lon);pts[p.name]=xy;if(p.kind==='direct')continue;const key=g.lat.toFixed(1)+':'+g.lon.toFixed(1);(groups[key]=groups[key]||[]).push(p.name)}
  const u=mapUnit();
  for(const k in groups){const ns=groups[k];if(ns.length<2)continue;ns.forEach((n,i)=>{const a=-Math.PI/2+i*2*Math.PI/ns.length,r=14*u;pts[n]=[pts[n][0]+Math.cos(a)*r,pts[n][1]+Math.sin(a)*r]})}
  return {home,pts}}
// fit the view to home and all exits (the map starts there)
function mapFit(){const d=MAP.data,w=MAP.world;if(!d||!w)return null;const ll=[];
  if(d.home&&d.home.geo)ll.push(d.home.geo);for(const p of d.paths)if(p.geo)ll.push(p.geo);if(!ll.length)return null;
  const xy=ll.map(g=>mapXY(g.lat,g.lon));let x0=Math.min(...xy.map(q=>q[0])),x1=Math.max(...xy.map(q=>q[0])),y0=Math.min(...xy.map(q=>q[1])),y1=Math.max(...xy.map(q=>q[1]));
  const ar=w.h/w.w;let vw=Math.max(150,(x1-x0)*1.6),vh=Math.max(vw*ar,(y1-y0)*1.6);vw=Math.min(w.w,Math.max(vw,vh/ar));vh=vw*ar;
  let cx=(x0+x1)/2,cy=(y0+y1)/2;let vx=Math.min(Math.max(0,cx-vw/2),w.w-vw),vy=Math.min(Math.max(0,cy-vh/2),w.h-vh);return [vx,vy,vw,vh]}
// several exits in one place (FRA: ivpn + mullvad): a tile next to them lists
// each with status and live rate; lines are clickable like the dots
function mapGroups(d){const gs={};for(const p of d.paths){if(p.kind==='direct'||!p.geo||!mShown(p.name))continue;const k=p.geo.lat.toFixed(1)+':'+p.geo.lon.toFixed(1);(gs[k]=gs[k]||{geo:p.geo,ps:[]}).ps.push(p)}
  return Object.values(gs).filter(g=>g.ps.length>1)}
function cityCode(c){c=String(c||'').normalize('NFD').replace(/[^A-Za-z]/g,'');return (c.slice(0,3)||'???').toUpperCase()}
function mapTiles(d,pts,u){let h='';for(const g of mapGroups(d)){const [x,y]=mapXY(g.geo.lat,g.geo.lon);const lh=17,w=230,hh=24+g.ps.length*lh+6,ox=26,oy=-hh/2;
    h+='<g class="map-tile" transform="translate('+x.toFixed(2)+','+y.toFixed(2)+') scale('+u.toFixed(4)+')"><path class="lead" d="M0,0 L'+ox+',0"/>';
    h+='<rect x="'+ox+'" y="'+oy+'" width="'+w+'" height="'+hh+'" rx="6"/><text class="tt" x="'+(ox+10)+'" y="'+(oy+16)+'">'+esc(cityCode(g.geo.city))+' · '+esc(g.geo.city||'')+'</text>';
    g.ps.forEach((p,i)=>{const yy=oy+24+i*lh+12;h+='<g class="tl'+(mDim(p.name)?' dim':'')+'" data-n="'+esc(p.name)+'" tabindex="0"><rect class="hit" x="'+(ox+4)+'" y="'+(yy-12)+'" width="'+(w-8)+'" height="'+lh+'"/><circle class="'+(p.healthy?'ok':'bad')+'" cx="'+(ox+14)+'" cy="'+(yy-4)+'" r="3.5"/>'+
      '<text x="'+(ox+24)+'" y="'+yy+'">'+esc(p.name)+'</text><text class="rt" id="tile-'+esc(p.name)+'" x="'+(ox+w-10)+'" y="'+yy+'">'+fmtRate(((MAP.rates[p.name]||{}).down||0)+((MAP.rates[p.name]||{}).up||0))+'</text></g>'});
    h+='</g>'}return h}
function mapSig(d){return d.paths.map(p=>p.name+(p.healthy?1:0)+(p.geo?p.geo.lat+','+p.geo.lon:'-')).join('|')+(d.home&&d.home.geo?d.home.geo.lat:'-')}
function mapSVG(){const d=MAP.data,w=MAP.world;if(!d||!w)return '<p class="muted map-wait">'+t('mapLoading')+'</p>';
  if(!MAP.vb)MAP.vb=mapFit();const vb=MAP.vb||[0,0,w.w,w.h],u=mapUnit();const {home,pts}=mapPoints(d);
  let h='<svg id="map-svg" viewBox="'+vb.map(v=>v.toFixed(1)).join(' ')+'" preserveAspectRatio="xMidYMid meet" role="img" aria-label="'+t('mapTitle')+'">';
  // Matrix look: land as a grid of green dots, everything that moves glows
  h+='<defs><pattern id="mx-dots" width="4" height="4" patternUnits="userSpaceOnUse" patternTransform="scale('+Math.max(u,0.06).toFixed(4)+')"><circle cx="2" cy="2" r="1.05" fill="#00ff41"/></pattern>';
  h+='<pattern id="px-land" width="4" height="4" patternUnits="userSpaceOnUse" patternTransform="scale('+Math.max(u,0.06).toFixed(4)+')"><rect width="3.4" height="3.4" fill="#3fae5a"/></pattern>';
  h+='<pattern id="cp-hex" width="6" height="10.4" patternUnits="userSpaceOnUse" patternTransform="scale('+Math.max(u,0.06).toFixed(4)+')"><path d="M3,0 L6,1.7 L6,5.2 L3,6.9 L0,5.2 L0,1.7Z M3,10.4" fill="none" stroke="#ff2bd6" stroke-width=".5"/></pattern>';
  h+='<pattern id="hl-grid" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="scale('+Math.max(u,0.06).toFixed(4)+')"><path d="M8 0H0V8" fill="none" stroke="#5ef2ff" stroke-width=".35"/></pattern>';
  h+='<filter id="pp-rough"><feTurbulence type="fractalNoise" baseFrequency="0.9" numOctaves="2" result="n"/><feDisplacementMap in="SourceGraphic" in2="n" scale="'+(2.2*u).toFixed(3)+'"/></filter>';
  h+='<pattern id="bn-land" width="5" height="6" patternUnits="userSpaceOnUse" patternTransform="scale('+Math.max(u,0.06).toFixed(4)+')"><text x="1" y="5" font-size="5.5" font-family="monospace" fill="#e5e5e5">1</text></pattern>';
  h+='<pattern id="hx-land" width="9" height="6" patternUnits="userSpaceOnUse" patternTransform="scale('+Math.max(u,0.06).toFixed(4)+')"><text x=".5" y="5" font-size="5" font-family="monospace" fill="#7dd3fc">FF</text></pattern>';
  h+='<linearGradient id="cp-grad" x1="0" x2="1"><stop offset="0" stop-color="#ff2bd6"/><stop offset="1" stop-color="#00f0ff"/></linearGradient>';
  h+='<filter id="mx-glow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="'+(2.2*u).toFixed(3)+'" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>';
  h+='<path class="map-land" d="'+w.d+'"/><path class="map-coast" d="'+w.d+'"/>';
  for(const p of d.paths){if(!mShown(p.name))continue;const b=pts[p.name];if(!b||!home||p.kind==='direct')continue;
    h+='<path id="arc-'+esc(p.name)+'" class="map-arc'+(p.healthy?'':' down')+(mDim(p.name)?' dim':'')+'" d="'+arcD(home,b)+'" data-n="'+esc(p.name)+'"/>'}
  h+='<g id="map-parts"></g>';
  for(const p of d.paths){if(!mShown(p.name))continue;const b=pts[p.name];if(!b)continue;
    const cls=p.kind==='direct'?'map-dot wan':'map-dot'+(p.healthy?'':' down');
    h+='<circle id="dot-'+esc(p.name)+'" class="'+cls+(mDim(p.name)?' dim':'')+'" cx="'+b[0].toFixed(2)+'" cy="'+b[1].toFixed(2)+'" r="'+(mapR(p)*u).toFixed(2)+'" data-n="'+esc(p.name)+'" tabindex="0"><title>'+esc(pathLabel(p))+'</title></circle>';
    if(p.kind!=='direct')h+='<path class="map-x'+(p.healthy?'':' down')+'" d="M'+(b[0]-4*u).toFixed(2)+','+(b[1]-4*u).toFixed(2)+'l'+(8*u).toFixed(2)+','+(8*u).toFixed(2)+'m0,'+(-8*u).toFixed(2)+'l'+(-8*u).toFixed(2)+','+(8*u).toFixed(2)+'"/>'}
  { const cx=vb[0]+vb[2]-48*u,cy=vb[1]+vb[3]-48*u;h+='<g class="map-compass" transform="translate('+cx.toFixed(2)+','+cy.toFixed(2)+') scale('+u.toFixed(4)+')"><circle r="30"/><circle r="22"/><path class="nw" d="M0,-34L5,0L0,34L-5,0Z"/><path class="ew" d="M-34,0L0,5L34,0L0,-5Z"/><text y="-38">N</text></g>' }
  h+=mapTiles(d,pts,u);
  if(home)h+='<g class="map-home" transform="translate('+home[0].toFixed(2)+','+home[1].toFixed(2)+') scale('+u.toFixed(4)+')"><g class="sweep"><path d="M0,0 L0,-70 A70,70 0 0 1 49.5,-49.5 Z"/></g><circle class="rr" r="35"/><circle class="rr" r="70"/><circle class="ring" r="15"/><circle class="ring r2" r="15"/><path d="M-9,0H-3M3,0H9M0,-9V-3M0,3V9"/><circle class="core" r="3"/></g>';
  return h+'</svg>'}
// dot size: share of the current throughput (falls back to the total)
function mapR(p){const d=MAP.data;if(p.kind==='direct')return 13;const rate=x=>{const r=MAP.rates[x.name];return r?r.down+r.up:0};
  let tot=d.paths.reduce((s,x)=>s+(x.kind==='direct'?0:rate(x)),0),v=rate(p);
  if(!tot){tot=d.paths.reduce((s,x)=>s+(x.kind==='direct'?0:x.bytes_in+x.bytes_out),0)||1;v=p.bytes_in+p.bytes_out}
  return 5+Math.sqrt(v/tot)*8}
function mapRender(){const box=document.getElementById('map-box');if(!box)return;mapChips();MAP.sig=MAP.data?mapSig(MAP.data):'';MAP.blocks=[];
  if(MAP.view==='net'||MAP.view==='nerds'){box.innerHTML='<canvas id="map-rain" aria-hidden="true"></canvas>'+netSVG()+'<div id="map-tip" class="map-tip" hidden></div>';MAP.parts=[];mapTable();netFit(box);
    box.querySelectorAll('[data-n]').forEach(el=>{el.addEventListener('mouseenter',e=>mapTip(el.dataset.n,e));el.addEventListener('mousemove',e=>mapTip(el.dataset.n,e));
      el.addEventListener('mouseleave',()=>{MAP.tip='';const tip=document.getElementById('map-tip');if(tip)tip.hidden=true});el.addEventListener('click',()=>mapSelect(el.dataset.n))});return}
  box.innerHTML='<canvas id="map-rain" aria-hidden="true"></canvas><div class="holo-scan" aria-hidden="true"></div>'+mapSVG()+'<div id="map-tip" class="map-tip" hidden></div><div class="map-zoom"><button class="btn-ico" onclick="mapZoom(0.7)" aria-label="+">+</button><button class="btn-ico" onclick="mapZoom(1/0.7)" aria-label="-">−</button><button class="btn-ico" onclick="mapZoom(0)" title="'+t('mapFit')+'" aria-label="'+t('mapFit')+'">⟲</button></div>';
  const svg=document.getElementById('map-svg');MAP.parts=[];mapTable();if(!svg)return;
  svg.querySelectorAll('[data-n]').forEach(el=>{el.addEventListener('mouseenter',e=>mapTip(el.dataset.n,e));el.addEventListener('mousemove',e=>mapTip(el.dataset.n,e));
    el.addEventListener('mouseleave',()=>{MAP.tip='';const tip=document.getElementById('map-tip');if(tip)tip.hidden=true});
    el.addEventListener('click',()=>mapSelect(el.dataset.n));el.addEventListener('keydown',e=>{if(e.key==='Enter')mapSelect(el.dataset.n)})});
  svg.addEventListener('wheel',e=>{e.preventDefault();mapZoom(e.deltaY<0?0.85:1/0.85,e)},{passive:false});
  svg.addEventListener('pointerdown',e=>{if(e.target.dataset&&e.target.dataset.n)return;MAP.drag={x:e.clientX,y:e.clientY,vb:(MAP.vb||[0,0,MAP.world.w,MAP.world.h]).slice()}});
  svg.addEventListener('pointermove',e=>{if(!MAP.drag)return;const r=svg.getBoundingClientRect();if(!r.width)return;const s=MAP.drag.vb[2]/r.width;
    MAP.vb=[MAP.drag.vb[0]-(e.clientX-MAP.drag.x)*s,MAP.drag.vb[1]-(e.clientY-MAP.drag.y)*s,MAP.drag.vb[2],MAP.drag.vb[3]];svg.setAttribute('viewBox',MAP.vb.join(' '))});
  const end=()=>{MAP.drag=null};svg.addEventListener('pointerup',end);svg.addEventListener('pointerleave',end)}
// live values without redrawing (keeps hover, tooltip, zoom)
function mapUpdate(){const d=MAP.data;if(!d)return;if(mapSig(d)!==MAP.sig||!document.getElementById('map-svg')){mapRender();return}
  if(MAP.view==='net'||MAP.view==='nerds'){netUpdate();mapTable();if(MAP.tip&&MAP.tipEv)mapTip(MAP.tip,MAP.tipEv);return}
  const u=mapUnit();for(const p of d.paths){const c=document.getElementById('dot-'+p.name);if(c)c.setAttribute('r',(mapR(p)*u).toFixed(2));const tl=document.getElementById('tile-'+p.name);if(tl){const r=MAP.rates[p.name]||{down:0,up:0};tl.textContent=fmtRate(r.down+r.up)}}
  mapTable();if(MAP.tip&&MAP.tipEv)mapTip(MAP.tip,MAP.tipEv)}
function mapZoom(f,e){const w=MAP.world;if(!w)return;if(!f){MAP.vb=mapFit();mapRender();return}
  const vb=MAP.vb||[0,0,w.w,w.h],nw=Math.min(w.w,Math.max(40,vb[2]*f)),nh=nw*w.h/w.w;let cx=vb[0]+vb[2]/2,cy=vb[1]+vb[3]/2;
  const svg=document.getElementById('map-svg');if(e&&svg){const r=svg.getBoundingClientRect();if(r.width){const fx=(e.clientX-r.left)/r.width,fy=(e.clientY-r.top)/r.height;
    const ax=vb[0]+fx*vb[2],ay=vb[1]+fy*vb[3];MAP.vb=[ax-fx*nw,ay-fy*nh,nw,nh];mapRender();return}}
  MAP.vb=nw>=w.w?[0,0,w.w,w.h]:[cx-nw/2,cy-nh/2,nw,nh];mapRender()}
function mapTip(n,e){const p=MAP.data&&MAP.data.paths.find(x=>x.name===n),tip=document.getElementById('map-tip'),box=document.getElementById('map-box');if(!p||!tip||!box)return;
  MAP.tip=n;MAP.tipEv={clientX:e.clientX,clientY:e.clientY};
  const r=MAP.rates[n]||{down:0,up:0},g=p.kind==='direct'?(MAP.data.home&&MAP.data.home.geo):p.geo;
  let h='<b>'+esc(pathLabel(p))+'</b> '+(p.kind==='direct'?'':'<span class="badge '+(p.healthy?'ok':'bad')+'">'+(p.healthy?'UP':'DOWN')+'</span>');
  h+='<div>'+esc(geoText(g))+(g&&g.ip?' · <code>'+esc(mIP(g.ip))+'</code>':'')+'</div>'+(g&&g.org?'<div class="muted">'+esc(g.org)+'</div>':'');
  h+='<div>↓ '+fmtRate(r.down)+' · ↑ '+fmtRate(r.up)+'</div><div class="muted">'+mN(p.active)+' '+t('mapConns')+(p.rtt_ms?' · RTT '+mN(p.rtt_ms)+' ms':'')+'</div>';
  tip.innerHTML=h;tip.hidden=false;const br=box.getBoundingClientRect();
  tip.style.left=Math.min(br.width-235,Math.max(0,e.clientX-br.left+14))+'px';tip.style.top=Math.min(br.height-110,Math.max(0,e.clientY-br.top+14))+'px'}
function mapSelect(n){if(MAP.sel.has(n))MAP.sel.delete(n);else MAP.sel.add(n);mapRender();const row=document.getElementById('mrow-'+n);if(row&&MAP.sel.has(n)&&row.scrollIntoView)row.scrollIntoView({block:'nearest'})}
// path chips: any combination of uplinks and the WAN can be shown
function mapChips(){const el=document.getElementById('map-chips');if(!el||!MAP.data)return;
  let h='<button type="button" class="chip'+(MAP.hidden.size?'':' on')+'" onclick="mapShowAll()">'+t('mapAll')+'</button>';
  for(const p of MAP.data.paths)h+='<button type="button" class="chip'+(mShown(p.name)?' on':'')+'" data-n="'+esc(p.name)+'" aria-pressed="'+mShown(p.name)+'" onclick="mapFilter(this.dataset.n)"><span class="mk '+(p.kind==='direct'?'wan':(p.healthy?'ok':'bad'))+'"></span>'+esc(pathLabel(p))+'</button>';
  if(MAP.sel.size)h+='<button type="button" class="chip clear" onclick="mapClearSel()">'+t('mapClearSel')+'</button>';
  el.innerHTML=h}
function mapFilter(n){if(MAP.hidden.has(n))MAP.hidden.delete(n);else{MAP.hidden.add(n);MAP.sel.delete(n)}mapRender()}
function mapShowAll(){MAP.hidden.clear();mapRender()}
function mapClearSel(){MAP.sel.clear();mapRender()}
function mapTable(){const el=document.getElementById('map-table');const d=MAP.data;if(!el||!d)return;
  let h='<table><thead><tr><th>'+t('mapPath')+'</th><th>'+t('mapExit')+'</th><th>↓</th><th>↑</th><th>'+t('active')+'</th><th>RTT</th><th>'+t('mapTotal')+'</th></tr></thead><tbody>';
  for(const p of d.paths){const r=MAP.rates[p.name]||{down:0,up:0},g=p.kind==='direct'?(d.home&&d.home.geo):p.geo;
    h+='<tr id="mrow-'+esc(p.name)+'" class="'+(MAP.sel.has(p.name)?'sel':'')+'" onclick="mapSelect(this.dataset.n)" data-n="'+esc(p.name)+'"><td><span class="mk '+(p.kind==='direct'?'wan':(p.healthy?'ok':'bad'))+'"></span>'+esc(pathLabel(p))+'</td>';
    h+='<td>'+esc(geoText(g))+(g&&g.ip?' <code>'+esc(mIP(g.ip))+'</code>':'')+'</td><td class="nowrap">'+fmtRate(r.down)+'</td><td class="nowrap">'+fmtRate(r.up)+'</td><td>'+mN(p.active)+'</td><td>'+(p.rtt_ms?mN(p.rtt_ms)+' ms':'–')+'</td><td class="nowrap">'+mB(p.bytes_in+p.bytes_out)+'</td></tr>'}
  h+='</tbody></table>';
  const wan=d.home;if(wan){const g=wan.geo,kv=(k,v,cls)=>'<div class="wan-kv'+(cls?' '+cls:'')+'"><span>'+k+'</span><b>'+v+'</b></div>';
    h+='<div class="wan-box"><div class="wan-title"><span class="mk wan"></span>'+t('wanDev')+'</div><div class="wan-grid">';
    h+=kv(t('wanIf'),'<code>'+esc(wan.device||'?')+'</code>');
    h+=kv('Gateway',wan.gateway?'<code>'+esc(mIP(wan.gateway))+'</code>':'–');
    h+=kv(t('wanIP'),g&&g.ip?'<code>'+esc(mIP(g.ip))+'</code>':'<span class="muted">'+t('mapLocating')+'</span>');
    h+=kv(t('wanLoc'),g?esc(geoText(g))+(g.org?'<small>'+esc(g.org)+'</small>':''):'–');
    h+=kv(t('wanCounters'),'<span class="nw">↓ '+mB(wan.rx_bytes)+'</span> <span class="nw">↑ '+mB(wan.tx_bytes)+'</span>');
    h+=kv(t('wanDNS'),wan.dns.length?wan.dns.map(x=>'<code class="dns-item" title="'+esc(x)+'">'+esc(dnsLabel(x))+'</code>').join(''):t('wanDNSsys'),'wide');
    h+='</div></div>'}
  el.innerHTML=h}
// moving dots: count and speed follow the live rate of each connection
function mapAnimate(ts){MAP.raf=0;if(!MAP.data||!document.getElementById('map-box')||MAP.style==='minimal')return;
  if(MAP.view==='net'||MAP.view==='nerds'){netAnimate(ts);mxRain(ts);if(window.requestAnimationFrame)MAP.raf=requestAnimationFrame(mapAnimate);return}
  const g=document.getElementById('map-parts');if(!g){if(window.requestAnimationFrame)MAP.raf=requestAnimationFrame(mapAnimate);return}
  const NS='http://www.w3.org/2000/svg';
  for(const p of MAP.data.paths){if(p.kind==='direct')continue;const arc=document.getElementById('arc-'+p.name);if(!arc||!arc.getTotalLength)continue;
    const r=MAP.rates[p.name]||{down:0,up:0},rate=r.down+r.up,want=rate<512?0:Math.min(10,1+Math.round(Math.log10(rate/512)*2.2));
    let mine=MAP.parts.filter(x=>x.n===p.name);
    while(mine.length<want){const c=document.createElementNS(NS,'text');c.setAttribute('font-size',(9*mapUnit()).toFixed(2));c.setAttribute('text-anchor','middle');c.setAttribute('dominant-baseline','central');
      c.setAttribute('class','map-part'+(mDim(p.name)?' dim':''));c.textContent=MAP.style==='binary'?(Math.random()<.5?'0':'1'):MAP.style==='hex'?Math.floor(Math.random()*256).toString(16).toUpperCase().padStart(2,'0'):MAP.style==='pixel'?'■':MAP.style==='pirate'?'⛵':MAP.style==='antique'?'◆':MX_GLYPHS[Math.floor(Math.random()*MX_GLYPHS.length)];g.appendChild(c);const o={n:p.name,el:c,off:Math.random()};MAP.parts.push(o);mine.push(o)}
    while(mine.length>want){const o=mine.pop();o.el.remove();MAP.parts.splice(MAP.parts.indexOf(o),1)}
    const len=arc.getTotalLength(),speed=0.00012+Math.min(0.0006,Math.log10(1+rate/1e4)*0.00012);
    mine.forEach((o,i)=>{let f=(ts*speed)+o.off+i/Math.max(1,want);f=f-Math.floor(f);const pt=arc.getPointAtLength(f*len);o.el.setAttribute('x',pt.x.toFixed(2));o.el.setAttribute('y',pt.y.toFixed(2));if(Math.random()<0.05){if(MAP.style==='matrix')o.el.textContent=MX_GLYPHS[Math.floor(Math.random()*MX_GLYPHS.length)];else if(MAP.style==='binary')o.el.textContent=Math.random()<.5?'0':'1';else if(MAP.style==='hex')o.el.textContent=Math.floor(Math.random()*256).toString(16).toUpperCase().padStart(2,'0')}})}
  mxRain(ts);
  if(window.requestAnimationFrame)MAP.raf=requestAnimationFrame(mapAnimate)}
async function mapTick(){await mapLoad();if(!document.getElementById('map-box')){stopMap();return}
  mapUpdate();if(!MAP.raf&&window.requestAnimationFrame)MAP.raf=requestAnimationFrame(mapAnimate)}

// ---- network view: packets as blocks running between LAN, MPVPN and every path
const NET_BW=300,NET_BH=72; // path boxes: name, place, rate on three lines
function netLayout(){const d=MAP.data,ps=d.paths.filter(p=>mShown(p.name)),H=Math.max(380,ps.length*(NET_BH+22)+60),cy=H/2;
  const nodes={lan:{x:110,y:cy},mpvpn:{x:450,y:cy}};ps.forEach((p,i)=>{nodes[p.name]={x:1000-NET_BW/2-14,y:ps.length===1?cy:NET_BH/2+14+i*(H-NET_BH-28)/(ps.length-1)}});return {ps,H,nodes}}
function laneD(a,b,off){const dx=b.x-a.x,dy=b.y-a.y,l=Math.hypot(dx,dy)||1,nx=-dy/l*off,ny=dx/l*off,mx=(a.x+b.x)/2;
  return 'M'+(a.x+nx).toFixed(1)+','+(a.y+ny).toFixed(1)+' C'+(mx+nx).toFixed(1)+','+(a.y+ny).toFixed(1)+' '+(mx+nx).toFixed(1)+','+(b.y+ny).toFixed(1)+' '+(b.x+nx).toFixed(1)+','+(b.y+ny).toFixed(1)}
function netTotals(){let up=0,down=0;for(const p of MAP.data.paths){const r=MAP.rates[p.name];if(r){up+=r.up;down+=r.down}}return {up,down}}
function netSVG(){const d=MAP.data;if(!d)return '<p class="muted map-wait">'+t('mapLoading')+'</p>';const {ps,H,nodes}=netLayout();
  let h='<svg id="map-svg" class="net" viewBox="0 0 1000 '+H+'" role="img" aria-label="'+t('netTitle')+'"><defs><filter id="mx-glow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="2" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>';
  h+='<pattern id="net-grid" width="20" height="20" patternUnits="userSpaceOnUse"><path d="M20 0H0V20" fill="none" stroke="#00ff41" stroke-opacity=".07"/></pattern></defs><rect width="1000" height="'+H+'" fill="url(#net-grid)"/>';
  const L=nodes.lan,M=nodes.mpvpn;
  h+='<path id="lane-up-lan" class="net-lane" d="'+laneD(L,M,-7)+'"/><path id="lane-dn-lan" class="net-lane" d="'+laneD(L,M,7)+'"/>';
  for(const p of ps){const n=nodes[p.name],dim=mDim(p.name)?' dim':'',dn=p.kind!=='direct'&&!p.healthy?' down':'';
    h+='<path id="lane-up-'+esc(p.name)+'" class="net-lane'+dn+dim+'" d="'+laneD(M,n,-7)+'"/><path id="lane-dn-'+esc(p.name)+'" class="net-lane'+dn+dim+'" d="'+laneD(M,n,7)+'"/>'}
  h+='<g id="net-blocks"></g>';
  const box=(x,y,w,hh,cls,title,sub,id,n)=>'<g class="net-node '+cls+'"'+(n?' data-n="'+esc(n)+'" tabindex="0"':'')+'><rect x="'+(x-w/2)+'" y="'+(y-hh/2)+'" width="'+w+'" height="'+hh+'" rx="6"/><text x="'+x+'" y="'+(y-4)+'" class="t1">'+esc(title)+'</text><text x="'+x+'" y="'+(y+13)+'" class="t2" id="'+id+'">'+sub+'</text></g>';
  const tot=netTotals();
  h+=box(L.x,L.y,170,54,'lan',t('netLan'),'↑ '+fmtRate(tot.up),'nrate-lan');
  h+=box(M.x,M.y,190,70,'core','MPVPN',esc(d.paths.filter(p=>p.kind!=='direct'&&p.healthy).length+'/'+d.paths.filter(p=>p.kind!=='direct').length)+' '+t('netUp'),'nrate-core');
  for(const p of ps){const n=nodes[p.name],r=MAP.rates[p.name]||{down:0,up:0},g=p.kind==='direct'?(d.home&&d.home.geo):p.geo;
    const cls=(p.kind==='direct'?'wan':(p.healthy?'':'down'))+(mDim(p.name)?' dim':'');
    const x=n.x,y=n.y,w=NET_BW,hh=NET_BH;
    h+='<g class="net-node '+cls+'" data-n="'+esc(p.name)+'" tabindex="0"><title>'+esc(pathLabel(p)+(g&&g.city?' · '+g.city:''))+'</title><rect x="'+(x-w/2)+'" y="'+(y-hh/2)+'" width="'+w+'" height="'+hh+'" rx="6"/>'+
      '<text x="'+x+'" y="'+(y-14)+'" class="t1" data-fit="'+(w-18)+'">'+esc(pathLabel(p))+'</text>'+
      (g&&g.city?'<text x="'+x+'" y="'+(y+3)+'" class="t3" data-fit="'+(w-18)+'">'+esc(g.city+(g.country?', '+g.country:''))+'</text>':'')+
      '<text x="'+x+'" y="'+(y+(g&&g.city?21:10))+'" class="t2" id="nrate-'+esc(p.name)+'">↓ '+fmtRate(r.down)+'  ↑ '+fmtRate(r.up)+'</text></g>'}
  return h+'</svg>'}
// netFit shortens box labels that do not fit (measured, so it works for every
// font of every style); the full text stays in the <title> tooltip.
function netFit(root){(root||document).querySelectorAll('text[data-fit]').forEach(el=>{if(!el.getComputedTextLength)return;const max=+el.dataset.fit;let s=el.textContent;
  try{if(el.getComputedTextLength()<=max)return;
    // shrink the font a little first (up to 15 %), then cut with …
    const fs=parseFloat(getComputedStyle(el).fontSize)||13;for(let f=fs;f>=fs*0.85&&el.getComputedTextLength()>max;f-=0.5)el.style.fontSize=f+'px';
    while(s.length>4&&el.getComputedTextLength()>max){s=s.slice(0,-1);el.textContent=s.replace(/[\s·.,_-]+$/,'')+'…'}}catch(e){}})}
function netUpdate(){const tot=netTotals();const set=(id,v)=>{const e=document.getElementById(id);if(e)e.textContent=v};
  set('nrate-lan','↑ '+fmtRate(tot.up)+'  ↓ '+fmtRate(tot.down));for(const p of MAP.data.paths){const r=MAP.rates[p.name]||{down:0,up:0};set('nrate-'+p.name,'↓ '+fmtRate(r.down)+'  ↑ '+fmtRate(r.up))}}
// blocks: one lane per direction; count and size follow the rate
// a little nerd: big head, glasses, carrying the packet as a box; legs walk
function nerdEl(NS,dir){const g=document.createElementNS(NS,'g');g.setAttribute('class','nerd '+dir);
  g.innerHTML='<g class="nb"><rect class="box" x="-6" y="-31" width="12" height="9" rx="1"/><path class="arm" d="M-3,-14 L-6,-24 M3,-14 L6,-24"/>'+
    '<circle class="head" cy="-14.5" r="6.5"/><path class="hair" d="M-6.3,-16.5 Q-3,-23 0,-20 Q3,-23 6.3,-16.5"/>'+
    '<circle class="gl" cx="-2.6" cy="-14.5" r="2.1"/><circle class="gl" cx="2.6" cy="-14.5" r="2.1"/><path class="gl" d="M-0.5,-14.5H0.5"/>'+
    '<path class="body" d="M0,-8 V2"/><path class="leg l1" d="M0,2 L-3,9"/><path class="leg l2" d="M0,2 L3,9"/></g>';return g}
function netAnimate(ts){const g=document.getElementById('net-blocks');if(!g)return;const nerds=MAP.view==='nerds';const NS='http://www.w3.org/2000/svg',tot=netTotals();
  const lanes=[['lan','up',tot.up],['lan','dn',tot.down]];for(const p of MAP.data.paths){if(!mShown(p.name))continue;const r=MAP.rates[p.name]||{down:0,up:0};lanes.push([p.name,'up',r.up],[p.name,'dn',r.down])}
  const keep=new Set();
  for(const [n,dir,rate] of lanes){const id='lane-'+dir+'-'+n,lane=document.getElementById(id);if(!lane||!lane.getTotalLength)continue;keep.add(id);
    let want=rate<256?0:Math.min(12,1+Math.round(Math.log10(rate/256)*2.4));const size=rate<256?0:Math.min(16,5+Math.log10(1+rate/1e4)*3.5);if(nerds)want=Math.min(5,Math.ceil(want/2));
    let mine=MAP.blocks.filter(b=>b.lane===id);
    while(mine.length<want){const r=nerds?nerdEl(NS,dir):document.createElementNS(NS,'rect');if(!nerds)r.setAttribute('class','net-block '+dir);if(n!=='lan'&&mDim(n))r.classList.add('dim');
      r.style.animationDelay=(-Math.random()).toFixed(2)+'s';g.appendChild(r);const o={lane:id,el:r,off:Math.random()};MAP.blocks.push(o);mine.push(o)}
    while(mine.length>want){const o=mine.pop();o.el.remove();MAP.blocks.splice(MAP.blocks.indexOf(o),1)}
    const len=lane.getTotalLength();let speed=0.00010+Math.min(0.0005,Math.log10(1+rate/1e4)*0.0001);if(nerds)speed*=0.45;
    mine.forEach((o,i)=>{let f=ts*speed+o.off+i/Math.max(1,want);f=f-Math.floor(f);if(dir==='dn')f=1-f;
      const pt=lane.getPointAtLength(f*len);
      if(nerds){o.el.setAttribute('transform','translate('+pt.x.toFixed(1)+','+(pt.y+(dir==='up'?-2:9)).toFixed(1)+') scale('+(dir==='dn'?-1:1)+',1)');return}
      o.el.setAttribute('x',(pt.x-size/2).toFixed(1));o.el.setAttribute('y',(pt.y-3.5).toFixed(1));o.el.setAttribute('width',size.toFixed(1));o.el.setAttribute('height','7')})}
  MAP.blocks=MAP.blocks.filter(b=>{if(keep.has(b.lane))return true;b.el.remove();return false})}
function mapView(v){MAP.view=v;try{localStorage.setItem('mpvpn-map-view',v)}catch(e){}document.querySelectorAll('.map-views button').forEach(b=>b.classList.toggle('on',b.dataset.v===v));mapRender()}
function mapCard(){let h='<div class="card map-card st-'+esc(MAP.style)+(MAP.on?'':' off')+'" id="map-card"><div class="map-head"><label class="switch" title="'+t('mapOnOff')+'"><input type="checkbox" id="map-on"'+(MAP.on?' checked':'')+' onchange="mapToggle(this.checked)"><span></span></label><h3>'+t('mapTitle')+'</h3><select id="map-style" onchange="mapStyle(this.value)" aria-label="'+t('mapStyle')+'">'+[['matrix','Matrix'],['cyberpunk','Cyberpunk'],['holo',t('stHolo')],['radar','Radar'],['pixel',t('stPixel')],['pirate',t('stPirate')],['antique',t('stAntique')],['binary',t('stBinary')],['hex','Hex only'],['classic',t('stClassic')],['minimal',t('stMinimal')]].map(([v,l])=>'<option value="'+v+'"'+(MAP.style===v?' selected':'')+'>'+l+'</option>').join('')+'</select><div class="map-views" role="group"><button type="button" data-v="map" class="'+(MAP.view==='map'?'on':'')+'" onclick="mapView(\'map\')">'+t('viewMap')+'</button><button type="button" data-v="net" class="'+(MAP.view==='net'?'on':'')+'" onclick="mapView(\'net\')">'+t('viewNet')+'</button><button type="button" data-v="nerds" class="'+(MAP.view==='nerds'?'on':'')+'" onclick="mapView(\'nerds\')">'+t('viewNerds')+'</button></div>';
  h+='<button class="btn-ico" onclick="mapTick()" title="'+t('mapRefresh')+'" aria-label="'+t('mapRefresh')+'">↻</button></div><div id="map-chips" class="map-chips" role="group" aria-label="'+t('mapPath')+'"></div><div id="map-box" class="map-box"></div><div id="map-table" class="table-wrap"></div><p class="hint map-hint">'+t('mapHint')+'</p></div>';return h}
function mapToggle(on){MAP.on=on;const cb=document.getElementById('map-on');if(cb)cb.checked=on;mapSetPref('on',on?'1':'0');const c=document.getElementById('map-card');if(c)c.classList.toggle('off',!on);if(on)startMap();else stopMap()}
function mapStyle(v){MAP.style=v;mapSetPref('style',v);const ss=document.getElementById('map-style');if(ss)ss.value=v;const c=document.getElementById('map-card');if(c)c.className='card map-card st-'+v+(MAP.on?'':' off');
  const cv=document.getElementById('map-rain');if(cv&&cv.getContext){try{const x=cv.getContext('2d');if(x)x.clearRect(0,0,cv.width,cv.height)}catch(e){}MX.cols=null}
  mapRender();if(MAP.on&&!MAP.raf&&window.requestAnimationFrame)MAP.raf=requestAnimationFrame(mapAnimate)}
async function startMap(){stopMap();if(!MAP.on)return;await mapLoad();
  mapRender();if(window.requestAnimationFrame)MAP.raf=requestAnimationFrame(mapAnimate);MAP.timer=setInterval(mapTick,2000)}

// ---- DHCP --------------------------------------------------------------
// MPVPN as DHCP server: devices get MPVPN as gateway and DNS automatically.
const DH={data:null,leases:[]};
function dhSuggest(prefix){const m=/^(\d+)\.(\d+)\.(\d+)\.\d+\/(\d+)$/.exec(prefix||'');if(!m||num(m[4])<16)return ['',''];const b=m[1]+'.'+m[2]+'.'+m[3]+'.';return [b+'100',b+'199']}
function dhLeft(exp){const d=new Date(exp);if(isNaN(d)||d.getFullYear()<2000)return '–';let s=Math.max(0,Math.round((d-Date.now())/1000));const h=Math.floor(s/3600),m=Math.floor(s/60)
  ;return h?h+' h '+(m-h*60)+' min':m+' min'}
async function renderDHCP(el){
  const d=await api('/api/dhcp');if(!d){el.innerHTML='<h2>DHCP</h2><p class="muted">'+t('dhNA')+'</p>';return}
  DH.data=d;const c=d.config||{},st=d.status||{},ifs=d.interfaces||[],cur=ifs.find(i=>i.name===(c.interface||d.default_interface))||ifs[0]||{},sug=dhSuggest(cur.prefix);
  let h='<h2>DHCP</h2><p class="hint">'+t('dhHint')+'</p>';
  h+='<div class="card"><div class="map-head"><label class="switch" title="'+t('dhOnOff')+'"><input type="checkbox" id="dh-on"'+(c.enabled?' checked':'')+' onchange="dhToggle(this.checked)"><span></span></label><h3 class="nomono">'+t('dhServer')+'</h3>';
  h+='<span class="badge '+(st.running?'ok':(st.error?'bad':''))+'" id="dh-state">'+(st.running?t('dhRunning'):(st.error?t('dhError'):t('off')))+'</span><span class="muted">'+(st.running?esc(st.interface)+' · '+esc(st.self||'')+' · '+esc(st.prefix||''):'')+'</span></div>';
  h+='<span id="dh-msg" role="status"></span>'+(st.error?'<p class="err">'+esc(trErr(st.error))+'</p>':'');
  h+='<div id="dh-rogue">'+dhRogueHTML(st)+'</div></div>';
  h+='<div class="card"><h3 class="nomono">'+t('dhSettings')+'</h3><form onsubmit="return dhSave(event)" class="form-grid dh-grid">';
  h+='<label>'+t('dhIface')+'<select name="interface">'+ifs.map(i=>'<option value="'+esc(i.name)+'"'+(i.name===cur.name?' selected':'')+'>'+esc(i.name)+' · '+esc(i.addr)+' ('+esc(i.prefix)+')</option>').join('')+'</select></label>';
  h+='<label>'+t('dhStart')+'<input name="range_start" value="'+esc(c.range_start||'')+'" placeholder="'+esc(sug[0])+'"></label>';
  h+='<label>'+t('dhEnd')+'<input name="range_end" value="'+esc(c.range_end||'')+'" placeholder="'+esc(sug[1])+'"></label>';
  h+='<label>'+t('dhLease')+'<input name="lease_time" value="'+esc(c.lease_time||'')+'" placeholder="12h"></label>';
  h+='<label>'+t('dhRouter')+'<input name="router" value="'+esc(c.router||'')+'" placeholder="'+esc(cur.addr||'')+' (MPVPN)"></label>';
  h+='<label>'+t('dhDNS')+'<input name="dns" value="'+esc((c.dns||[]).join(', '))+'" placeholder="'+esc(cur.addr||'')+' (MPVPN)"></label>';
  h+='<label>'+t('dhDomain')+'<input name="domain" value="'+esc(c.domain||'')+'" placeholder="lan"></label>';
  h+='<label>'+t('dhNTP')+'<input name="ntp" value="'+esc((c.ntp||[]).join(', '))+'" placeholder="'+t('optional')+'"></label>';
  h+='<label>MTU<input name="mtu" type="number" min="0" max="9000" value="'+(num(c.mtu)||'')+'" placeholder="'+t('optional')+'"></label>';
  h+='<label class="full">'+t('dhRoutes')+'<textarea name="routes" class="conf short" rows="2" spellcheck="false" placeholder="10.20.0.0/16 via 192.168.178.1">'+esc((c.routes||[]).join('\n'))+'</textarea></label>';
  h+='<div class="form-actions start full"><button class="btn" type="submit">'+t('save')+'</button><span id="dh-save" role="status"></span></div></form></div>';
  h+='<div class="card"><h3 class="nomono">'+t('dhLeases')+' <span class="live">● '+t('live')+'</span></h3><div class="table-wrap" id="dh-leases"></div></div>';
  h+='<div class="card"><h3 class="nomono">'+t('dhStatic')+'</h3><p class="hint">'+t('dhStaticHint')+'</p><div class="form-grid dh-st">';
  h+='<label>MAC<input id="ds-mac" placeholder="aa:bb:cc:dd:ee:ff" spellcheck="false"></label><label>IP<input id="ds-ip" placeholder="'+esc(sug[0]?sug[0].replace(/\.100$/,'.20'):'')+'"></label><label>'+t('dhName')+'<input id="ds-name" placeholder="nas" spellcheck="false"></label>';
  h+='<div class="form-actions"><button class="btn-sm" onclick="dhAddStatic()">'+t('dhAdd')+'</button><span id="ds-msg" class="err" role="alert"></span></div></div><div class="table-wrap" id="dh-static"></div></div>';
  el.innerHTML=h;dhStatics();dhRefresh();
}
function dhRogueHTML(st){const rs=(st&&st.rogues)||[];let h='';
  if(rs.length)h+='<div class="warn"><b>'+t('dhRogueT')+'</b> '+rs.map(r=>'<code>'+esc(r.server_ip)+'</code> '+t('dhOffers')+' <code>'+esc(r.offered)+'</code>'+(r.router?' (Gateway <code>'+esc(r.router)+'</code>)':'')).join(', ')+'<br>'+t('dhRogueHint')+'</div>';
  h+='<p class="muted small">'+(st&&st.last_scan&&new Date(st.last_scan).getFullYear()>2000?t('dhLastScan')+' '+esc(localTime(st.last_scan.replace('T',' ').replace(/\..*|Z$/,''))):'')+' <button type="button" class="btn-sm btn-ghost" onclick="dhScan(this)">'+t('dhScan')+'</button></p>';return h}
async function dhRefresh(){if(currentTab!=='dhcp')return;const ls=await api('/api/dhcp/leases');const el=document.getElementById('dh-leases');if(!ls||!el)return;DH.leases=ls;const dom=(DH.data&&DH.data.status&&DH.data.status.domain)||'lan';
  let h='<table><thead><tr><th>IP</th><th>MAC</th><th>'+t('dhName')+'</th><th>'+t('dhExpires')+'</th><th>'+t('dhType')+'</th><th></th></tr></thead><tbody>';
  if(!ls.length)h+='<tr><td colspan="6" class="muted">'+t('dhNoLeases')+'</td></tr>';
  for(const l of ls)h+='<tr><td><code>'+esc(l.ip)+'</code></td><td><code>'+esc(l.mac)+'</code></td><td>'+(l.hostname?esc(l.hostname)+'<span class="muted">.'+esc(dom)+'</span>':'<span class="muted">–</span>')+'</td><td class="nowrap">'+(l.static&&!(new Date(l.expires).getFullYear()>2000)?'–':dhLeft(l.expires))+'</td>'+
    '<td><span class="badge '+(l.static?'ok':'')+'">'+(l.static?t('dhFixed'):t('dhDyn'))+'</span></td><td class="nowrap">'+(l.static?'':'<button class="btn-sm" data-m="'+esc(l.mac)+'" data-i="'+esc(l.ip)+'" data-n="'+esc(l.hostname||'')+'" onclick="dhMakeStatic(this.dataset)">'+t('dhMakeFixed')+'</button> ')+'<button class="btn-sm btn-ghost" data-m="'+esc(l.mac)+'" onclick="dhRelease(this.dataset.m)">'+t('dhRelease')+'</button></td></tr>';
  el.innerHTML=h+'</tbody></table>';
  const d=await api('/api/dhcp');if(d&&currentTab==='dhcp'){DH.data=d;const st=d.status||{},b=document.getElementById('dh-state');if(b){b.className='badge '+(st.running?'ok':(st.error?'bad':''));b.textContent=st.running?t('dhRunning'):(st.error?t('dhError'):t('off'))}
    const r=document.getElementById('dh-rogue');if(r&&!r.contains(document.activeElement))r.innerHTML=dhRogueHTML(st)}}
async function dhStatics(){const d=DH.data,el=document.getElementById('dh-static');if(!el||!d)return;const ss=d.statics||[];
  let h='<table><thead><tr><th>MAC</th><th>IP</th><th>'+t('dhName')+'</th><th></th></tr></thead><tbody>';if(!ss.length)h+='<tr><td colspan="4" class="muted">'+t('dhNoStatic')+'</td></tr>';
  for(const x of ss)h+='<tr><td><code>'+esc(x.mac)+'</code></td><td><code>'+esc(x.ip)+'</code></td><td>'+esc(x.hostname||'–')+'</td><td><button class="btn-sm btn-red" data-m="'+esc(x.mac)+'" onclick="dhDelStatic(this.dataset.m)">'+t('del')+'</button></td></tr>';
  el.innerHTML=h+'</tbody></table>'}
async function dhToggle(on){const r=await send('POST','/api/dhcp/enabled',{enabled:on});if(!r.ok){msg('dh-msg',r.error);const cb=document.getElementById('dh-on');if(cb)cb.checked=!on;return}renderDHCP(document.getElementById('app'))}
async function dhSave(e){e.preventDefault();const f=e.target,v=n=>(f.querySelector('[name='+n+']').value||'').trim(),list=n=>v(n).split(/[\s,]+/).filter(Boolean);
  const body={enabled:!!(DH.data&&DH.data.config&&DH.data.config.enabled),interface:v('interface'),range_start:v('range_start')||f.querySelector('[name=range_start]').placeholder,range_end:v('range_end')||f.querySelector('[name=range_end]').placeholder,
    lease_time:v('lease_time'),router:v('router'),dns:list('dns'),domain:v('domain'),ntp:list('ntp'),mtu:parseInt(v('mtu'))||0,routes:v('routes').split('\n').map(x=>x.trim()).filter(Boolean)};
  const r=await send('PUT','/api/dhcp',body);if(!r.ok){msg('dh-save',r.error);return false}msg('dh-save',t('saved'),true);const d=await api('/api/dhcp');if(d)DH.data=d;return false}
async function dhAddStatic(){const g=id=>document.getElementById(id).value.trim();const r=await send('POST','/api/dhcp/static',{mac:g('ds-mac'),ip:g('ds-ip'),hostname:g('ds-name')});
  if(!r.ok){msg('ds-msg',r.error);return}const d=await api('/api/dhcp');if(d)DH.data=d;['ds-mac','ds-ip','ds-name'].forEach(i=>document.getElementById(i).value='');dhStatics();dhRefresh()}
async function dhMakeStatic(ds){const r=await send('POST','/api/dhcp/static',{mac:ds.m,ip:ds.i,hostname:ds.n});if(!r.ok){alertMsg(r.error);return}const d=await api('/api/dhcp');if(d)DH.data=d;dhStatics();dhRefresh()}
function alertMsg(m){msg('ds-msg',m)}
async function dhDelStatic(mac){if(!(await ask(t('dhDelStatic'),t('askDel'))))return;await fetch('/api/dhcp/static/'+encodeURIComponent(mac),{method:'DELETE'});const d=await api('/api/dhcp');if(d)DH.data=d;dhStatics();dhRefresh()}
async function dhRelease(mac){if(!(await ask(t('dhRelQ'))))return;await fetch('/api/dhcp/leases/'+encodeURIComponent(mac),{method:'DELETE'});dhRefresh()}
async function dhScan(b){if(b){b.disabled=true;b.textContent=t('dhScanning')}const r=await send('POST','/api/dhcp/scan',{});const el=document.getElementById('dh-rogue');if(r.ok&&el){el.innerHTML=dhRogueHTML(r.data.status)}else if(b){b.disabled=false;b.textContent=t('dhScan')}}

async function render(){
  const app=document.getElementById('app');stopMap();
  switch(currentTab){
    case 'dashboard': await renderDashboard(app);break;
    case 'uplinks': await renderUplinks(app);break;
    case 'connection': await renderConnection(app);break;
    case 'providers': await renderProviders(app);break;
    case 'rules': await renderRules(app);break;
    case 'lists': await renderLists(app);break;
    case 'sinkhole': await renderSinkhole(app);break;
    case 'leak': await renderLeak(app);break;
    case 'obfs': await renderObfs(app);break;
    case 'rotation': await renderRotation(app);break;
    case 'network': await renderNetwork(app);break;
    case 'dhcp': await renderDHCP(app);break;
    case 'proxy': await renderProxy(app);break;
    case 'telegram': await renderTelegram(app);break;
    case 'certs': await renderCerts(app);break;
    case 'backup': await renderBackup(app);break;
    case 'settings': await renderSettings(app);break;
    case 'audit': await renderAudit(app);break;
  }
}

async function renderDashboard(el){
  const d=await api('/api/status');if(!d)return;
  let h='<h2>'+t('dash');
  if(d.persist){const pv=d.persist.status==='persistent';h+=' <span class="badge '+(pv?'ok':'bad')+'" title="'+esc(d.persist.reason||'')+'">'+(pv?t('persOn'):t('persOff'))+'</span>'}
  if(d.image){const im=d.image,k={ok:'imgOk',failed:'imgFailed',unsigned:'imgUnsigned',unverifiable:'imgUnverifiable',off:'imgOff'}[im.status]||'imgUnverifiable';h+=' <span class="badge '+(im.status==='ok'?'ok':(im.status==='failed'?'bad':'warn'))+'" id="imgBadge" title="'+esc((im.version?im.version+' – ':'')+(im.reason||''))+'">'+t(k)+(im.untrusted?' · '+t('imgUntrusted'):'')+'</span>'}
  h+='</h2>';
  if(d.update)h+=updBanner(d.update);
  if(d.os_update)h+=osuBanner(d.os_update);
  if(d.panic)h+='<div class="em-banner">'+t('emPanicked')+'</div>';
  h+=lkBanner(d.ipv6_routers);
  if(typeof nwNavCount==='function')nwNavCount(d.new_devices||0);
  if(d.new_devices)h+='<div class="em-banner" style="background:#7c4a03;cursor:pointer" onclick="showTab(\'network\')">⚠ '+esc(t('dashNewDev').replace('{n}',num(d.new_devices)))+'</div>';
  h+=emDashCard(d);
  h+='<div class="grid">';
  h+='<div class="card"><h3>'+t('total')+'</h3>';
  h+=stat(t('strategy'),d.strategy)+stat(t('active'),d.active)+stat(t('req'),d.requests);
  h+=stat(t('tin'),fmtB(d.bytes_in))+stat(t('tout'),fmtB(d.bytes_out))+stat(t('dns'),d.dns_cache_size)+'</div>';
  for(const u of (d.uplinks||[])){
    const dq=(u.detail&&u.detail.psk&&!(u.detail.group&&u.detail.pq)?' <span class="badge psk" title="'+esc(t('pskT'))+'">PSK</span>':'')+(u.detail&&u.detail.group?(u.detail.pq?' <span class="badge pq" title="'+esc(t('pqYes')+': '+u.detail.group)+'">PQ</span>':' <span class="badge nopq" title="'+esc(t('pqNo')+': '+u.detail.group)+'">'+t('pqNoShort')+'</span>'):'');
    h+='<div class="card"><h3>'+esc(u.name)+' <span class="badge '+(u.healthy?'ok':'bad')+'">'+(u.healthy?'UP':'DOWN')+'</span>'+dq+'</h3>';
    h+=stat(t('weight'),u.weight)+stat('RTT',u.rtt_ms+' ms')+stat(t('active'),u.active);
    h+=stat('In',fmtB(u.bytes_in))+stat('Out',fmtB(u.bytes_out))+(u.heals?stat(t('heals'),num(u.heals)):'');
    const dw=u.detail;if(dw&&isWG(dw.type)){h+=(dw.type==='amneziawg'?stat(t('impType'),'AmneziaWG'):'')+(dw.transport&&dw.transport!=='udp'?stat('Transport',dw.transport):'')+(dw.handshake_age_s>=0?stat('Handshake',fmtAge(dw.handshake_age_s)):stat('Handshake','–'))}
    const dts=u.detail;if(dts&&dts.type==='client')h+=fcCard(u,dts);
    if(dts&&dts.type==='tailscale'){const tn=dts.tailnet||{};h+=stat(t('tsExit'),esc(dts.exit_node||'–')+(tn.exit_online?'':' <span class="badge warn">'+t('tsOffline')+'</span>'))+stat('Tailnet',esc(tn.backend_state||'–'))+(tn.ips&&tn.ips.length?stat('IP',esc(tn.ips.join(', '))):'')+(tn.auth_url?'<p class="small">'+t('tsLogin')+' <a href="'+esc(tn.auth_url)+'" target="_blank" rel="noopener">'+esc(tn.auth_url)+'</a></p>':'')+(tn.error&&!u.healthy?'<p class="err small">'+esc(tn.error)+'</p>':'')}
    const dt=u.detail;if(dt&&(dt.type==='openvpn'||dt.type==='ipsec'||dt.pq_required)){h+=(dt.ip?stat('IP',dt.ip):'')+(dt.error&&!u.healthy?'<p class="err small">'+esc(dt.error)+'</p>':'')}
    h+='</div>';
  }
  h+=await skCard();
  h+='</div>';
  const tp=await api('/api/dns/top?n=15');
  if(tp)h+=topCard(tp);
  el.innerHTML=h;
}
// Leak test: its own menu item (the dashboard refreshes every 3 seconds).
async function renderLeak(el){
  el.innerHTML='<h2>'+t('ltTitle')+'</h2><p class="hint">'+t('ltHint')+'</p><div class="card lt-card"><div class="form-actions start"><button type="button" class="btn" id="lt-run" onclick="runLeakTest(this)"'+(LT.busy?' disabled':'')+'>'+t('ltRun')+'</button></div><div id="lt-body" class="'+(LT.html?LT.cls:'muted small')+'">'+(LT.html||'')+'</div></div><div id="lk-body"></div>';
  await lkLoad()}
// The result is kept here so a re-render does not wipe it.
// WireGuard family: WireGuard and AmneziaWG share peers, obfuscation, rotation and transports.
function isWG(ty){return ty==='wireguard'||ty==='amneziawg'}
function typeBadge(ty){const m={ipsec:['ike','IPsec/IKEv2'],openvpn:['ovpn','OpenVPN'],amneziawg:['awg','AmneziaWG'],socks5:['socks','SOCKS5'],tailscale:['ts','Tailscale']}[ty]||['wg','WireGuard'];return '<span class="badge '+m[0]+'">'+m[1]+'</span>'}
function fmtAge(s){return s<120?s+' s':(s<7200?Math.round(s/60)+' min':Math.round(s/3600)+' h')}
const LT={html:'',cls:'',busy:false};
function ltShow(html,cls){LT.html=html;LT.cls=cls;const b=document.getElementById('lt-body');if(b){b.className=cls;b.innerHTML=html}const r=document.getElementById('lt-run');if(r)r.disabled=LT.busy}
async function runLeakTest(btn){LT.busy=true;ltShow(esc(t('ltRunning')),'muted small');
  const r=await send('GET','/api/leaktest');LT.busy=false;if(!r.ok){ltShow(esc(r.error),'err small');return}
  const d=r.data,leaks=(d.paths||[]).filter(p=>p.leak).length;
  // three outcomes: a leak (exit IP = WAN IP), no leak, or not every exit IP
  // determined (IP services rate-limited on shared VPN exit IPs – not a leak)
  const sum=leaks||!d.wan_ip?['bad',t('ltLeak')]:d.unknown?['warn',t('ltPartial').replace('{n}',d.unknown)]:['ok',t('ltOk')];
  let h='<div class="lt-sum badge '+sum[0]+'">'+esc(sum[1])+'</div>';
  h+='<table class="kv"><tbody>';
  h+='<tr><th>'+t('ltWan')+'</th><td>'+(d.wan_ip?'<code>'+esc(d.wan_ip)+'</code>':'<span class="err">'+esc(d.wan_error||'?')+'</span>')+'</td></tr>';
  h+='<tr><th>'+t('ltKs')+'</th><td>'+(d.kill_switch?'<span class="badge ok">'+t('ltOn')+'</span>':'<span class="badge bad">'+t('ltOff')+'</span>')+'</td></tr>';
  if(d.tunnel_dns)h+='<tr><th>'+t('ltDns')+'</th><td><code>'+esc(d.tunnel_dns)+'</code></td></tr>';
  h+='</tbody></table>';
  h+='<table class="lt-tbl"><thead><tr><th>'+t('ltUp')+'</th><th>'+t('ltExit')+'</th><th></th></tr></thead><tbody>';
  for(const p of (d.paths||[])){const b=p.leak?['bad',t('ltLeakBadge')]:p.unknown?['warn',t('ltUnknown')]:['ok','OK'];
    h+='<tr><td>'+esc(p.name)+'</td><td>'+(p.exit_ip?'<code>'+esc(p.exit_ip)+'</code>'+(p.exit_geo?' <span class="muted">'+esc(p.exit_geo)+'</span>':''):'–')+'</td>';
    h+='<td><span class="badge '+b[0]+'">'+esc(b[1])+'</span>'+(p.unknown?' <span class="muted">'+esc(t('ltUnknownHint'))+'</span>':'')+(p.reason?' <span class="muted small">'+esc(p.reason)+'</span>':'')+'</td></tr>'}
  ltShow(h+'</tbody></table><p class="muted small">'+esc(new Date().toLocaleTimeString())+'</p>','')}
// Top-Domains: the most asked sites and the way their queries went
function topCard(tp){const ds=tp.domains||[];
  let h='<details class="card top-card" id="top-card"'+(topOpen()?' open':'')+' ontoggle="topToggle(this.open)"><summary class="top-head"><h3>'+t('topd')+'</h3><span class="muted">'+num(tp.total)+' '+t('topQ')+' · '+num(tp.sites)+' '+t('topSites')+' · '+t('topSince')+' '+esc(fmt24(new Date(tp.since),false))+'</span>';
  h+='<button type="button" class="btn-sm btn-ghost" onclick="event.preventDefault();topReset()">'+t('topReset')+'</button></summary>';
  if(!ds.length)return h+'<p class="muted">'+t('topNone')+'</p></details>';
  const max=Math.max(1,ds[0].count);
  h+='<div class="table-wrap"><table class="top-tbl"><tbody>';
  for(const d of ds){const via=Object.entries(d.via||{}).sort((a,b)=>b[1]-a[1]).map(([k,v])=>'<span class="badge via">'+esc(k)+' '+num(v)+'</span>').join(' ');
    h+='<tr><td>'+esc(d.domain)+'</td><td class="top-bar"><span style="width:'+Math.max(2,Math.round(d.count/max*100))+'%"></span></td><td class="num">'+num(d.count)+'</td><td>'+via+'</td></tr>'}
  return h+'</tbody></table></div></details>'}
// the card's open/closed state survives the dashboard's refresh and reloads
function topOpen(){try{return localStorage.getItem('mpvpn-top-open')!=='0'}catch(e){return true}}
function topToggle(o){try{localStorage.setItem('mpvpn-top-open',o?'1':'0')}catch(e){}}
async function topReset(){const r=await send('DELETE','/api/dns/top');if(r.ok)render()}

// --- Backup: encrypted download, restore, automatic backups
const BK={lock:'pass',file:null,stored:'',checked:null};
async function renderBackup(el){
  const st=await send('GET','/api/backup/auto');const auto=st.ok?st.data:null;
  let h='<h2>'+t('bkTab')+'</h2><p class="hint">'+t('bkHint')+'</p>';
  h+='<div class="card"><h3 class="nomono">'+t('bkCreate')+'</h3><div class="bk-lock" role="radiogroup">';
  h+='<label><input type="radio" name="bk-lock" value="pass"'+(BK.lock==='pass'?' checked':'')+' onchange="bkLock(this.value)">'+t('bkLockPass')+'</label>';
  h+='<label><input type="radio" name="bk-lock" value="keys"'+(BK.lock==='keys'?' checked':'')+' onchange="bkLock(this.value)">'+t('bkLockKeys')+'</label></div>';
  h+='<div id="bk-pass"'+(BK.lock==='pass'?'':' hidden')+' class="form-grid"><label>'+t('bkPass')+'<input type="password" id="bk-p1" autocomplete="new-password" minlength="12"></label><label>'+t('bkPass2')+'<input type="password" id="bk-p2" autocomplete="new-password"></label>';
  h+='<div class="form-actions start full"><button type="button" class="btn-sm btn-ghost" onclick="bkGenPass()">'+t('bkGenPass')+'</button></div><div id="bk-passout" class="full"></div></div>';
  h+='<div id="bk-keys"'+(BK.lock==='keys'?'':' hidden')+' class="form-grid"><label class="full">'+t('bkKeys')+'<textarea id="bk-rcpt" class="conf short" rows="3" spellcheck="false" placeholder="age1pq1…"></textarea></label>';
  h+='<div class="form-actions start full"><button type="button" class="btn-sm btn-ghost" onclick="bkGenKey()">'+t('bkGenKey')+'</button></div><div id="bk-keyout" class="full"></div></div>';
  h+='<div class="form-grid"><label class="full">'+t('bkComment')+'<input id="bk-comment" maxlength="200"></label></div>';
  h+='<div class="form-actions start"><button type="button" class="btn" onclick="bkCreate(false)">'+t('bkDownload')+'</button>'+(auto?'<button type="button" class="btn-sm btn-ghost" onclick="bkCreate(true)">'+t('bkStore')+'</button>':'')+'<span id="bk-msg" role="status"></span></div>';
  h+='<p class="muted small">'+t('bkCrypto')+'<code class="bk-cmd">age -d -o backup.tar.gz mpvpn-backup-….age  # Passphrase\nage -d -i key.txt -o backup.tar.gz mpvpn-backup-….age  # '+t('bkLockKeys')+'</code></p></div>';
  // restore
  h+='<div class="card"><h3 class="nomono">'+t('bkRestore')+'</h3><div class="form-grid">';
  h+='<label class="full">'+t('bkFile')+'<input type="file" id="bk-file" accept=".age,application/octet-stream" onchange="bkPick(this)"></label><div id="bk-sel" class="full muted small">'+(BK.stored?t('bkSelected')+' <code>'+esc(BK.stored)+'</code>':'')+'</div>';
  h+='<label>'+t('bkLockPass')+'<input type="password" id="bk-rp" autocomplete="off"></label>';
  h+='<label>'+t('bkIdent')+'<textarea id="bk-id" class="conf short" rows="2" spellcheck="false" placeholder="AGE-SECRET-KEY-PQ-1…"></textarea><input type="file" id="bk-idfile" aria-label="'+t('bkIdentFile')+'" onchange="bkIdFile(this)"></label>';
  h+='<div class="form-actions start full"><button type="button" class="btn-sm" onclick="bkCheck()">'+t('bkCheck')+'</button><span id="bk-rmsg" role="status"></span></div></div><div id="bk-sum"></div></div>';
  // automatic
  if(auto){const a=auto.auto||{};
    h+='<div class="card"><div class="map-head"><label class="switch" title="'+t('bkAutoOnOff')+'"><input type="checkbox" id="ba-on"'+(a.enabled?' checked':'')+'><span></span></label><h3 class="nomono">'+t('bkAuto')+'</h3>';
    h+='<span class="muted">'+(a.enabled&&auto.next?t('bkNext')+': '+esc(fmt24(new Date(auto.next),false)):'')+'</span></div><p class="hint">'+t('bkAutoHint')+'</p>';
    if(auto.last_error)h+='<p class="err">'+t('bkLastErr')+': '+esc(auto.last_error)+'</p>';
    h+='<div class="form-grid three"><label>'+t('bkInterval')+'<select id="ba-int"><option value="daily"'+(a.interval!=='weekly'?' selected':'')+'>'+t('bkDaily')+'</option><option value="weekly"'+(a.interval==='weekly'?' selected':'')+'>'+t('bkWeekly')+'</option></select></label>';
    h+='<label>'+t('bkHour')+'<input type="number" id="ba-hour" min="0" max="23" value="'+num(a.hour)+'"></label><label>'+t('bkKeep')+'<input type="number" id="ba-keep" min="1" max="365" value="'+(num(a.keep)||7)+'"></label>';
    h+='<label class="full">'+t('bkKeys')+'<textarea id="ba-rcpt" class="conf short" rows="2" spellcheck="false" placeholder="age1pq1…">'+esc((a.recipients||[]).join('\n'))+'</textarea></label>';
    h+='<div class="form-actions start full"><button type="button" class="btn" onclick="bkAutoSave()">'+t('save')+'</button><button type="button" class="btn-sm btn-ghost" onclick="bkUseKeys()">'+t('bkUseKeys')+'</button><button type="button" class="btn-sm btn-ghost" onclick="bkRunNow(this)">'+t('bkRunNow')+'</button><span id="ba-msg" role="status"></span></div></div>';
    h+='<p class="muted small">'+t('bkDir')+': <code>'+esc(auto.dir||'')+'</code></p></div>';
    h+='<div class="card"><h3 class="nomono">'+t('bkFiles')+'</h3><div class="table-wrap" id="bk-files">'+bkFilesHTML(auto.files||[])+'</div></div>';
  }
  el.innerHTML=h;
}
function bkFilesHTML(fs){if(!fs.length)return '<p class="muted">'+t('bkNoFiles')+'</p>';
  let h='<table><thead><tr><th>'+t('bkFrom')+'</th><th>'+t('dhName')+'</th><th></th><th></th></tr></thead><tbody>';
  for(const f of fs)h+='<tr><td class="nowrap">'+esc(fmt24(new Date(f.created),false))+'</td><td><code>'+esc(f.name)+'</code> <span class="muted">'+fmtB(num(f.size))+'</span></td><td class="nowrap"><a class="btn-sm btn-ghost" href="/api/backup/files/'+encodeURIComponent(f.name)+'" download>'+t('bkDownload')+'</a> <button type="button" class="btn-sm" data-n="'+esc(f.name)+'" onclick="bkUseStored(this.dataset.n)">'+t('bkRestore')+'</button></td><td><button type="button" class="btn-sm btn-red" data-n="'+esc(f.name)+'" onclick="bkDel(this.dataset.n)">'+t('del')+'</button></td></tr>';
  return h+'</tbody></table>'}
function bkLock(v){BK.lock=v;document.getElementById('bk-pass').hidden=v!=='pass';document.getElementById('bk-keys').hidden=v!=='keys'}
function bkMsg(id,ok,txt){const m=document.getElementById(id);if(m){m.className=ok?'okmsg':'err';m.textContent=txt}}
function bkGenPass(){const A='abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789',n=A.length,lim=Math.floor(256/n)*n;
  // 30 characters from 56 (about 174 bits), rejection sampling against bias
  let p='',k=0;while(k<30){const b=new Uint8Array(64);crypto.getRandomValues(b);for(const v of b){if(v>=lim||k>=30)continue;p+=A[v-Math.floor(v/n)*n];k++;if(k<30&&k===Math.floor(k/6)*6)p+='-'}}
  document.getElementById('bk-p1').value=p;document.getElementById('bk-p2').value=p;
  document.getElementById('bk-passout').innerHTML='<div class="bk-secret">'+t('bkPassShown')+'<br><code>'+esc(p)+'</code></div>'}
async function bkGenKey(){const r=await send('POST','/api/backup/keypair');if(!r.ok){bkMsg('bk-msg',false,r.error);return}
  const ta=document.getElementById('bk-rcpt');ta.value=(ta.value.trim()?ta.value.trim()+'\n':'')+r.data.recipient;BK.identity=r.data.identity;
  document.getElementById('bk-keyout').innerHTML='<div class="bk-secret">'+t('bkKeyShown')+'<br><code>'+esc(r.data.identity)+'</code><br><button type="button" class="btn-sm" onclick="bkSaveKey()">'+t('bkKeySave')+'</button></div>'}
function bkSaveKey(){if(!BK.identity)return;const pub=document.getElementById('bk-rcpt').value.trim().split('\n').pop();
  bkSaveBlob(new Blob(['# MPVPN backup key, created '+fmt24(new Date())+'\n# public key: '+pub+'\n'+BK.identity+'\n'],{type:'text/plain'}),'mpvpn-backup-key.txt')}
function bkSaveBlob(blob,name){const u=URL.createObjectURL(blob);const a=document.createElement('a');a.href=u;a.download=name;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),2000)}
function bkLockBody(){if(BK.lock==='pass'){const p1=document.getElementById('bk-p1').value,p2=document.getElementById('bk-p2').value;if(p1!==p2)return {err:t('bkMismatch')};return {passphrase:p1}}
  return {recipients:document.getElementById('bk-rcpt').value.split('\n').map(x=>x.trim()).filter(Boolean)}}
async function bkCreate(store){const b=bkLockBody();if(b.err){bkMsg('bk-msg',false,b.err);return}b.comment=document.getElementById('bk-comment').value;b.store=!!store;
  bkMsg('bk-msg',true,'…');
  try{const r=await pwFetch('/api/backup',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});
    if(r.status===401){window.location='/login';return}
    if(!r.ok){let j={};try{j=await r.json()}catch(e){}bkMsg('bk-msg',false,(j&&j.error)||r.status);return}
    if(store){const j=await r.json();bkMsg('bk-msg',true,t('bkStored')+' '+j.name);const a=await send('GET','/api/backup/auto');const fl=document.getElementById('bk-files');if(a.ok&&fl)fl.innerHTML=bkFilesHTML(a.data.files||[]);return}
    const cd=r.headers.get('Content-Disposition')||'';const m=/filename="([^"]+)"/.exec(cd);const name=m?m[1]:'mpvpn-backup.age';
    bkSaveBlob(await r.blob(),name);bkMsg('bk-msg',true,t('bkDone')+' '+name);
  }catch(e){bkMsg('bk-msg',false,String(e))}}
function bkPick(inp){BK.file=inp.files&&inp.files[0]||null;BK.stored='';BK.checked=null;document.getElementById('bk-sel').textContent='';document.getElementById('bk-sum').innerHTML=''}
function bkUseStored(n){BK.stored=n;BK.file=null;BK.checked=null;const f=document.getElementById('bk-file');if(f)f.value='';const s=document.getElementById('bk-sel');if(s)s.innerHTML=t('bkSelected')+' <code>'+esc(n)+'</code>';document.getElementById('bk-sum').innerHTML='';document.getElementById('bk-rp').focus()}
function bkIdFile(inp){const f=inp.files&&inp.files[0];if(!f)return;const r=new FileReader();r.onload=()=>{document.getElementById('bk-id').value=String(r.result||'')};r.readAsText(f)}
function bkB64(buf){const b=new Uint8Array(buf);let s='';for(let i=0;i<b.length;i+=32768)s+=String.fromCharCode.apply(null,b.subarray(i,i+32768));return btoa(s)}
async function bkRestoreBody(){const body={passphrase:document.getElementById('bk-rp').value,identity:document.getElementById('bk-id').value};
  if(BK.stored)body.file=BK.stored;else if(BK.file)body.data=bkB64(await BK.file.arrayBuffer());else return null;return body}
async function bkCheck(){const body=await bkRestoreBody();if(!body){bkMsg('bk-rmsg',false,t('bkNeedFile'));return}bkMsg('bk-rmsg',true,'…');
  const r=await send('POST','/api/backup/restore',body);const el=document.getElementById('bk-sum');
  if(!r.ok){bkMsg('bk-rmsg',false,r.error);el.innerHTML='';return}bkMsg('bk-rmsg',true,'');const m=r.data.manifest||{},c=m.counts||{};
  el.innerHTML='<div class="bk-sum"><b>'+t('bkFrom')+' '+esc(fmt24(new Date(m.created),false))+'</b> · '+t('bkHost')+' <code>'+esc(m.host||'?')+'</code> · '+t('bkVer')+' <code>'+esc(m.version||'?')+'</code> · '+esc(m.lock==='keys'?t('bkLockKeys'):t('bkLockPass'))+(m.comment?' · „'+esc(m.comment)+'“':'')+'<br>'+t('bkContains')+': '+num(c.uplinks)+' '+t('bkUplinks')+', '+num(c.rules)+' '+t('bkRules')+', '+num(c.lists)+' '+t('bkLists')+', '+num(c.dhcp_static)+' '+t('bkStatics')+', '+num(c.settings)+' '+t('bkSettings')+'</div><div class="warn">'+t('bkRestoreWarn')+'</div><div class="form-actions start"><button type="button" class="btn btn-red" onclick="bkRestore(this)">'+t('bkDoRestore')+'</button><span id="bk-dmsg" role="status"></span></div>'}
async function bkRestore(btn){const body=await bkRestoreBody();if(!body)return;body.confirm=true;btn.disabled=true;
  const r=await send('POST','/api/backup/restore',body);btn.disabled=false;if(!r.ok){bkMsg('bk-dmsg',false,r.error);return}bkMsg('bk-dmsg',true,t('bkRestored'))}
function bkUseKeys(){const src=document.getElementById('bk-rcpt'),dst=document.getElementById('ba-rcpt');if(src&&dst&&src.value.trim())dst.value=src.value.trim()}
async function bkAutoSave(){const g=id=>document.getElementById(id);
  const r=await send('PUT','/api/backup/auto',{enabled:g('ba-on').checked,interval:g('ba-int').value,hour:num(g('ba-hour').value),keep:num(g('ba-keep').value),recipients:g('ba-rcpt').value.split('\n').map(x=>x.trim()).filter(Boolean)});
  if(!r.ok){bkMsg('ba-msg',false,r.error);return}bkMsg('ba-msg',true,t('saved'));setTimeout(()=>{if(currentTab==='backup')render()},900)}
async function bkRunNow(btn){btn.disabled=true;const r=await send('POST','/api/backup/run');btn.disabled=false;if(!r.ok){bkMsg('ba-msg',false,r.error);return}
  bkMsg('ba-msg',true,t('bkStored')+' '+r.data.name);const a=await send('GET','/api/backup/auto');const fl=document.getElementById('bk-files');if(a.ok&&fl)fl.innerHTML=bkFilesHTML(a.data.files||[])}
async function bkDel(n){if(!(await ask(t('bkDelQ'),t('askDel'))))return;await send('DELETE','/api/backup/files/'+encodeURIComponent(n));if(BK.stored===n)BK.stored='';const a=await send('GET','/api/backup/auto');const fl=document.getElementById('bk-files');if(a.ok&&fl)fl.innerHTML=bkFilesHTML(a.data.files||[])}

async function renderUplinks(el){
  const ups=await api('/api/uplinks');if(!ups)return;
  let h='<h2>'+t('ups')+'</h2>'+mapCard();
  if(FLASH){h+='<p class="okmsg flash" role="status">'+esc(FLASH)+'</p>';FLASH=''}
  h+='<div class="card up-addlink"><span class="hint" style="margin:0">'+t('upAddHint')+'</span><button class="btn" onclick="showTab(\'connection\')">'+t('upAddGo')+'</button></div>';
  h+='<div class="table-wrap"><table class="uptable"><thead><tr><th>'+t('name')+'</th><th>'+t('ip')+'</th><th>'+t('weight')+'</th><th>MTU</th><th>'+t('status')+'</th><th>'+t('actions')+'</th></tr></thead><tbody>';
  for(const u of (ups||[])){
    const ov=u.type==='openvpn',ik=u.type==='ipsec';
    h+='<tr class="uprow"><td data-l="'+t('name')+'"><b>'+esc(u.name)+'</b> '+typeBadge(u.type)+(u.pq?' <span class="badge pq" title="'+(ov?t('pqReqT'):ik?t('pqReqIKE'):t('pqReqWG'))+'">PQ</span>':'')+'</td><td data-l="'+t('ip')+'">'+esc(u.local_ip)+'</td><td data-l="'+t('weight')+'">'+num(u.weight)+'</td><td data-l="MTU">'+(num(u.mtu)||'auto')+'</td>';
    h+='<td data-l="'+t('status')+'"><span class="badge '+(u.enabled?'ok':'bad')+'">'+(u.enabled?t('on'):t('off'))+'</span></td>';
    h+='<td class="nowrap"><button class="btn-sm" onclick="editUplink('+num(u.id)+')">'+t('edit')+'</button> <button class="btn-sm btn-red" onclick="delUplink('+num(u.id)+')">'+t('del')+'</button></td></tr>';
    h+='<tr class="editrow" id="ed-'+num(u.id)+'" hidden><td colspan="6"><div class="form-grid edit-grid">';
    h+='<label>'+t('weight')+'<input id="ew-'+num(u.id)+'" type="number" min="1" max="1000" value="'+num(u.weight)+'"></label>';
    h+='<label><span>'+t('locIP')+'</span><input id="ei-'+num(u.id)+'" value="'+esc(u.local_ip)+'" spellcheck="false"></label>';
    h+='<label>MTU<input id="em2-'+num(u.id)+'" type="number" min="0" max="9000" value="'+(num(u.mtu)||'')+'" placeholder="auto" title="'+t('mtuAuto')+'"></label>';
    h+='<label class="switch-label">'+t('status')+'<span class="switch-row"><span class="switch"><input id="ee-'+num(u.id)+'" type="checkbox"'+(u.enabled?' checked':'')+'><span></span></span>'+t('on')+'</span></label>';
    h+='<label class="switch-label" title="'+(ov?t('pqReqT'):ik?t('pqReqIKE'):t('pqReqWG'))+'">'+t('pqReq')+'<span class="switch-row"><span class="switch"><input id="epq-'+num(u.id)+'" type="checkbox"'+(u.pq?' checked':'')+'><span></span></span>'+t('on')+'</span></label>';
    h+='<label class="full"><span>'+t('wg')+' <button type="button" class="btn-sm btn-ghost" id="rk-'+num(u.id)+'" onclick="revealKey('+num(u.id)+')">'+t('revealKey')+'</button></span><textarea id="ec-'+num(u.id)+'" class="conf" rows="12" spellcheck="false" autocomplete="off"></textarea></label>';
    if(ov)h+='<label class="full"><span>'+t('ovCerts')+' <span class="muted">('+t('optional')+')</span></span><input id="ecf-'+num(u.id)+'" type="file" multiple accept="'+OV_ACCEPT+'"><span class="hint small">'+t('ovCertsHint')+' '+t('ovCertsEdit')+'</span></label>';
    h+='</div><div class="form-actions"><span id="em-'+num(u.id)+'" class="err" role="alert"></span><button class="btn-sm btn-ghost" onclick="editUplink('+num(u.id)+')">'+t('cancel')+'</button><button class="btn-sm" onclick="saveUplink('+num(u.id)+')">'+t('save')+'</button></div></td></tr>';
  }
  h+='</tbody></table></div>';el.innerHTML=h;
  startMap();
}

async function renderRules(el){
  const rules=await api('/api/rules');if(!rules)return;
  const ups=await api('/api/uplinks')||[];
  let h='<h2>'+t('rules')+'</h2><p class="hint">'+t('ruleHint')+'</p>';
  h+='<div class="card" id="newrule"><h3>'+t('addRule')+'</h3><div class="form-grid three">';
  h+='<label><span>'+t('ruleSrc')+'</span><input id="nr-src" placeholder="10.10.0.0/24" spellcheck="false" title="'+esc(t('ruleSrcHint'))+'"></label>';
  h+='<label>Domain<input id="nr-dom" placeholder="*.netflix.com" spellcheck="false"></label>';
  h+='<label><span>Dst IP / CIDR</span><input id="nr-ip" placeholder="8.8.8.0/24" spellcheck="false"></label>';
  h+='<label>'+t('port')+'<input id="nr-port" type="number" min="0" max="65535" placeholder="0 = '+t('any')+'"></label>';
  h+='<label>Uplink<select id="nr-up">'+ups.map(u=>'<option value="'+esc(u.name)+'">'+esc(u.name)+'</option>').join('')+'<option value="direct">'+t('directOpt')+'</option></select></label>';
  h+='<label><span>'+t('prio')+' <span class="muted">(0 = '+t('highest')+')</span></span><input id="nr-prio" type="number" min="0" value="0"></label>';
  h+='</div><div class="form-actions"><span id="nr-err" class="err" role="alert"></span><button class="btn" onclick="addRule()">'+t('addRule')+'</button></div></div>';
  h+='<div class="table-wrap"><table><thead><tr><th>'+t('prio')+'</th><th>'+t('ruleSrc')+'</th><th>Domain</th><th>Dst IP</th><th>'+t('port')+'</th><th>'+t('proto')+'</th><th>Uplink</th><th>'+t('actions')+'</th></tr></thead><tbody>';
  for(const r of (rules||[])){
    h+='<tr><td>'+num(r.priority)+'</td><td>'+esc(r.src_ip||t('any'))+'</td><td>'+esc(r.domain||'-')+'</td><td>'+esc(r.dst_ip||'-')+'</td><td>'+(num(r.dst_port)||'-')+'</td><td>'+(r.proto?'TCP/UDP':'-')+'</td><td>'+esc(upLabel(r.uplink_name))+'</td>';
    h+='<td><button class="btn-sm btn-red" onclick="delRule('+num(r.id)+')">'+t('del')+'</button></td></tr>';
  }
  h+='</tbody></table></div>';el.innerHTML=h;
}

// DNS upstreams for the direct (WAN) target: UDP, DNS over TLS, DNS over HTTPS
const DNS_PRESETS=[['Quad9 DoT','tls://9.9.9.9#dns.quad9.net, tls://149.112.112.112#dns.quad9.net'],['Quad9 DoH','https://dns.quad9.net/dns-query'],
  ['Cloudflare DoT','tls://1.1.1.1#cloudflare-dns.com, tls://1.0.0.1#cloudflare-dns.com'],['Cloudflare DoH','https://cloudflare-dns.com/dns-query'],
  ['Mullvad DoH','https://dns.mullvad.net/dns-query'],['dns0.eu DoH','https://dns0.eu/dns-query'],['System/Router','']];
function setDirectDNS(v){const i=document.querySelector('[name=dns_direct]');if(i){i.value=v;i.focus()}}
async function renderSettings(el){
  const s=await api('/api/settings');if(!s)return;
  const grp=(id,title,body,open)=>'<details class="set-group" id="sg-'+id+'"'+(sgOpen(id,open)?' open':'')+' ontoggle="sgSave(this)"><summary>'+title+'</summary><div class="sg-body">'+body+'</div></details>';
  const rk=(s.restart_keys||'').split(',');
  const lbl=(k,l)=>'<span>'+(rk.includes(k)?l+' <span class="muted">('+t('restart')+')</span>':l)+'</span>';
  let h='<h2>'+t('set')+'</h2><form id="set-form" onsubmit="return saveSettings(event)">';
  let g='<div class="form-grid">';
  g+=selectField('strategy',lbl('strategy',t('strategy')+' <button type="button" class="ibtn" id="st-info-btn" onclick="stInfo()" aria-expanded="false" title="'+esc(t('stInfo'))+'">i</button>'),s.strategy,STRATEGIES);
  g+='<div class="full st-info" id="st-info" hidden><strong>'+t('stInfo')+'</strong><ul>'+STRATEGIES.map(x=>'<li>'+t('st_'+x)+'</li>').join('')+'</ul></div>';
  g+=field('tun_name',lbl('tun_name',t('tun')),s.tun_name,'mpvpn0');
  g+=field('tun_mtu',lbl('tun_mtu',t('mtu')),s.tun_mtu,'1420');
  g+=field('tun_address',lbl('tun_address',t('addr')),s.tun_address,'10.99.0.1/24');
  g+=field('health_probe',lbl('health_probe',t('probe')),s.health_probe,'1.1.1.1:443');
  g+=field('health_interval',lbl('health_interval',t('ival')),s.health_interval,'5s');
  g+=yesNoField('pq_auto',lbl('pq_auto',t('pqAuto')),s.pq_auto||'yes',t('privOn'),t('privOff'));
  g+=yesNoField('mullvad_api',lbl('mullvad_api',t('mullvadApi')),s.mullvad_api||'yes',t('privOn'),t('privOff'))+'</div><p class="hint small">'+t('pqAutoHint')+'</p><p class="hint small">'+t('mullvadApiHint')+'</p>';
  h+=grp('routing',t('gRouting'),g,true);
  g='<div class="form-grid">';
  g+=field('dns_local',lbl('dns_local',t('dnsl')),s.dns_local,'127.0.0.1:53');
  g+=field('dns_tunnel',lbl('dns_tunnel',t('dnst')),s.dns_tunnel,'1.1.1.1:53');
  g+=field('dns_direct',lbl('dns_direct',t('dnsd')),s.dns_direct,t('dnsdPh'));
  g+='<div class="full dns-presets"><span class="muted">'+t('dnsdPre')+'</span>';
  for(const [n,v] of DNS_PRESETS)g+='<button type="button" class="btn-sm btn-ghost" data-v="'+esc(v)+'" onclick="setDirectDNS(this.dataset.v)">'+esc(n)+'</button>';
  g+='<span class="muted">'+t('dnsdHint')+'</span></div></div>';
  h+=grp('dns',t('gDNS'),g,false);
  g='<p class="hint">'+t('privHint')+'</p><div class="form-grid">';
  g+=yesNoField('no_log',lbl('no_log',t('privNoLog')),s.no_log,t('privOn'),t('privOff'));
  g+=yesNoField('dns_top_domains',lbl('dns_top_domains',t('privTop')),s.dns_top_domains,t('privOn'),t('privOff'))+'</div>';
  h+=grp('priv',t('gPriv'),g,false);
  g='<p class="hint">'+t('accHint')+'</p><div class="form-grid">';
  g+=field('admin_listen',lbl('admin_listen',t('admListen')),s.admin_listen,':8443');
  g+=field('ssh_port',lbl('ssh_port',t('sshPort')),s.ssh_port,t('sshPortPh'));
  g+='<label><span>'+t('sshPw')+'</span><select name="ssh_password"><option value=""'+(s.ssh_password?'':' selected')+'>'+t('sshUnchanged')+'</option><option value="yes"'+(s.ssh_password==='yes'?' selected':'')+'>'+t('sshPwYes')+'</option><option value="no"'+(s.ssh_password==='no'?' selected':'')+'>'+t('sshPwNo')+'</option></select></label>';
  g+=field('ssh_user',lbl('ssh_user',t('sshUser')),s.ssh_user,'root');
  g+='<label class="full"><span>'+t('sshKeys')+'</span><textarea name="ssh_keys" class="conf" rows="4" spellcheck="false" placeholder="ssh-ed25519 AAAA… alice@laptop&#10;ssh-rsa AAAA… alice@pc">'+esc(s.ssh_keys||'')+'</textarea></label></div>';
  h+=grp('access',t('gAccess'),g,false);
  h+='</form>';
  g='<div class="card pwcard"><h3>'+t('pwTitle')+'</h3><form onsubmit="return changePw(event)" class="form-grid" autocomplete="on">';
  g+='<input type="text" name="username" value="admin" autocomplete="username" hidden>';
  g+='<label>'+t('pwCur')+'<input id="pw-cur" type="password" autocomplete="current-password" required></label>';
  g+='<label>'+t('pwNew')+'<input id="pw-new" type="password" autocomplete="new-password" minlength="8" required></label>';
  g+='<label>'+t('pwRep')+'<input id="pw-rep" type="password" autocomplete="new-password" minlength="8" required></label>';
  g+='<div class="form-actions start"><button class="btn" type="submit">'+t('pwSave')+'</button><span id="pw-msg" class="err" role="status"></span></div></form></div>';
  g+='<div class="card" id="tfa-card"><h3>'+t('tfaTitle')+'</h3><div id="tfa-body" class="muted">…</div></div>';
  h+=grp('security',t('gSecurity'),g,false);
  g='<div class="card" id="mg-card"><h3>'+t('mgTitle')+'</h3><p class="hint">'+t('mgHint')+'</p><div id="mg-body" class="muted">…</div></div>';
  g+='<div class="card" id="ts-card"><h3>'+t('tsTitle')+'</h3><p class="hint">'+t('tsHint')+'</p><div id="ts-body" class="muted">…</div></div>';
  g+='<div class="card" id="rw-card"><h3>'+t('rwTitle')+'</h3><p class="hint">'+t('rwHint')+'</p><div id="rw-body" class="muted">…</div></div>';
  h+=grp('remote',t('gRemote'),g,false);
  g='';
  g+='<div class="card" id="upd-card"><h3>'+t('updTitle')+'</h3><p class="hint">'+t('updHint')+'</p><div id="upd-body" class="muted">…</div></div>';
  g+='<div class="card" id="osu-card"><h3>'+t('osuTitle')+'</h3><p class="hint">'+t('osuHint')+'</p><div id="osu-body" class="muted">…</div></div>';
  h+=grp('licupd',t('gLicUpd'),g,false);
  g='<div class="card" id="em-card"><h3>'+t('emDm')+'</h3><p class="hint">'+t('emDmHint')+'</p><div id="em-dm-body" class="muted">…</div></div>';
  g+='<div class="card" id="pm-card"><h3>'+t('pmTitle')+'</h3><p class="hint">'+t('pmHint')+'</p><div id="pm-body" class="muted">…</div></div>';
  h+=grp('emergency',t('gEmergency'),g,false);
  g='<div class="card" id="log-card"><button type="button" class="btn-sm" onclick="loadLogs()">'+t('logLoad')+'</button><pre id="log-body" class="conf" style="max-height:24em;overflow:auto;white-space:pre-wrap" hidden></pre></div>';
  h+=grp('logs',t('gLogs'),g,false);
  // Save for the four setting groups above: bottom right, stays in view.
  h+='<div class="set-save"><span id="set-msg" class="err" role="status"></span><button class="btn" type="submit" form="set-form" id="set-save">'+t('save')+'</button></div>';
  el.innerHTML=h;
  renderTwoFA();
  renderDeadman();
  renderUpdate();
  renderOSUpdate();
  renderParanoid();
  renderMgmt();renderTailscale();
  renderRW();
}
// --- Obfuscation tab ------------------------------------------------------------
let OB=null;
async function renderObfs(el){
  const r=await send('GET','/api/obfuscation');
  let h='<h2>'+t('obTab')+'</h2><p class="hint">'+t('obIntro')+'</p>';
  if(!r.ok){el.innerHTML=h+'<p class="err">'+esc(r.error)+'</p>';return}
  OB=r.data;const off=!OB.built_in;
  if(!OB.built_in)h+='<p class="warn">'+t('obNoBuild')+'</p>';
  h+='<div class="card"><h3>'+t('obUpTitle')+'</h3><p class="hint">'+t('obUpHint')+'</p><table class="uptable"><thead><tr><th>'+t('obName')+'</th><th>'+t('obState')+'</th><th>'+t('obURL')+'</th><th>'+t('obMode')+'</th><th></th></tr></thead><tbody>';
  for(const u of (OB.uplinks||[])){
    const tr=u.transport?'<span class="badge '+(u.transport==='udp'?'':'ok')+'">'+esc(u.transport.toUpperCase())+'</span>':'';
    if(!isWG(u.type)){h+='<tr><td>'+esc(u.name)+'</td><td colspan="4" class="muted small">'+t('obOVPN')+'</td></tr>';continue}
    h+='<tr><td>'+esc(u.name)+'</td><td>'+tr+'</td><td><code>'+esc(u.url||t('obNone'))+'</code>'+(u.url?' <span class="muted small">'+(u.has_token?t('obHasToken'):t('obNoToken'))+'</span>':'')+(u.error?'<div class="err small">'+esc(u.error)+'</div>':'')+'</td><td>'+esc(u.mode||'')+'</td>';
    h+='<td><button type="button" class="btn-sm btn-ghost ob-edit" data-id="'+u.id+'"'+(off?' disabled':'')+' onclick="obEdit('+u.id+')">'+(u.url?t('obChange'):t('obEdit'))+'</button></td></tr>';
    h+='<tr class="ob-form-row" id="ob-f-'+u.id+'" hidden><td colspan="5"><div class="form-grid">';
    h+='<label><span>'+t('obURL')+'</span><input class="ob-url" value="'+esc(u.url||'')+'" placeholder="wss://relay.example.com/tunnel"></label>';
    h+='<label><span>'+t('obToken')+'</span><input class="ob-token" type="password" autocomplete="off" placeholder="'+esc(u.has_token?t('obTokenKeep'):'')+'"></label>';
    h+='<label><span>'+t('obMode')+'</span><select class="ob-mode"><option'+(u.mode!=='always'?' selected':'')+'>auto</option><option'+(u.mode==='always'?' selected':'')+'>always</option></select></label>';
    h+='<label><span>'+t('obPin')+'</span><input class="ob-pin" value="'+esc(u.pin||'')+'"></label>';
    h+='<label><span>'+t('obSNI')+'</span><input class="ob-sni" value="'+esc(u.sni||'')+'"></label></div>';
    h+='<div class="form-actions start"><button type="button" class="btn-sm" onclick="obSave('+u.id+',false)">'+t('obSave')+'</button>'+(u.url?' <button type="button" class="btn-sm btn-ghost" onclick="obSave('+u.id+',true)">'+t('obRemove')+'</button>':'')+' <span class="ob-msg" id="ob-msg-'+u.id+'" role="status"></span></div></td></tr>'}
  h+='</tbody></table></div>';
  const v=k=>esc(OB[k]||'');
  h+='<div class="card"><h3>'+t('obSrvTitle')+'</h3><p class="hint">'+t('obSrvHint')+'</p><div class="form-grid">';
  h+='<label><span>'+t('obEnabled')+'</span><select id="obs-enabled"'+(off?' disabled':'')+'><option value="no"'+(OB.obfs_enabled==='yes'?'':' selected')+'>'+t('off')+'</option><option value="yes"'+(OB.obfs_enabled==='yes'?' selected':'')+'>'+t('privOn')+'</option></select></label>';
  h+='<label><span>'+t('obMode')+'</span><select id="obs-mode"><option'+(OB.obfs_mode!=='tls'?' selected':'')+'>websocket</option><option'+(OB.obfs_mode==='tls'?' selected':'')+'>tls</option></select></label>';
  h+='<label><span>'+t('obListen')+'</span><input id="obs-listen" value="'+v('obfs_listen')+'" placeholder=":443"></label>';
  h+='<label><span>'+t('obTarget')+'</span><input id="obs-target" value="'+v('obfs_target')+'" placeholder="127.0.0.1:51820"></label>';
  h+='<label><span>'+t('obPath')+'</span><input id="obs-path" value="'+v('obfs_path')+'" placeholder="/tunnel"></label>';
  h+='<label><span>'+t('obDomain')+'</span><input id="obs-domain" value="'+v('obfs_domain')+'"></label>';
  h+='<label><span>'+t('obDecoy')+'</span><input id="obs-decoy" value="'+v('obfs_decoy')+'" placeholder="/var/www/decoy"></label>';
  h+='<label><span>'+t('obSrvToken')+' <span class="muted small">('+(OB.has_token?t('obHasToken'):t('obNoToken'))+')</span></span><input id="obs-token" type="password" autocomplete="off"></label></div>';
  h+='<div class="form-actions start"><button type="button" class="btn-sm" id="obs-save" onclick="obSrvSave()"'+(off?' disabled':'')+'>'+t('obSave')+'</button> <span id="obs-msg" role="status"></span></div></div>';
  h+='<div class="card"><h3>'+t('obCliTitle')+'</h3><p class="hint">'+t('obCliHint')+'</p><div class="form-grid"><label><span>'+t('obCliHost')+'</span><input id="obc-host" value="'+v('obfs_domain')+'" placeholder="vps.example.com"></label></div><div class="form-actions start"><button type="button" class="btn-sm" id="obc-show" onclick="obCli()"'+(off?' disabled':'')+'>'+t('obCliShow')+'</button> <span id="obc-msg" role="status"></span></div><textarea id="obc-out" class="conf ctl" rows="5" readonly hidden spellcheck="false"></textarea><div class="note">'+t('obCliMac')+'</div></div>';
  h+='<div class="form-actions start"><button type="button" class="btn-sm" id="obc-show" onclick="obCli()"'+(off?' disabled':'')+'>'+t('obCliShow')+'</button> <span id="obc-msg" role="status"></span></div><textarea id="obc-out" class="conf" rows="5" readonly hidden spellcheck="false"></textarea><p class="hint small">'+t('obCliMac')+'</p></div>';
  el.innerHTML=h}
function obEdit(id){const f=document.getElementById('ob-f-'+id);if(f)f.hidden=!f.hidden}
async function obSave(id,remove){const f=document.getElementById('ob-f-'+id);const q=c=>f.querySelector(c).value.trim();
  const r=await send('PUT','/api/obfuscation/uplink',remove?{id,remove:true}:{id,url:q('.ob-url'),token:q('.ob-token'),mode:q('.ob-mode'),pin:q('.ob-pin'),sni:q('.ob-sni')});
  if(!r.ok){msg('ob-msg-'+id,trErr(r.error));return}msg('ob-msg-'+id,t('obUpSaved'),true);setTimeout(()=>{if(currentTab==='obfs')render()},1200)}
async function obCli(){const host=document.getElementById('obc-host').value.trim();
  const r=await send('GET','/api/obfuscation/client?host='+encodeURIComponent(host));const o=document.getElementById('obc-out');
  if(!r.ok){o.hidden=true;msg('obc-msg',trErr(r.error));return}o.value=r.data.section;o.hidden=false;msg('obc-msg',r.data.running?t('obCliOk'):t('obCliNoRun'),true)}
async function obSrvSave(){const q=id=>document.getElementById(id).value.trim();
  const r=await send('PUT','/api/obfuscation',{obfs_enabled:q('obs-enabled'),obfs_mode:q('obs-mode'),obfs_listen:q('obs-listen'),obfs_target:q('obs-target'),obfs_path:q('obs-path')||'/tunnel',obfs_domain:q('obs-domain'),obfs_decoy:q('obs-decoy'),token:q('obs-token')});
  if(!r.ok){msg('obs-msg',trErr(r.error));return}msg('obs-msg',t('obSaved'),true)}
// --- Rotation tab (Pro: network fingerprint) ------------------------------------
let RO=null;
function roAutoGroup(n){n=String(n).toLowerCase();const m=n.search(/[-_ .]/);return m>0?n.slice(0,m):n}
async function renderRotation(el){
  const [r,sr]=await Promise.all([send('GET','/api/rotation'),send('GET','/api/settings')]);
  let h='<h2>'+t('roTab')+'</h2><p class="hint">'+t('roIntro')+'</p>';
  if(!r.ok){el.innerHTML=h+'<p class="err">'+esc(trErr(r.error))+'</p>';return}
  RO=r.data;const st=RO.state||{},cfg=(sr.ok&&sr.data)||{},off=false,dis='';
  const ups=RO.uplinks||[],pool=(cfg.rotation_pool||'').split(',').map(x=>x.trim()).filter(Boolean),all=!pool.length;
  const groups=st.groups||{},inPool=n=>all||pool.includes(n),act=st.active||[];
  const poolUps=ups.filter(u=>inPool(u.name)),resting=poolUps.filter(u=>!act.includes(u.name)).map(u=>u.name),outside=ups.filter(u=>!inPool(u.name)).map(u=>u.name);
  const chips=(list,cls)=>list.length?list.map(n=>'<span class="chip '+cls+'">'+esc(n)+'</span>').join(''):'<span class="muted">–</span>';
  const sec=(id,title,body,open)=>'<details class="set-group" id="sg-'+id+'"'+(sgOpen(id,open)?' open':'')+' ontoggle="sgSave(this)"><summary>'+title+'</summary><div class="sg-body">'+body+'</div></details>';
  // status
  let g='<table class="kv ro-status"><tr><th>'+t('roStatus')+'</th><td>'+(st.enabled?'<span class="badge ok">'+t('privOn')+'</span>':'<span class="badge">'+t('off')+'</span>')+'</td></tr>';
  if(!st.enabled)g+='<tr><th></th><td class="muted">'+t('roOffHint')+'</td></tr>';
  else{
    g+='<tr><th>'+t('roMode')+'</th><td>'+(st.auto?esc(t('roEvery').replace('{i}',cfg.rotation_interval||st.interval||'')):t('roByHand'))+'</td></tr>';
    g+='<tr><th>'+t('roActiveNow')+'</th><td>'+chips(act,'on')+' <span class="muted small">'+esc(t('roOfN').replace('{k}',act.length).replace('{n}',poolUps.length))+'</span></td></tr>';
    g+='<tr><th>'+t('roResting')+'</th><td>'+(st.all?'<span class="muted">'+t('roNoneAll')+'</span>':chips(resting,'rest'))+'</td></tr>';
    if(outside.length)g+='<tr><th>'+t('roOutside2')+'</th><td>'+chips(outside,'out')+'</td></tr>';
    g+='<tr><th>'+t('roLast')+'</th><td>'+(st.last?esc(new Date(st.last).toLocaleString()):'<span class="muted">'+t('roNoHist')+'</span>')+'</td></tr>';
    if(st.auto&&st.next)g+='<tr><th>'+t('roNext')+'</th><td>'+esc(new Date(st.next).toLocaleString())+'</td></tr>'}
  g+='</table>'+(st.error?'<p class="err small">'+esc(st.error)+'</p>':'');
  g+='<div class="form-actions start"><button type="button" class="btn-sm" id="ro-now" onclick="roNow()"'+(off||!st.enabled?' disabled':'')+'>'+t('roNow')+'</button> <span id="ro-now-msg" role="status"></span></div>';
  h+=sec('rostatus',t('roState'),g,true);
  // settings + pool
  const sel=(id,v,opts,on)=>'<select id="'+id+'"'+dis+(on?' onchange="'+on+'"':'')+'>'+opts.map(([k,l])=>'<option value="'+k+'"'+(v===k?' selected':'')+'>'+l+'</option>').join('')+'</select>';
  const auto=(cfg.rotation_mode||'manual')==='auto';
  g='<div class="form-grid two">';
  g+='<label><span>'+t('roEnable')+'</span>'+sel('ro-on',cfg.rotation==='yes'?'yes':'no',[['no',t('off')],['yes',t('privOn')]])+'</label>';
  g+='<label><span>'+t('roUnit')+'</span>'+sel('ro-unit',cfg.rotation_unit||'uplink',[['uplink',t('roUnitUp')],['provider',t('roUnitProv')]])+'<small class="muted">'+t('roUnitHint')+'</small></label>';
  g+='<label><span>'+t('roCount')+'</span><input id="ro-active" type="number" min="0" max="64" value="'+esc(cfg.rotation_active||'1')+'"'+dis+'><small class="muted">'+t('roCountHint')+'</small></label>';
  g+='<label><span>'+t('roOrder')+'</span>'+sel('ro-order',cfg.rotation_order||'random',[['random',t('roRandom')],['sequential',t('roSeq')]])+'</label>';
  g+='<label><span>'+t('roMode')+'</span>'+sel('ro-mode',auto?'auto':'manual',[['manual',t('roManual')],['auto',t('roAutoT')]],"document.getElementById('ro-int-l').hidden=this.value!=='auto'")+'</label>';
  g+='<label id="ro-int-l"'+(auto?'':' hidden')+'><span>'+t('roInterval')+'</span><input id="ro-interval" value="'+esc(cfg.rotation_interval||'6h')+'" placeholder="30m, 6h, 1d"'+dis+'></label>';
  g+='<label><span>'+t('roEp')+'</span>'+sel('ro-ep',cfg.rotation_endpoints==='no'?'no':'yes',[['yes',t('privOn')],['no',t('off')]])+'</label></div>';
  const byG={};for(const u of ups){const gg=groups[u.name]||roAutoGroup(u.name);(byG[gg]=byG[gg]||[]).push(u)}
  const gOpts=[...new Set([...Object.keys(byG),...ups.map(u=>roAutoGroup(u.name))])].sort();
  g+='<h4 class="sub">'+t('roPool')+'</h4><p class="hint small">'+t('roPoolHint')+'</p><table class="dtable ro-pool"><thead><tr><th></th><th>'+t('obName')+'</th><th>'+t('roType')+'</th><th>'+t('status')+'</th><th>'+t('roSrvCount')+'</th><th>'+t('roGroup')+'</th></tr></thead><tbody>';
  for(const gn of Object.keys(byG).sort()){const m=byG[gn],allIn=m.every(u=>inPool(u.name));
    g+='<tr class="ro-grp"><td><input type="checkbox" class="ro-grp-cb" data-g="'+esc(gn)+'"'+(allIn?' checked':'')+dis+' onchange="roGrp(this)"></td><td colspan="5"><strong>'+esc(gn)+'</strong> <span class="muted small">'+esc(t('roGrpN').replace('{n}',m.length))+'</span></td></tr>';
    for(const u of m){const ip=inPool(u.name),on=u.enabled;
      const badge=!ip?'<span class="badge">'+t('roOutside')+'</span>':on?'<span class="badge ok">'+t('roIsOn')+'</span>':'<span class="badge">'+t('roRests')+'</span>';
      g+='<tr><td><input type="checkbox" class="ro-pool-cb" data-g="'+esc(gn)+'" value="'+esc(u.name)+'"'+(ip?' checked':'')+dis+'></td><td>'+esc(u.name)+'</td><td class="muted small">'+esc(u.type)+'</td><td>'+badge+'</td><td>'+(isWG(u.type)?(u.peers||[]).length||'–':'–')+'</td>';
      g+='<td><select class="ro-group ctl-sm" data-n="'+esc(u.name)+'"'+dis+' onchange="roGrpSel(this)">'+gOpts.map(x=>'<option value="'+esc(x)+'"'+(x===gn?' selected':'')+'>'+esc(x)+(x===roAutoGroup(u.name)?' ('+t('roGrpAuto')+')':'')+'</option>').join('')+'<option value="__new">'+t('roGrpNew')+'</option></select><input class="ro-group-new ctl-sm" hidden size="10" placeholder="'+esc(t('roGrpName'))+'"></td></tr>'}}
  g+='</tbody></table><div class="form-actions start"><button type="button" class="btn-sm" id="ro-save" onclick="roSave()"'+dis+'>'+t('obSave')+'</button> <span id="ro-msg" role="status"></span></div>';
  h+=sec('rocfg',t('roCfg'),g,true);
  // alternative servers
  g='<p class="hint">'+t('roSrvHint')+'</p><table class="dtable"><thead><tr><th>'+t('obName')+'</th><th>'+t('roSrvCount')+'</th><th>'+t('roCur')+'</th><th></th></tr></thead><tbody>';
  for(const u of ups){
    if(!isWG(u.type)){g+='<tr><td>'+esc(u.name)+'</td><td colspan="3" class="muted small">'+t('roOVPN')+'</td></tr>';continue}
    const ps=u.peers||[],cur=ps[u.current];
    g+='<tr><td>'+esc(u.name)+'</td><td>'+ps.length+'</td><td><code>'+esc(cur?cur.endpoint:'–')+'</code></td><td><button type="button" class="btn-sm btn-ghost ro-edit" onclick="roEdit('+u.id+')"'+dis+'>'+t('obEdit')+'</button></td></tr>';
    g+='<tr id="ro-f-'+u.id+'" hidden><td colspan="4"><textarea class="conf ctl ro-peers" rows="4" spellcheck="false" placeholder="PUBLICKEY=, host:51820">'+esc(ps.map(p=>p.public_key+', '+p.endpoint).join('\n'))+'</textarea>';
    g+='<div class="form-actions start"><button type="button" class="btn-sm" onclick="roPeers('+u.id+')">'+t('obSave')+'</button> <span id="ro-pmsg-'+u.id+'" role="status"></span></div></td></tr>'}
  g+='</tbody></table>';
  h+=sec('rosrv',t('roSrv'),g,false);
  // history
  const hi=st.history||[];
  if(!hi.length)g='<p class="muted">'+t('roNoHist')+'</p>';else{g='<table class="dtable"><thead><tr><th>'+t('roWhen')+'</th><th>'+t('roWhy')+'</th><th>'+t('roActive')+'</th></tr></thead><tbody>';
    for(const e of hi){const eps=Object.entries(e.endpoints||{}).map(([k,v])=>k+' → '+v).join(', ');
      g+='<tr><td>'+esc(new Date(e.time).toLocaleString())+'</td><td>'+esc(e.reason==='auto'?t('roAuto'):e.reason==='manual'?t('roManual'):e.reason)+'</td><td>'+esc((e.active||[]).join(', '))+(eps?'<div class="muted small">'+esc(eps)+'</div>':'')+(e.error?'<div class="err small">'+esc(e.error)+'</div>':'')+'</td></tr>'}
    g+='</tbody></table>'}
  h+=sec('rohist',t('roHist')+(hi.length?' <span class="muted small">('+hi.length+')</span>':''),g,false);
  h+='<p class="hint small">'+t('roShell')+'</p>';
  el.innerHTML=h}
function roGrpSel(sel){const i=sel.nextElementSibling;i.hidden=sel.value!=='__new';if(!i.hidden)i.focus()}
function roGrpVal(sel){if(sel.value!=='__new')return sel.value;return sel.nextElementSibling.value.trim()}
function roGrp(cb){document.querySelectorAll('.ro-pool-cb').forEach(c=>{if(c.dataset.g===cb.dataset.g)c.checked=cb.checked})}
function roEdit(id){const f=document.getElementById('ro-f-'+id);if(f)f.hidden=!f.hidden}
async function roSave(){const q=id=>document.getElementById(id).value.trim();
  const cbs=[...document.querySelectorAll('.ro-pool-cb')],sel=cbs.filter(c=>c.checked).map(c=>c.value);
  if(!sel.length){msg('ro-msg',t('roPoolEmpty'));return}
  const grp=[...document.querySelectorAll('.ro-group')].map(i=>[i.dataset.n,roGrpVal(i)]).filter(([n,v])=>v&&v.toLowerCase()!==roAutoGroup(n)).map(([n,v])=>n+'='+v);
  const body={rotation:q('ro-on'),rotation_unit:q('ro-unit'),rotation_mode:q('ro-mode'),rotation_interval:q('ro-interval'),rotation_active:q('ro-active'),rotation_order:q('ro-order'),rotation_endpoints:q('ro-ep'),rotation_pool:sel.length===cbs.length?'':sel.join(','),rotation_groups:grp.join(',')};
  const r=await send('PUT','/api/settings',body);
  if(!r.ok){msg('ro-msg',trErr(r.error));return}msg('ro-msg',t('roSaved'),true);setTimeout(()=>{if(currentTab==='rotation')render()},1200)}
async function roNow(){const r=await send('POST','/api/rotation/now');
  if(!r.ok){msg('ro-now-msg',trErr(r.error));return}msg('ro-now-msg',t('roDone').replace('{a}',(r.data.active||[]).join(', ')),true);setTimeout(()=>{if(currentTab==='rotation')render()},1200)}
async function roPeers(id){const f=document.getElementById('ro-f-'+id);
  const r=await send('PUT','/api/rotation/peers',{id,peers:f.querySelector('.ro-peers').value});
  if(!r.ok){msg('ro-pmsg-'+id,trErr(r.error));return}msg('ro-pmsg-'+id,t('roPeersSaved').replace('{n}',r.data.peers),true);setTimeout(()=>{if(currentTab==='rotation')render()},1200)}
// --- Remote access: management WireGuard ---------------------------------------
async function renderMgmt(){
  const b=document.getElementById('mg-body');if(!b)return;
  const r=await send('GET','/api/mgmtwg');
  if(!r.ok){b.innerHTML='<p class="muted">'+esc(trErr(r.error))+'</p>';return}
  const set=r.data.settings||{},st=r.data.status||{};
  let h='<table class="kv"><tr><th>'+t('mgState')+'</th><td>'+(st.running?'<span class="badge ok">'+t('mgRun')+'</span>':'<span class="badge">'+t('off')+'</span>')+(st.error?'<div class="err small">'+esc(st.error)+'</div>':'')+'</td></tr>';
  if(st.running)h+='<tr><th>'+t('mgNet')+'</th><td><code>'+esc(st.interface)+'</code> · <code>'+esc(st.address)+'</code> · UDP <code>'+esc(String(st.port))+'</code></td></tr>';
  if(st.public_key)h+='<tr><th>'+t('mgKey')+'</th><td><code class="small">'+esc(st.public_key)+'</code></td></tr>';
  h+='<tr><th>'+t('mgLan')+'</th><td>'+(set.mgmt_wg_lan==='no'?'<span class="badge warn">'+t('mgLanNo')+'</span>':'<span class="badge">'+t('mgLanYes')+'</span>')+'</td></tr></table>';
  const yn=(id,v)=>'<select id="'+id+'"><option value="yes"'+(v==='yes'?' selected':'')+'>'+t('privOn')+'</option><option value="no"'+(v!=='yes'?' selected':'')+'>'+t('privOff')+'</option></select>';
  h+='<h4 class="sub">'+t('mgCfg')+'</h4><div class="form-grid two"><label><span>'+t('mgOn')+'</span>'+yn('mg-on',set.mgmt_wg)+'</label>';
  h+='<label><span>'+t('mgLanQ')+'</span><select id="mg-lan"><option value="yes"'+(set.mgmt_wg_lan!=='no'?' selected':'')+'>'+t('mgLanYes')+'</option><option value="no"'+(set.mgmt_wg_lan==='no'?' selected':'')+'>'+t('mgLanNo')+'</option></select></label>';
  h+='<label><span>'+t('mgPort')+'</span><input id="mg-port" type="number" min="1" max="65535" value="'+esc(set.mgmt_wg_port)+'"></label>';
  h+='<label><span>'+t('mgAddr')+'</span><input id="mg-addr" value="'+esc(set.mgmt_wg_address)+'"></label>';
  h+='<label class="full"><span>'+t('mgEp')+'</span><input id="mg-ep" value="'+esc(set.mgmt_wg_endpoint)+'" placeholder="home.example.org"></label></div>';
  h+='<div class="note">'+t('mgLanHint')+'</div><div class="form-actions start"><button type="button" class="btn-sm" id="mg-save" onclick="mgSave()">'+t('emDmSave')+'</button> <span id="mg-msg" role="status"></span></div>';
  h+='<h4 class="sub">'+t('mgDev')+'</h4>';
  const ps=st.peers||[];
  if(!ps.length)h+='<p class="muted">'+t('mgNoDev')+'</p>';else{h+='<table class="dtable"><thead><tr><th>'+t('obName')+'</th><th>'+t('ip')+'</th><th>'+t('mgHs')+'</th><th></th></tr></thead><tbody>';
    for(const p of ps)h+='<tr><td><strong>'+esc(p.name)+'</strong></td><td><code>'+esc(p.ip)+'</code></td><td>'+(p.last_handshake?esc(new Date(p.last_handshake).toLocaleString())+(p.endpoint?'<div class="muted small">'+esc(p.endpoint)+'</div>':''):'<span class="muted">'+t('mgNever')+'</span>')+'</td><td class="right"><button type="button" class="btn-sm btn-ghost mg-del" onclick="mgDel(\''+esc(p.name).replace(/'/g,'&#39;')+'\')">'+t('obRemove')+'</button></td></tr>';
    h+='</tbody></table>'}
  h+='<div class="inline-add"><input id="mg-name" class="ctl" placeholder="'+esc(t('mgNew'))+' – z. B. MacBook" maxlength="32"><button type="button" class="btn-sm" id="mg-add" onclick="mgAdd()">'+t('mgAdd')+'</button> <span id="mg-amsg" role="status"></span></div><div id="mg-new"></div>';
  b.innerHTML=h;b.classList.remove('muted')}
async function mgSave(){const q=id=>document.getElementById(id).value.trim();
  const r=await send('PUT','/api/mgmtwg',{mgmt_wg:q('mg-on'),mgmt_wg_port:q('mg-port'),mgmt_wg_address:q('mg-addr'),mgmt_wg_endpoint:q('mg-ep'),mgmt_wg_lan:q('mg-lan')});
  if(!r.ok){msg('mg-msg',trErr(r.error));return}msg('mg-msg',t('emDmSaved'),true);setTimeout(renderMgmt,800)}
async function mgAdd(){const name=document.getElementById('mg-name').value.trim();
  const r=await send('POST','/api/mgmtwg/devices',{name});if(!r.ok){msg('mg-amsg',trErr(r.error));return}
  await renderMgmt();const box=document.getElementById('mg-new');
  box.innerHTML='<div class="newdev"><h4 class="sub">'+esc(r.data.device.name)+' <span class="muted small">'+esc(r.data.device.ip||'')+'</span></h4><div class="warnbox">'+t('mgOnce')+'</div>'+(r.data.endpoint_missing?'<div class="warnbox">'+t('mgEpMissing')+'</div>':'')+'<div class="newdev-grid">'+(r.data.qr?'<div class="qrbox"><img class="mg-qr" alt="QR" src="'+r.data.qr+'" width="220" height="220"><div class="muted small">'+t('mgQR')+'</div></div>':'')+'<div class="cfgbox"><textarea class="conf ctl" rows="14" readonly spellcheck="false">'+esc(r.data.config)+'</textarea><div class="form-actions start"><button type="button" class="btn-sm btn-ghost" onclick="mgCopy(this)">'+t('mgCopy')+'</button></div></div></div><div class="note">'+t('mgUse')+'</div></div>'}
function mgCopy(btn){const ta=btn.closest('.cfgbox').querySelector('textarea');try{navigator.clipboard.writeText(ta.value);btn.textContent=t('mgCopied')}catch(e){ta.select()}}
async function mgDel(name){const r=await send('DELETE','/api/mgmtwg/devices?name='+encodeURIComponent(name));if(!r.ok){msg('mg-amsg',trErr(r.error));return}renderMgmt()}
// --- Remote access: Tailscale/Headscale exit node ------------------------------
async function renderTailscale(){
  const b=document.getElementById('ts-body');if(!b)return;
  const r=await send('GET','/api/tailscale');
  if(!r.ok){b.innerHTML='<p class="muted">'+esc(trErr(r.error))+'</p>';return}
  const d=r.data,set=d.settings||{},st=d.status||{};
  let h='<table class="kv"><tr><th>'+t('mgState')+'</th><td>'+(d.running?'<span class="badge '+(st.backend_state==='Running'?'ok':'warn')+'">'+esc(st.backend_state||t('mgRun'))+'</span>':'<span class="badge">'+t('off')+'</span>')+(d.error?'<div class="err small">'+esc(d.error)+'</div>':'')+(st.error?'<div class="err small">'+esc(st.error)+'</div>':'')+'</td></tr>';
  if(st.ips&&st.ips.length)h+='<tr><th>'+t('tsAddr')+'</th><td><code>'+esc(st.hostname||'')+'</code> · <code>'+esc(st.ips.join(', '))+'</code> · '+esc(String(st.peers_online||0))+'/'+esc(String(st.peers||0))+' '+t('tsPeers')+'</td></tr>';
  if(st.auth_url)h+='<tr><th>'+t('tsLogin')+'</th><td><a href="'+esc(st.auth_url)+'" target="_blank" rel="noopener">'+esc(st.auth_url)+'</a></td></tr>';
  if(st.health&&st.health.length)h+='<tr><th>'+t('tsHealth')+'</th><td class="small">'+st.health.map(esc).join('<br>')+'</td></tr>';
  h+='<tr><th>'+t('cnTsKey')+'</th><td>'+(d.key_set?'<span class="badge ok">'+t('tsKeySet')+'</span>':'<span class="badge">'+t('tsKeyNone')+'</span>')+'</td></tr></table>';
  if(!d.capture)h+='<div class="warnbox">'+t('tsNoCapture')+'</div>';
  const yn=(id,v)=>'<select id="'+id+'"><option value="yes"'+(v==='yes'?' selected':'')+'>'+t('privOn')+'</option><option value="no"'+(v!=='yes'?' selected':'')+'>'+t('privOff')+'</option></select>';
  h+='<h4 class="sub">'+t('mgCfg')+'</h4><div class="form-grid two"><label><span>'+t('tsOn')+'</span>'+yn('ts-on',set.tailscale)+'</label>';
  h+='<label><span>'+t('tsExitQ')+'</span>'+yn('ts-exitq',set.tailscale_exit_node)+'</label>';
  h+='<label class="full"><span>'+t('cnTsServer')+'</span><input id="ts-srv" value="'+esc(set.tailscale_server==='tailscale'?'':set.tailscale_server)+'" placeholder="https://hs.example.org"></label>';
  h+='<label><span>'+t('cnTsHost')+'</span><input id="ts-hn" value="'+esc(set.tailscale_hostname)+'"></label>';
  h+='<label><span>'+t('tsPort')+'</span><input id="ts-port" type="number" min="1" max="65535" value="'+esc(set.tailscale_port)+'"></label>';
  h+='<label class="full"><span>'+t('tsRoutes')+'</span><input id="ts-routes" value="'+esc(set.tailscale_routes==='none'?'':set.tailscale_routes)+'" placeholder="192.168.178.0/24"></label>';
  h+='<label><span>'+t('tsSnat')+'</span>'+yn('ts-snat',set.tailscale_snat)+'</label>';
  h+='<label><span>'+t('tsAdmin')+'</span>'+yn('ts-admin',set.tailscale_admin)+'</label>';
  h+='<label><span>'+t('cnTsEph')+'</span>'+yn('ts-eph2',set.tailscale_ephemeral)+'</label></div>';
  h+='<div class="note">'+t('tsNote')+'</div><div class="form-actions start"><button type="button" class="btn-sm" onclick="tsSave()">'+t('emDmSave')+'</button> <span id="ts-msg" role="status"></span></div>';
  h+='<h4 class="sub">'+t('cnTsKey')+'</h4><div class="inline-add"><input id="ts-newkey" class="ctl" type="password" autocomplete="new-password" placeholder="'+esc(t('tsKeyPh'))+'"><button type="button" class="btn-sm" onclick="tsKey()">'+t('emDmSave')+'</button>'+(d.running?' <button type="button" class="btn-sm btn-ghost" onclick="tsLogout()">'+t('tsLogout')+'</button>':'')+' <span id="ts-kmsg" role="status"></span></div><p class="hint small ts-keyhint" style="margin-top:.6rem">'+t('tsKeyHint')+'</p>';
  b.innerHTML=h;b.classList.remove('muted')}
async function tsSave(){const q=id=>document.getElementById(id).value.trim();
  const r=await send('PUT','/api/tailscale',{tailscale:q('ts-on'),tailscale_exit_node:q('ts-exitq'),tailscale_server:q('ts-srv')||'tailscale',tailscale_hostname:q('ts-hn'),tailscale_port:q('ts-port'),tailscale_routes:q('ts-routes')||'none',tailscale_snat:q('ts-snat'),tailscale_admin:q('ts-admin'),tailscale_ephemeral:q('ts-eph2')});
  if(!r.ok){msg('ts-msg',trErr(r.error));return}msg('ts-msg',t('emDmSaved'),true);setTimeout(renderTailscale,2500)}
async function tsKey(){const k=document.getElementById('ts-newkey').value.trim();
  const r=await send('POST','/api/tailscale/key',{key:k});if(!r.ok){msg('ts-kmsg',trErr(r.error));return}msg('ts-kmsg',t('emDmSaved'),true);setTimeout(renderTailscale,2500)}
async function tsLogout(){const r=await send('POST','/api/tailscale/logout');if(!r.ok){msg('ts-kmsg',trErr(r.error));return}msg('ts-kmsg',t('tsLoggedOut'),true);setTimeout(renderTailscale,1500)}
// --- Road-warrior access (Settings → Remote access) ----------------------------
async function renderRW(){
  const b=document.getElementById('rw-body');if(!b)return;
  const r=await send('GET','/api/roadwarrior');
  if(!r.ok){b.innerHTML='<p class="muted">'+esc(trErr(r.error))+'</p>';return}
  const set=r.data.settings||{},st=r.data.status||{};
  let h='<table class="kv"><tr><th>'+t('mgState')+'</th><td>'+(st.running?'<span class="badge ok">'+t('mgRun')+'</span>':'<span class="badge">'+t('off')+'</span>')+(st.error?'<div class="err small">'+esc(st.error)+'</div>':'')+'</td></tr>';
  if(st.running)h+='<tr><th>'+t('mgNet')+'</th><td><code>'+esc(st.interface)+'</code> · <code>'+esc(st.address)+'</code> · UDP <code>'+esc(String(st.port))+'</code> · MTU <code>'+esc(set.rw_wg_mtu)+'</code></td></tr>';
  if(st.public_key)h+='<tr><th>'+t('mgKey')+'</th><td><code class="small">'+esc(st.public_key)+'</code></td></tr>';
  h+='</table>';
  if(set.rw_wg==='yes'&&!r.data.capture)h+='<div class="warnbox">'+t('rwNoCapture')+'</div>';
  const yn=(id,v)=>'<select id="'+id+'"><option value="yes"'+(v==='yes'?' selected':'')+'>'+t('privOn')+'</option><option value="no"'+(v!=='yes'?' selected':'')+'>'+t('privOff')+'</option></select>';
  h+='<h4 class="sub">'+t('mgCfg')+'</h4><div class="form-grid two"><label><span>'+t('rwOn')+'</span>'+yn('rw-on',set.rw_wg)+'</label>';
  h+='<label><span>'+t('rwLan')+'</span><select id="rw-lan"><option value="no"'+(set.rw_wg_lan!=='yes'?' selected':'')+'>'+t('rwLanNo')+'</option><option value="yes"'+(set.rw_wg_lan==='yes'?' selected':'')+'>'+t('rwLanYes')+'</option></select></label>';
  h+='<label><span>'+t('rwPort')+'</span><input id="rw-port" type="number" min="1" max="65535" value="'+esc(set.rw_wg_port)+'"></label>';
  h+='<label><span>'+t('rwAddr')+'</span><input id="rw-addr" value="'+esc(set.rw_wg_address)+'"></label>';
  h+='<label><span>'+t('rwMtu')+'</span><input id="rw-mtu" type="number" min="1280" max="1420" value="'+esc(set.rw_wg_mtu)+'"></label>';
  h+='<label><span>'+t('rwKa')+'</span><input id="rw-ka" type="number" min="0" max="3600" value="'+esc(set.rw_wg_keepalive)+'"></label>';
  h+='<label><span>'+t('rwDns')+'</span><input id="rw-dns" value="'+esc(set.rw_wg_dns)+'" placeholder="'+esc((set.rw_wg_address||'').split('/')[0])+'"></label>';
  h+='<label><span>'+t('rwEp')+'</span><input id="rw-ep" value="'+esc(set.rw_wg_endpoint)+'" placeholder="home.example.org"></label>';
  h+='<label><span>'+t('rwPsk')+'</span>'+yn('rw-psk',set.rw_wg_psk)+'</label></div><p class="hint small">'+t('rwPskHint')+'</p>'+(st.psk_error?'<p class="err small">'+esc(st.psk_error)+'</p>':'');
  const h3=r.data.h3||null;
  if(h3){h+='<h4 class="sub">'+t('h3Title')+'</h4><p class="hint">'+t('h3Hint')+'</p>';
    h+='<table class="kv"><tr><th>'+t('mgState')+'</th><td>'+(h3.running?'<span class="badge ok">'+t('mgRun')+'</span>':'<span class="badge">'+t('off')+'</span>')+(h3.error?'<div class="err small">'+esc(h3.error)+'</div>':'')+'</td></tr>';
    if(h3.running&&h3.fingerprint)h+='<tr><th>'+t('h3Pin')+'</th><td><code class="small">'+esc(h3.fingerprint)+'</code></td></tr>';
    const cs=h3.cert;if(h3.running&&cs)h+='<tr><th>'+t('h3Cert')+'</th><td id="h3-cert">'+esc(t('h3Src_'+cs.source)||cs.source)+(cs.challenge?' <span class="muted">('+esc(cs.challenge)+')</span>':'')+(cs.domain?' · <code>'+esc(cs.domain)+'</code>':'')+(cs.issuer?' · '+esc(cs.issuer):'')+(cs.not_after?' · '+esc(t('h3Until'))+' '+esc(new Date(cs.not_after).toLocaleDateString()):'')+(cs.error?'<div class="err small">'+esc(cs.error)+'</div>':'')+'</td></tr>';
    h+='</table><div class="form-grid two"><label><span>'+t('h3On')+'</span>'+yn('h3-on',set.rw_h3)+'</label>';
    h+='<label><span>'+t('h3Https')+'</span>'+yn('h3-https',set.rw_h3_https)+'</label>';
    h+='<label><span>'+t('h3Port')+'</span><input id="h3-port" type="number" min="1" max="65535" value="'+esc(set.rw_h3_port)+'"></label>';
    h+='<label><span>'+t('h3Domain')+'</span><input id="h3-domain" value="'+esc(set.rw_h3_domain)+'" placeholder="home.example.org"></label>';
    h+='<label class="full"><span>'+t('h3Mask')+'</span><input id="h3-mask" value="'+esc(set.rw_h3_masquerade)+'" placeholder="https://www.example.org"></label>';
    h+='<label class="full"><span>'+t('h3Err')+'</span><input id="h3-err" value="'+esc(set.rw_h3_error_page)+'" placeholder="/etc/mpvpn/error.html"></label>';
    h+='<label><span>'+t('h3Srv')+'</span><input id="h3-srv" value="'+esc(set.rw_h3_server)+'" placeholder="nginx"></label></div><div class="note">'+t('h3LE')+'</div>';
    const opt=(v,cur,l)=>'<option value="'+v+'"'+(v===cur?' selected':'')+'>'+esc(l)+'</option>';
    h+='<h4 class="sub">'+t('h3CertT')+'</h4><div class="form-grid two">';
    h+='<label><span>'+t('h3Acme')+'</span><select id="h3-acme">'+opt('auto',set.rw_h3_acme,t('h3AcAuto'))+opt('tls-alpn',set.rw_h3_acme,t('h3AcAlpn'))+opt('http',set.rw_h3_acme,t('h3AcHttp'))+opt('dns',set.rw_h3_acme,t('h3AcDns'))+'</select></label>';
    h+='<label><span>'+t('h3Mail')+'</span><input id="h3-mail" type="email" value="'+esc(set.rw_h3_email)+'" placeholder="'+esc(t('h3MailPh'))+'"></label>';
    h+='<label><span>'+t('h3Dns')+'</span><select id="h3-dns">'+opt('',set.rw_h3_dns,'–')+opt('cloudflare',set.rw_h3_dns,'Cloudflare')+opt('desec',set.rw_h3_dns,'deSEC')+opt('duckdns',set.rw_h3_dns,'DuckDNS')+opt('hook',set.rw_h3_dns,t('h3Hook'))+'</select></label>';
    h+='<label><span>'+t('h3Tok')+'</span><input id="h3-tok" type="password" autocomplete="off" value="" placeholder="'+esc(set.rw_h3_dns_token==='set'?t('h3TokSet'):t('h3TokNone'))+'"></label>';
    h+='<label class="full"><span>'+t('h3HookP')+'</span><input id="h3-hook" value="'+esc(set.rw_h3_dns_hook)+'" placeholder="/etc/mpvpn/dns-hook.sh"></label>';
    h+='<label><span>'+t('h3Stg')+'</span>'+yn('h3-stg',set.rw_h3_staging)+'</label><span></span>';
    h+='<label><span>'+t('h3CF')+'</span><input id="h3-cf" value="'+esc(set.rw_h3_cert)+'" placeholder="/etc/ssl/fullchain.pem"></label>';
    h+='<label><span>'+t('h3KF')+'</span><input id="h3-kf" value="'+esc(set.rw_h3_key)+'" placeholder="/etc/ssl/privkey.pem"></label></div><div class="note">'+t('h3CertHint')+'</div>'}
  h+='<div class="form-actions start"><button type="button" class="btn-sm" id="rw-save" onclick="rwSave()">'+t('emDmSave')+'</button> <span id="rw-msg" role="status"></span></div>';
  h+='<h4 class="sub">'+t('mgDev')+'</h4>';
  const ps=st.peers||[];
  const h3on=h3&&set.rw_h3==='yes',h3d=(h3&&h3.devices)||{};
  if(!ps.length)h+='<p class="muted">'+t('mgNoDev')+'</p>';else{h+='<table class="dtable"><thead><tr><th>'+t('obName')+'</th><th>'+t('ip')+'</th><th>'+t('mgHs')+'</th><th>'+t('rwPskCol')+'</th>'+(h3on?'<th>'+t('h3Seen')+'</th>':'')+'<th></th></tr></thead><tbody>';
    for(const p of ps){const nm=esc(p.name).replace(/'/g,'&#39;'),hd=h3d[p.name];
      h+='<tr><td><strong>'+esc(p.name)+'</strong></td><td><code>'+esc(p.ip)+'</code></td><td>'+(p.last_handshake?esc(new Date(p.last_handshake).toLocaleString())+(p.endpoint?'<div class="muted small">'+esc(p.endpoint)+'</div>':''):'<span class="muted">'+t('mgNever')+'</span>')+'</td><td>'+(p.psk_rotated?'<span class="badge ok">PQ</span> '+esc(t('rwPskNew'))+' '+esc(new Date(p.psk_rotated).toLocaleTimeString()):t('rwPskFile'))+'</td>'+(h3on?'<td>'+(hd&&hd.last_seen?esc(new Date(hd.last_seen).toLocaleString()):'<span class="muted">'+t('mgNever')+'</span>')+'</td>':'')+'<td class="right">'+(h3on?'<button type="button" class="btn-sm btn-ghost rw-h3" onclick="rwH3Link(\''+nm+'\')">'+t('h3LinkNew')+'</button> ':'')+'<button type="button" class="btn-sm btn-ghost rw-del" onclick="rwDel(\''+nm+'\')">'+t('obRemove')+'</button></td></tr>'}
    h+='</tbody></table>'}
  h+='<div id="rw-h3new"></div><div class="inline-add"><input id="rw-name" class="ctl" placeholder="'+esc(t('rwNew'))+' – z. B. iPhone" maxlength="32"><button type="button" class="btn-sm" id="rw-add" onclick="rwAdd()">'+t('mgAdd')+'</button> <span id="rw-amsg" role="status"></span></div><div id="rw-new"></div>';
  b.innerHTML=h;b.classList.remove('muted')}
async function rwSave(){const q=id=>document.getElementById(id).value.trim();
  const body={rw_wg:q('rw-on'),rw_wg_lan:q('rw-lan'),rw_wg_psk:q('rw-psk'),rw_wg_port:q('rw-port'),rw_wg_address:q('rw-addr'),rw_wg_mtu:q('rw-mtu'),rw_wg_keepalive:q('rw-ka'),rw_wg_dns:q('rw-dns')||'box',rw_wg_endpoint:q('rw-ep')};
  if(document.getElementById('h3-on'))Object.assign(body,{rw_h3:q('h3-on'),rw_h3_https:q('h3-https'),rw_h3_port:q('h3-port'),rw_h3_domain:q('h3-domain')||'none',rw_h3_masquerade:q('h3-mask')||'builtin',
    rw_h3_error_page:q('h3-err')||'none',rw_h3_server:q('h3-srv')||'nginx',rw_h3_acme:q('h3-acme'),rw_h3_email:q('h3-mail')||'none',rw_h3_dns:q('h3-dns')||'none',
    rw_h3_dns_token:q('h3-tok'),rw_h3_dns_hook:q('h3-hook')||'none',rw_h3_staging:q('h3-stg'),rw_h3_cert:q('h3-cf')||'none',rw_h3_key:q('h3-kf')||'none'});
  const r=await send('PUT','/api/roadwarrior',body);
  if(!r.ok){msg('rw-msg',trErr(r.error));return}msg('rw-msg',t('emDmSaved'),true);setTimeout(renderRW,800)}
async function rwAdd(){const name=document.getElementById('rw-name').value.trim();
  const r=await send('POST','/api/roadwarrior/devices',{name});if(!r.ok){msg('rw-amsg',trErr(r.error));return}
  await renderRW();const box=document.getElementById('rw-new');
  box.innerHTML='<div class="newdev"><h4 class="sub">'+esc(r.data.device.name)+' <span class="muted small">'+esc(r.data.device.ip||'')+'</span></h4><div class="warnbox">'+t('rwOnce')+'</div>'+(r.data.endpoint_missing?'<div class="warnbox">'+t('mgEpMissing')+'</div>':'')+'<div class="newdev-grid">'+(r.data.qr?'<div class="qrbox"><img class="rw-qr" alt="QR" src="'+r.data.qr+'" width="240" height="240"><div class="muted small">'+t('mgQR')+'</div></div>':'')+'<div class="cfgbox"><textarea class="conf ctl" rows="16" readonly spellcheck="false">'+esc(r.data.config)+'</textarea><div class="form-actions start"><button type="button" class="btn-sm btn-ghost" onclick="mgCopy(this)">'+t('mgCopy')+'</button> <button type="button" class="btn-sm btn-ghost" id="rw-dl">'+t('rwDl')+'</button></div></div></div><div class="note">'+t('rwUse')+'</div>'+(r.data.h3_link?h3Box(r.data):'')+'</div>';
  const fn=(r.data.device.name||'mpvpn').replace(/[^A-Za-z0-9_-]+/g,'_').slice(0,15)+'.conf';
  document.getElementById('rw-dl').addEventListener('click',()=>{const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([r.data.config],{type:'text/plain'}));a.download=fn;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)})}
function h3Box(d){return '<div class="newdev"><h4 class="sub">'+t('h3Link')+'</h4><div class="warnbox">'+t('h3Once')+'</div>'+(d.h3_pin_missing?'<div class="warnbox">'+t('h3NoPin')+'</div>':'')+(d.h3_host_missing?'<div class="warnbox">'+t('h3NoHost')+'</div>':'')+'<div class="newdev-grid">'+(d.h3_qr?'<div class="qrbox"><img class="h3-qr" alt="QR" src="'+d.h3_qr+'" width="220" height="220"></div>':'')+'<div class="cfgbox"><textarea class="conf ctl" rows="4" readonly spellcheck="false">'+esc(d.h3_link)+'</textarea><div class="form-actions start"><button type="button" class="btn-sm btn-ghost" onclick="mgCopy(this)">'+t('mgCopy')+'</button></div></div></div></div>'}
async function rwH3Link(name){const r=await send('POST','/api/roadwarrior/h3link',{name});if(!r.ok){msg('rw-amsg',trErr(r.error));return}
  await renderRW();document.getElementById('rw-h3new').innerHTML='<h4 class="sub">'+esc(name)+'</h4>'+h3Box(r.data)}
async function rwDel(name){const r=await send('DELETE','/api/roadwarrior/devices?name='+encodeURIComponent(name));if(!r.ok){msg('rw-amsg',trErr(r.error));return}renderRW()}
// Settings groups: open/closed is remembered per browser.
function sgOpen(id,def){try{const v=localStorage.getItem('mpvpn.sg.'+id);if(v!==null)return v==='1'}catch(e){}return def}
function sgSave(d){try{localStorage.setItem('mpvpn.sg.'+d.id.slice(3),d.open?'1':'0')}catch(e){}}
function sgShow(id){const d=document.getElementById('sg-'+id);if(d){d.open=true;sgSave(d)}}
function stInfo(){const b=document.getElementById('st-info'),btn=document.getElementById('st-info-btn');if(!b)return;b.hidden=!b.hidden;if(btn)btn.setAttribute('aria-expanded',String(!b.hidden))}
// --- Paranoid mode: settings card, key, knock examples ----------------------
let pmKeyArmed=false;
async function renderParanoid(){
  const b=document.getElementById('pm-body');if(!b)return;
  const [r,sr]=await Promise.all([send('GET','/api/paranoid'),send('GET','/api/settings')]);
  if(!r.ok){b.textContent=r.error;return}
  const st=r.data.status||{},cfg=(sr.ok&&sr.data)||{},on=cfg.paranoid==='yes';
  const protos=(cfg.paranoid_protocols||'imaps,submission').split(',');
  let h='<table class="kv"><tr><th>'+t('pmEnable')+'</th><td>'+(st.enabled?'<span class="badge ok">'+t('pmOn')+'</span>':'<span class="badge">'+t('pmOff')+'</span>')+(st.fired?' <span class="badge bad">'+t('pmFired')+'</span>':'')+'</td></tr>';
  if(st.enabled){
    h+='<tr><th>'+t('pmListen')+'</th><td>'+esc((st.listening||[]).join(', ')||'–')+'</td></tr>';
    if(st.last_beat)h+='<tr><th>'+t('pmLast')+'</th><td>'+esc(new Date(st.last_beat).toLocaleString())+' <span class="muted">('+esc(st.last_from||'')+')</span></td></tr>';
    if(st.deadline)h+='<tr><th>'+t('pmDueH')+'</th><td>'+esc(t('pmDue').replace('{r}',fmtLeft(new Date(st.deadline)-Date.now())))+' <span class="muted">('+esc(t('pmDueAt').replace('{t}',new Date(st.deadline).toLocaleString()))+')</span></td></tr>'}
  h+='</table>';
  for(const e of (st.errors||[]))h+='<p class="err small">'+esc(e)+'</p>';
  h+='<div class="form-grid dh-grid" style="margin-top:.6rem"><label><span>'+t('pmEnable')+'</span><select id="pm-on"><option value="yes"'+(on?' selected':'')+'>'+t('pmOn')+'</option><option value="no"'+(on?'':' selected')+'>'+t('pmOff')+'</option></select></label>';
  h+='<label><span>'+t('pmInterval')+'</span><input id="pm-interval" value="'+esc(cfg.paranoid_interval||'1d')+'" style="max-width:9rem"></label>';
  h+='<label><span>'+t('pmGrace')+'</span><input id="pm-grace" value="'+esc(cfg.paranoid_grace||'10m')+'" style="max-width:9rem"></label>';
  h+='<label><span>'+t('pmBind')+'</span><input id="pm-bind" value="'+esc(cfg.paranoid_bind||'')+'" placeholder="0.0.0.0" style="max-width:12rem"></label>';
  const act=cfg.paranoid_action||'lockdown';
  h+='<label class="full"><span>'+t('pmAction')+'</span><select id="pm-action"><option value="lockdown"'+(act==='lockdown'?' selected':'')+'>'+t('pmActLock')+'</option><option value="wipe"'+(act==='wipe'?' selected':'')+'>'+t('pmActWipe')+'</option></select></label>';
  h+='<p class="full hint small'+(act==='wipe'?' err':'')+'" id="pm-act-hint">'+(act==='wipe'?t('pmWipeWarn'):t('pmLockHint'))+'</p></div>';
  h+='<fieldset class="pm-protos"><legend>'+t('pmProtos')+'</legend>';
  for(const p of (r.data.protocols||[]))h+='<label class="chk"><input type="checkbox" class="pm-proto" value="'+esc(p)+'"'+(protos.includes(p)?' checked':'')+'> '+esc(p.toUpperCase())+' <span class="muted">'+esc(r.data.ports[p])+(p==='dns'?'/udp':'/tcp')+'</span></label> ';
  h+='<p class="hint small">'+t('pmFwd')+'</p></fieldset>';
  h+='<div class="form-actions start"><button type="button" class="btn-sm" id="pm-save" onclick="pmSave()">'+t('pmSave')+'</button> <span id="pm-msg" role="status"></span></div>';
  h+='<div class="tfa-enr"><strong>'+t('pmKey')+'</strong>'+(st.has_key?'':'<p class="hint small">'+t('pmKeyNone')+'</p>');
  h+='<div class="form-actions start">'+(st.has_key?'<button type="button" class="btn-sm btn-ghost" id="pm-key-show" onclick="pmKeyShow()">'+t('pmKeyShow')+'</button> ':'')+'<button type="button" class="btn-sm'+(st.has_key?' btn-ghost':'')+'" id="pm-key-new" onclick="pmKeyNew(this)">'+t('pmKeyNew')+'</button></div><div id="pm-key"></div></div>';
  b.className='';b.innerHTML=h}
async function pmSave(){
  const protos=[...document.querySelectorAll('.pm-proto')].filter(x=>x.checked).map(x=>x.value).join(',');
  const r=await send('PUT','/api/settings',{paranoid:document.getElementById('pm-on').value,paranoid_interval:document.getElementById('pm-interval').value.trim(),paranoid_grace:document.getElementById('pm-grace').value.trim(),paranoid_protocols:protos,paranoid_bind:document.getElementById('pm-bind').value.trim(),paranoid_action:document.getElementById('pm-action').value});
  if(!r.ok){msg('pm-msg',t('saveErr')+trErr(r.error));return}
  setTimeout(async()=>{await renderParanoid();msg('pm-msg',t('pmSaved'),true)},500)}
function pmKeyHTML(k){const host=location.hostname,ps=[...document.querySelectorAll('.pm-proto')].filter(x=>x.checked).map(x=>x.value);const p=ps[0]||'imaps';
  return '<pre class="conf" id="pm-key-val">'+esc(k)+'</pre><p class="small">'+t('pmUse')+'</p><pre class="conf">mpvpn-pro -knock '+esc(p)+'://'+esc(host)+' -knock-key '+esc(k)+'\n\n# crontab -e\n*/5 * * * * MPVPN_KNOCK_KEY='+esc(k)+' /usr/local/bin/mpvpn-pro -knock '+esc(p)+'://'+esc(host)+' >/dev/null 2>&amp;1</pre>'}
async function pmKeyShow(){const r=await send('GET','/api/paranoid/key');const el=document.getElementById('pm-key');if(!el)return;if(!r.ok){el.textContent=r.error;return}el.innerHTML=pmKeyHTML(r.data.key)}
async function pmKeyNew(btn){
  if(document.getElementById('pm-key-show')&&!pmKeyArmed){pmKeyArmed=true;btn.textContent=t('pmKeyConfirm');setTimeout(()=>{pmKeyArmed=false;if(btn.isConnected)btn.textContent=t('pmKeyNew')},6000);return}
  pmKeyArmed=false;const r=await send('POST','/api/paranoid/key');if(!r.ok){msg('pm-msg',r.error);return}
  await renderParanoid();const el=document.getElementById('pm-key');if(el)el.innerHTML=pmKeyHTML(r.data.key)}
// --- Updates: dashboard banner, settings card ---------------------------------
function updBusyText(u){const b=t('updBusy')[u.busy]||u.busy;return b+(u.total?' '+Math.floor(100*u.done/u.total)+' %':'')}
function updLogHTML(u){return u.changelog?'<details class="upd-log"'+(u.available?' open':'')+'><summary>'+t('updLog')+' '+esc(u.latest||'')+'</summary><pre>'+esc(u.changelog)+'</pre></details>':''}
function updBanner(u){
  let h='<div class="upd-banner" id="upd-banner">';
  if(u.busy)h+='<strong>'+t('updTitle')+':</strong> '+esc(updBusyText(u));
  else if(u.installed&&u.reboot_needed)h+='<strong>'+t('updReboot')+'</strong> ('+esc(u.installed)+')';
  else if(u.installed)h+='<strong>'+t('updDone')+'</strong> ('+esc(u.installed)+')';
  else{h+='<strong>'+t('updNew')+': '+esc(u.latest)+'</strong> <span class="muted">('+t('updCur')+' '+esc(u.current)+')</span> ';
    h+='<button type="button" class="btn-sm" id="upd-go" onclick="updGoto()">'+(u.mode!=='manual'?t('updApply')+' …':t('updGo'))+'</button>';
    if(u.mode==='manual'&&u.note)h+='<div class="muted small">'+esc(u.note)+'</div>';
    h+=updLogHTML(u)}
  if(u.error)h+='<div class="err small">'+esc(u.error)+'</div>';
  return h+'</div>'}
function updGoto(id){showTab('settings');let n=0;const f=()=>{const c=document.getElementById(id||'upd-card');if(c){sgShow('licupd');if(c.scrollIntoView)c.scrollIntoView({block:'start'})}else if(n++<20)setTimeout(f,150)};setTimeout(f,150)}
let updPoll=0,updArmed=false;
async function renderUpdate(){
  const el=document.getElementById('upd-body');if(!el)return;
  const u=await api('/api/update');if(!u||u.current===undefined){el.textContent=(u&&u.error)||'–';return}
  const yn=(n,v)=>'<select id="'+n+'"><option value="yes"'+(v?' selected':'')+'>'+t('privOn')+'</option><option value="no"'+(v?'':' selected')+'>'+t('privOff')+'</option></select>';
  let h='<table class="kv"><tr><th>'+t('updCur')+'</th><td>'+esc(u.current)+'</td></tr>';
  h+='<tr><th>'+t('updLatest')+'</th><td>'+esc(u.latest||'–')+' '+(u.latest?(u.available?'<span class="badge warn">'+t('updNew')+'</span>':'<span class="badge ok">'+t('updNone')+'</span>'):'')+'</td></tr>';
  if(u.checked_at)h+='<tr><th>'+t('updChecked')+'</th><td>'+esc(new Date(u.checked_at).toLocaleString())+'</td></tr>';
  if(u.rolled_back)h+='<tr><th>'+t('updRolled')+'</th><td><span class="badge bad">'+esc(u.rolled_back)+'</span> <span class="muted small">'+t('updRolledHint')+'</span></td></tr>';
  h+='<tr><th>'+t('updMode')+'</th><td>'+esc(t({binary:'updModeBinary',image:'updModeImage',manual:'updModeManual'}[u.mode]||'updModeManual'))+(u.target?' <span class="muted">('+esc(u.target)+')</span>':'')+(u.mode==='manual'&&u.note?'<div class="muted small">'+esc(u.note)+'</div>':'')+'</td></tr></table>';
  if(u.busy)h+='<p id="upd-busy">'+esc(updBusyText(u))+'</p>';
  if(u.installed)h+='<p class="ok-msg">'+(u.reboot_needed?t('updReboot'):t('updDone'))+' ('+esc(u.installed)+')</p>';
  if(u.error)h+='<p class="err">'+esc(u.error)+'</p>';
  h+=updLogHTML(u);
  h+='<div class="form-grid dh-grid" style="margin-top:.6rem"><label><span>'+t('updCheckL')+'</span>'+yn('upd-check',u.enabled)+'</label><label><span>'+t('updAutoL')+'</span>'+yn('upd-auto',u.auto)+'</label></div>';
  h+='<div class="form-actions start"><button type="button" class="btn-sm" onclick="updSave()">'+t('updSave')+'</button> <button type="button" class="btn-sm btn-ghost" id="upd-check-btn" onclick="updCheck(this)">'+t('updCheck')+'</button>';
  if(u.available&&u.mode!=='manual'&&!u.busy)h+=' <button type="button" class="btn-sm" id="upd-apply-btn" onclick="updApply(this)">'+t('updApply')+'</button>';
  h+=' <span id="upd-msg" role="status"></span></div>';
  el.className='';el.innerHTML=h;
  clearTimeout(updPoll);if(u.busy)updPoll=setTimeout(renderUpdate,1500);
}
async function updCheck(btn){btn.disabled=true;await send('POST','/api/update/check');btn.disabled=false;renderUpdate()}
async function updSave(){
  const r=await send('PUT','/api/settings',{update_check:document.getElementById('upd-check').value,update_auto:document.getElementById('upd-auto').value});
  if(!r.ok){msg('upd-msg',t('saveErr')+trErr(r.error));return}
  msg('upd-msg',t('saved'),true);setTimeout(renderUpdate,600)}
async function updApply(btn){
  if(!updArmed){updArmed=true;btn.textContent=t('updConfirm');setTimeout(()=>{updArmed=false;if(btn.isConnected)btn.textContent=t('updApply')},6000);return}
  updArmed=false;btn.disabled=true;
  const r=await send('POST','/api/update/apply');
  if(!r.ok){btn.disabled=false;msg('upd-msg',r.error);return}
  renderUpdate()}
// Panic button: explicit two-step confirm in the page (no window.confirm/alert
// so the UI test and headless use stay deterministic). First click arms, second
// click within the armed window runs. POST /api/panic carries the session
// cookie and a same-origin request (CSRF); the server closes the kill switch.
let emArmed=false,emArmTimer=0;
function emPanicReset(){emArmed=false;if(emArmTimer){clearTimeout(emArmTimer);emArmTimer=0}
  const b=document.getElementById('em-panic');if(b){b.textContent=t('emPanic');b.classList.remove('armed')}
  const c=document.getElementById('em-panic-cancel');if(c)c.hidden=true;
  const m=document.getElementById('em-msg');if(m){m.textContent='';m.className=''}}
async function emPanic(btn){
  if(!emArmed){emArmed=true;btn.textContent=t('emArm');btn.classList.add('armed');
    const c=document.getElementById('em-panic-cancel');if(c)c.hidden=false;
    msg('em-msg',t('emConfirm'),true);
    emArmTimer=setTimeout(emPanicReset,5000);return}
  emPanicReset();btn.disabled=true;
  const r=await send('POST','/api/panic');btn.disabled=false;
  emLastMsg=r.ok?t('emDone'):t('emFail')+r.error;
  if(r.ok)msg('em-msg',t('emDone'),true);else msg('em-msg',t('emFail')+r.error);
}
async function loadLogs(){
  const b=document.getElementById('log-body');if(!b)return;
  const r=await send('GET','/api/logs');b.hidden=false;
  if(!r.ok){b.textContent=r.error;return}
  const e=(r.data&&r.data.entries)||[];
  if(!e.length){b.textContent=t('logEmpty');return}
  b.textContent=e.slice(-300).map(x=>{let a='';if(x.attrs)for(const k in x.attrs)a+=' '+k+'='+x.attrs[k];return (x.time||'').replace('T',' ').slice(0,19)+' '+(x.level||'')+' '+(x.message||'')+a}).join('\n');
  b.scrollTop=b.scrollHeight}
function fmtLeft(ms){if(ms<=0)return '0 min';const m=Math.floor(ms/60000),dd=Math.floor(m/1440),hh=Math.floor(m%1440/60),mm=m%60;return (dd?dd+(lang()==='de'?' T ':' d '):'')+(dd||hh?hh+' h ':'')+(dd?'':mm+' min')}
// Dashboard: emergency card – panic button (two-step, survives the refresh)
// and the dead-man switch with check-in.
let emLastMsg='';
function emDashCard(d){
  let h='<div class="card em-dash" id="em-dash"><div class="em-row"><div><h3>'+t('emTitle')+'</h3><p class="hint small">'+t('emDash')+'</p></div>';
  h+='<div class="em-act"><button type="button" class="btn btn-red'+(emArmed?' armed':'')+'" id="em-panic" onclick="emPanic(this)">'+(emArmed?t('emArm'):t('emPanic'))+'</button> <button type="button" class="btn-sm btn-ghost" id="em-panic-cancel" onclick="emPanicReset()"'+(emArmed?'':' hidden')+'>'+t('emCancel')+'</button></div></div>';
  h+='<div id="em-msg" role="status">'+(emArmed?esc(t('emConfirm')):esc(emLastMsg))+'</div>';
  const pm=d.paranoid;
  if(pm&&pm.enabled&&pm.deadline){const at=new Date(pm.deadline);
    h+='<div class="em-dm small" id="em-pm"><strong>'+esc(t('pmDash').replace('{r}',t('pmDue').replace('{r}',fmtLeft(at-Date.now()))))+'</strong>'+(pm.last_beat?' <span class="muted">· '+esc(t('pmDashLast').replace('{t}',new Date(pm.last_beat).toLocaleString()).replace('{f}',pm.last_from||''))+'</span>':'')+(pm.fired?' <span class="badge bad">'+t('pmFired')+'</span>':'')+'</div>'}
  const dm=d.deadman;
  h+='<div class="em-dm small" id="em-dm">';
  if(dm&&dm.days>0&&dm.fires_at){const at=new Date(dm.fires_at);
    h+=esc(t('emDmLeft').replace('{r}',fmtLeft(at-Date.now())))+' <span class="muted">('+esc(t('emDmAt').replace('{t}',at.toLocaleString()))+')</span> <button type="button" class="btn-sm" id="em-dm-checkin" onclick="dmCheckIn(this)">'+t('emDmCheckin')+'</button> <span id="em-dm-msg" role="status"></span>'}
  else h+='<span class="muted">'+t('emDmOff')+'</span> · <a href="#" id="em-dm-setup" onclick="showTab(\'settings\');setTimeout(()=>sgShow(\'emergency\'),300);return false">'+t('emDmSetup')+'</a>';
  return h+'</div></div>'}
async function renderDeadman(){
  const b=document.getElementById('em-dm-body');if(!b)return;
  const r=await send('GET','/api/deadman');if(!r.ok){b.textContent=r.error;return}
  const d=r.data;
  let h='<p>'+(d.armed?esc(t('emDmOn').replace('{d}',d.days)):t('emDmOff'))+'</p>';
  if(d.armed&&d.last_check_in)h+='<p class="small">'+t('emDmLast')+': '+esc(new Date(d.last_check_in).toLocaleString())+' · '+esc(t('emDmLeft').replace('{r}',fmtLeft(new Date(d.fires_at)-Date.now())))+'</p>';
  h+='<div class="form-grid dh-grid"><label><span>'+t('emDmDays')+'</span><input id="em-dm-days" type="number" min="0" max="3650" style="max-width:9rem" value="'+esc(d.days||0)+'"></label></div>';
  h+='<div class="form-actions start"><button type="button" class="btn-sm" id="em-dm-save" onclick="dmSave()">'+t('emDmSave')+'</button>'+(d.armed?' <button type="button" class="btn-sm btn-ghost" onclick="dmCheckIn(this)">'+t('emDmCheckin')+'</button>':'')+' <span id="em-dm-msg" role="status"></span></div>';
  b.className='';b.innerHTML=h}
async function dmSave(){
  const v=String(parseInt(document.getElementById('em-dm-days').value||'0',10)||0);
  const r=await send('PUT','/api/settings',{deadman_days:v});
  if(!r.ok){msg('em-dm-msg',t('saveErr')+trErr(r.error));return}
  await renderDeadman();msg('em-dm-msg',t('emDmSaved'),true)}
async function dmCheckIn(btn){btn.disabled=true;const r=await send('POST','/api/deadman');btn.disabled=false;
  const m=document.getElementById('em-dm-msg');
  if(r.ok){if(m){m.className='ok-msg';m.textContent=t('emDmDone')}}
  else if(m){m.className='err';m.textContent=t('emDmFail')+r.error}}
function b64uToBuf(s){s=s.replace(/-/g,'+').replace(/_/g,'/');const pad=s.length%4?'='.repeat(4-s.length%4):'';const b=atob(s+pad);const u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u.buffer}
function bufToB64u(b){const u=new Uint8Array(b);let s='';for(const c of u)s+=String.fromCharCode(c);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')}
async function renderTwoFA(){
  const b=document.getElementById('tfa-body');if(!b)return;
  const r=await send('GET','/api/twofa');if(!r.ok){b.textContent=r.error;return}
  const d=r.data;let h='<p class="hint">'+t('tfaHint')+'</p>';
  h+='<table class="kv"><tbody><tr><th>'+t('tfaApp')+'</th><td>';
  h+=d.totp?'<span class="badge ok">'+t('tfaOn')+'</span> <button type="button" class="btn-sm btn-red" onclick="totpDisable(this)">'+t('tfaRemove')+'</button>':'<button type="button" class="btn-sm" onclick="totpStart(this)">'+t('tfaSetup')+'</button>';
  h+='</td></tr>';
  h+='<tr><th>'+t('tfaKeys')+'</th><td>';
  if((d.keys||[]).length){h+='<ul class="tfa-keys">';for(const k of d.keys)h+='<li><code>'+esc(k.Label)+'</code> <span class="muted">'+esc((k.CreatedAt||'').slice(0,10))+'</span> <button type="button" class="btn-sm btn-red" data-id="'+esc(k.ID)+'" onclick="keyDel(this)">'+t('del')+'</button></li>';h+='</ul>'}
  h+='<button type="button" class="btn-sm" onclick="keyAdd(this)"'+(window.PublicKeyCredential?'':' disabled title="'+esc(t('tfaNoWa'))+'"')+'>'+t('tfaAddKey')+'</button>';
  h+='</td></tr></tbody></table>';
  if(d.totp||(d.keys||[]).length)h+='<label class="tfa-pw">'+t('tfaPw')+'<input type="password" id="tfa-pw" autocomplete="current-password"></label>';
  h+='<div id="tfa-msg" role="status"></div><div id="tfa-enroll"></div>';
  b.className='';b.innerHTML=h}
function tfaPw(){const e=document.getElementById('tfa-pw');const v=e?e.value:'';if(!v){tfaMsg(false,t('tfaPwNeed'));if(e)e.focus()}return v}
function tfaMsg(ok,m){const e=document.getElementById('tfa-msg');if(e){e.className=ok?'ok-msg':'err';e.textContent=m}}
async function totpStart(btn){btn.disabled=true;const r=await send('POST','/api/twofa/totp/begin');btn.disabled=false;if(!r.ok){tfaMsg(false,r.error);return}
  const d=r.data;const e=document.getElementById('tfa-enroll');
  e.innerHTML='<div class="tfa-enr"><p>'+t('tfaScan')+'</p><img src="'+d.qr+'" alt="QR" class="tfa-qr"><p class="muted small">'+t('tfaSecret')+' <code>'+esc(d.secret)+'</code></p>'+
    '<input type="text" id="tfa-code" inputmode="numeric" maxlength="6" placeholder="000000"><button type="button" class="btn-sm" onclick="totpConfirm(this)">'+t('tfaConfirm')+'</button></div>'}
async function totpConfirm(btn){const code=document.getElementById('tfa-code').value;btn.disabled=true;
  const r=await send('POST','/api/twofa/totp/confirm',{code});btn.disabled=false;if(!r.ok){tfaMsg(false,r.error);return}
  tfaMsg(true,t('tfaDone'));renderTwoFA()}
async function totpDisable(btn){const pw=tfaPw();if(!pw||!(await ask(t('tfaRemoveQ'),t('askDel'))))return;const r=await send('POST','/api/twofa/totp/disable',{password:pw});if(!r.ok){tfaMsg(false,r.error);return}renderTwoFA()}
async function keyDel(btn){const pw=tfaPw();if(!pw||!(await ask(t('tfaKeyDelQ'),t('askDel'))))return;const r=await send('DELETE','/api/twofa/webauthn/'+encodeURIComponent(btn.dataset.id),{password:pw});if(!r.ok){tfaMsg(false,r.error);return}renderTwoFA()}
async function keyAdd(btn){
  const label=prompt(t('tfaKeyName'),'Security key');if(label===null)return;
  try{
    const br=await pwFetch('/api/twofa/webauthn/register/begin',{method:'POST',headers:{'Content-Type':'application/json'}});
    if(!br.ok){tfaMsg(false,(await br.json()).error);return}
    const nonce=br.headers.get('X-WebAuthn-Nonce');const opt=(await br.json()).publicKey;
    opt.challenge=b64uToBuf(opt.challenge);opt.user.id=b64uToBuf(opt.user.id);
    (opt.excludeCredentials||[]).forEach(c=>c.id=b64uToBuf(c.id));
    const cred=await navigator.credentials.create({publicKey:opt});
    const body={id:cred.id,rawId:bufToB64u(cred.rawId),type:cred.type,response:{attestationObject:bufToB64u(cred.response.attestationObject),clientDataJSON:bufToB64u(cred.response.clientDataJSON)}};
    const fr=await fetch('/api/twofa/webauthn/register/finish?nonce='+encodeURIComponent(nonce)+'&label='+encodeURIComponent(label),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    if(fr.ok){tfaMsg(true,t('tfaDone'));renderTwoFA()}else{tfaMsg(false,(await fr.json()).error)}
  }catch(err){tfaMsg(false,String(err.message||err))}
}

// The audit log refreshes itself (every 3 s while the tab is open); new
// entries are marked. Pausing keeps the view still for reading.
const AUD={last:0,paused:false};
async function renderAudit(el,live){
  if(live&&AUD.paused)return;
  const entries=await api('/api/audit');if(!entries)return;
  if(live&&currentTab!=='audit')return;
  const top=entries.length?Math.max(...entries.map(e=>num(e.id)||0)):0,prev=AUD.last;AUD.last=top;
  if(live&&document.getElementById('aud-body')){if(top===prev)return}
  let h='<h2>'+t('audit')+' <span class="live'+(AUD.paused?' paused':'')+'" id="aud-live">'+(AUD.paused?t('paused'):'● '+t('live'))+'</span></h2>';
  h+='<div class="form-actions start"><button class="btn-sm btn-ghost" onclick="audPause()">'+(AUD.paused?t('resume'):t('pause'))+'</button></div>';
  h+='<div class="table-wrap"><table><thead><tr><th>'+t('time')+'</th><th>'+t('action')+'</th><th>'+t('obj')+'</th><th>'+t('details')+'</th></tr></thead><tbody id="aud-body">';
  for(const e of (entries||[])){const fresh=live&&prev&&num(e.id)>prev;h+='<tr'+(fresh?' class="fresh"':'')+'><td class="muted nowrap">'+esc(localTime(e.created_at))+'</td><td>'+esc(e.action)+'</td><td>'+esc(e.entity)+' #'+esc(e.entity_id)+'</td><td>'+esc(e.details)+'</td></tr>'}
  h+='</tbody></table></div>';el.innerHTML=h;
}
function audPause(){AUD.paused=!AUD.paused;AUD.last=0;renderAudit(document.getElementById('app'))}

// --- Importer: read WireGuard/OpenVPN files, MPVPN stores them as uplinks
const IMP={files:[],res:[],user:'',pass:'',ca:null,certs:[]};
// certificate files (IKEv2 CA): read as bytes, sent as base64 – DER stays intact
function isCertFile(n){return /\.(crt|cer|der|pem)$/i.test(n||'')}
async function fileB64(f){const b=new Uint8Array(await f.arrayBuffer());let s='';for(let i=0;i<b.length;i++)s+=String.fromCharCode(b[i]);return btoa(s)}
async function certPEM(f){const txt=await f.text();if(/-----BEGIN CERTIFICATE-----/.test(txt))return txt.trim()+'\n';
  const b=await fileB64(f);return '-----BEGIN CERTIFICATE-----\n'+b.replace(/(.{64})/g,'$1\n').replace(/\n$/,'')+'\n-----END CERTIFICATE-----\n'}
function impHTML(ty){let h='<div class="imp"><p class="hint">'+(ty?t('cnF_'+ty):t('impHint'))+'</p>';
  h+='<label class="imp-drop" id="imp-drop" ondragover="event.preventDefault();this.classList.add(\'over\')" ondragleave="this.classList.remove(\'over\')" ondrop="impDrop(event)"><input type="file" id="imp-files" multiple accept="'+(ty?CN_ACCEPT[ty]:'.conf,.ovpn,.ikev2,.crt,.cer,.der,.pem,text/plain')+'" onchange="impPick(this.files)"><b>'+t('impPick')+'</b><span class="muted">'+(ty?esc(CN_ACCEPT[ty].replace(/,?text\/plain/,'').replace(/,/g,', ')):t('impDrop'))+'</span></label>';
  h+='<div id="imp-prev">'+impPrevHTML()+'</div><p id="imp-msg" role="status"></p></div>';return h}
function impDrop(e){e.preventDefault();document.getElementById('imp-drop').classList.remove('over');impPick(e.dataTransfer&&e.dataTransfer.files)}
async function impPick(list){let fs=Array.from(list||[]);if(!fs.length)return;
  if(IMP.want==='openvpn'){const add=await certFiles(fs.filter(f=>isOvpnFile(f.name)));IMP.certs=IMP.certs.filter(c=>!add.some(a=>a.name===c.name)).concat(add);fs=fs.filter(f=>!isOvpnFile(f.name));
    if(!fs.length){await impRecheck();return}}
  const cs=fs.filter(f=>isCertFile(f.name));if(cs.length){IMP.ca={name:cs[0].name,b64:await fileB64(cs[0])};fs=fs.filter(f=>!isCertFile(f.name));if(!fs.length){if(IMP.files.length)await impCheck(false);else{const el=document.getElementById('imp-prev');if(el)el.innerHTML=impCAHTML()}return}}
  const read=f=>new Promise(res=>{const r=new FileReader();r.onload=()=>res({name:f.name,content:String(r.result||''),uplink:'',skip:false});r.onerror=()=>res(null);r.readAsText(f)});
  IMP.files=(await Promise.all(fs.map(read))).filter(Boolean);IMP.res=[];await impCheck(false)}
function impBody(commit){impSync();return {files:IMP.files,username:IMP.user,password:IMP.pass,ca:IMP.ca?IMP.ca.b64:'',ca_name:IMP.ca?IMP.ca.name:'',certs:IMP.certs,type:IMP.want||'',commit}}
async function impRecheck(){if(IMP.files.length)return impCheck(false);const el=document.getElementById('imp-prev');if(el)el.innerHTML=impPrevHTML()}
function impCertDrop(i){IMP.certs.splice(i,1);impRecheck()}
function impCAHTML(){if(IMP.certs.length)return '<p class="imp-ca"><span class="badge ovpn">'+t('ovCerts')+'</span> '+IMP.certs.map((c,i)=>'<code>'+esc(c.name)+'</code> <button type="button" class="btn-sm btn-ghost" onclick="impCertDrop('+i+')">'+t('impCADrop')+'</button>').join(' ')+(IMP.files.length?'':' <span class="muted">'+t('ovCertsNeedProfile')+'</span>')+'</p>';
  return IMP.ca?'<p class="imp-ca"><span class="badge ike">'+t('impCA')+'</span> <code>'+esc(IMP.ca.name)+'</code> <span class="muted">'+t('impCAUse')+'</span> <button type="button" class="btn-sm btn-ghost" onclick="IMP.ca=null;impCheck(false)">'+t('impCADrop')+'</button></p>':''}
function impSync(){IMP.files.forEach((f,i)=>{const n=document.getElementById('imp-n-'+i),c=document.getElementById('imp-c-'+i);if(n)f.uplink=n.value.trim();if(c)f.skip=!c.checked});
  const u=document.getElementById('imp-user'),p=document.getElementById('imp-pass');if(u)IMP.user=u.value.trim();if(p)IMP.pass=p.value}
async function impCheck(commit){if(!IMP.files.length)return;const el=document.getElementById('imp-prev');
  const r=await send('POST','/api/uplinks/import',impBody(commit));
  if(!r.ok){if(el)el.innerHTML='<p class="err">'+esc(r.error)+'</p>';return}
  IMP.res=r.data.results||[];
  // names the server suggested stay editable; keep them for the next round
  IMP.res.forEach((x,i)=>{if(IMP.files[i]&&!IMP.files[i].uplink)IMP.files[i].uplink=x.uplink});
  if(commit){const n=IMP.res.filter(x=>x.created).length;const left=IMP.res.filter(x=>!x.created&&!x.skipped);
    if(n&&currentTab==='connection'&&!left.length){cnDone(n===1?t('cnCreated')+' '+IMP.res.filter(x=>x.created)[0].uplink:n+' '+t('cnCreatedN'));return}
    if(n){IMP.files=IMP.files.filter((f,i)=>!IMP.res[i].created);IMP.res=left;try{localStorage.setItem('mpvpn-newup','1')}catch(e){}await render();const m=document.getElementById('imp-msg');if(m){m.className='okmsg';m.textContent=n+' '+t('impDone')}return}}
  if(el)el.innerHTML=impPrevHTML()}
// Findings of the config check (wgquick.Check) with suggestions.
function chkHTML(c){if(!c||!(c.issues||[]).length)return '';const de=lang()==='de',ic={fixed:'🔧',error:'✗',warn:'⚠',info:'ℹ'};
  return '<ul class="chk">'+c.issues.map(i=>{const h=de?i.hint_de:i.hint_en;return '<li class="'+esc(i.level)+'">'+(ic[i.level]||'')+' '+esc(de?i.de:i.en)+(h?'<br><small>→ '+esc(h)+'</small>':'')+'</li>'}).join('')+'</ul>'}
function impPrevHTML(){if(!IMP.files.length)return impCAHTML();const rs=IMP.res;let h=impCAHTML()+'<div class="table-wrap"><table class="imp-tbl"><thead><tr><th></th><th>'+t('impFile')+'</th><th>'+t('impType')+'</th><th>'+t('upName')+'</th><th>'+t('impServer')+'</th><th>'+t('status')+'</th></tr></thead><tbody>';
  let auth=false,miss=false,ok=0;
  IMP.files.forEach((f,i)=>{const x=rs[i]||{};if(x.needs_auth)auth=true;if((x.missing||[]).length)miss=true;const good=!x.error;if(good&&!f.skip)ok++;
    h+='<tr><td><input type="checkbox" id="imp-c-'+i+'" aria-label="'+t('impUse')+'"'+(f.skip?'':' checked')+' onchange="impSync();impCount()"></td><td class="imp-file">'+esc(f.name)+'</td>';
    h+='<td>'+(x.type?typeBadge(x.type)+(x.ca?'<br><span class="muted small">'+t('impCA')+': '+t(x.ca==='file'?'impCAFile':x.ca==='inline'?'impCAInline':'impCASys')+'</span>':''):'–')+'</td>';
    h+='<td><input id="imp-n-'+i+'" value="'+esc(f.uplink||x.uplink||'')+'" spellcheck="false" autocomplete="off" aria-label="'+t('upName')+'"></td>';
    h+='<td class="imp-srv">'+esc(x.server||'–')+(x.local_ip?'<br><span class="muted">'+esc(x.local_ip)+'</span>':'')+'</td>';
    h+='<td>'+(x.error?'<span class="err">'+esc(trErr(x.error))+'</span>':'<span class="okmsg">'+t('impOK')+'</span>')+((x.warnings||[]).length?'<br><span class="muted small">'+t('impIgnored')+': '+esc(x.warnings.join(', '))+'</span>':'')+((x.cert_warnings||[]).length?'<br><span class="small">'+esc(certWarn(x.cert_warnings))+'</span>':'')+((x.certs||[]).length?'<br><span class="muted small">'+t('ovCertsUsed')+': '+esc(x.certs.join(', '))+'</span>':'')+chkHTML(x.check)+'</td></tr>'});
  h+='</tbody></table></div>';
  if(miss)h+='<div class="form-grid imp-certs"><label><span>'+t('ovCertsAdd')+'</span><input type="file" id="imp-certs" multiple accept="'+OV_ACCEPT+'" onchange="impPick(this.files)"><span class="hint small">'+t('ovCertsHint')+'</span></label></div>';
  if(auth)h+='<div class="form-grid three imp-auth"><p class="hint full">'+t('impAuthHint')+'</p><label>'+t('impUser')+'<input id="imp-user" autocomplete="off" spellcheck="false" value="'+esc(IMP.user)+'"></label><label>'+t('impPass')+'<input id="imp-pass" type="password" autocomplete="new-password" value="'+esc(IMP.pass)+'"></label><div class="form-actions"><button type="button" class="btn-sm" onclick="impCheck(false)">'+t('impCheck')+'</button></div></div>';
  h+='<div class="form-actions"><button type="button" class="btn-sm btn-ghost" onclick="impClear()">'+t('cancel')+'</button><button type="button" class="btn" id="imp-go" onclick="impCheck(true)"'+(ok?'':' disabled')+'>'+t('impGo').replace('{n}',ok)+'</button></div>';
  return h}
function impCount(){const ok=IMP.files.filter((f,i)=>!f.skip&&IMP.res[i]&&!IMP.res[i].error).length;const b=document.getElementById('imp-go');if(b){b.disabled=!ok;b.textContent=t('impGo').replace('{n}',ok)}}
function impClear(){IMP.files=[];IMP.res=[];IMP.user='';IMP.pass='';IMP.ca=null;IMP.certs=[];IMP.want='';const el=document.getElementById('imp-prev');if(el)el.innerHTML='';const f=document.getElementById('imp-files');if(f)f.value=''}
// IPsec/IKEv2 uplink form: the fields providers hand out for routers
// (AdGuard "Router konfigurieren": IP-Adresse, ID des externen Servers,
// Benutzername, Passwort, Zertifikat). The CA file goes base64 to the server,
// which accepts PEM or DER.
function ipsecFields(){
  let h='<p class="hint">'+esc(t('ikeHint'))+'</p><div class="form-grid three">';
  h+='<label>'+t('upName')+'<input id="ike-name" placeholder="adguard-fra" autocomplete="off" spellcheck="false"></label>';
  h+='<label>'+t('wprompt')+'<input id="ike-w" type="number" min="1" max="100" value="100"></label>';
  h+='<label>'+t('ikeAuth')+'<select id="ike-auth" class="ctl" onchange="ikeAuthSwitch()"><option value="eap">'+t('ikeEAP')+'</option><option value="psk">'+t('ikePSK')+'</option></select></label>';
  h+='<label><span>'+t('ikeServer')+'</span><input id="ike-server" placeholder="169.150.209.168" autocomplete="off" spellcheck="false"></label>';
  h+='<label><span>'+t('ikeRemote')+' <span class="muted">('+t('optional')+')</span></span><input id="ike-rid" placeholder="vpn.example.net" autocomplete="off" spellcheck="false"></label>';
  h+='<label class="ike-psk" hidden><span>'+t('ikeLocal')+'</span><input id="ike-lid" placeholder="me@example.net" autocomplete="off" spellcheck="false"></label>';
  h+='<label class="ike-eap"><span>'+t('impUser')+'</span><input id="ike-user" autocomplete="off" spellcheck="false"></label>';
  h+='<label class="ike-eap"><span>'+t('impPass')+'</span><input id="ike-pass" type="password" autocomplete="new-password"></label>';
  h+='<label class="ike-psk" hidden><span>PSK</span><input id="ike-psk" type="password" autocomplete="new-password"></label>';
  h+='<label title="'+esc(t('ikePQT'))+'"><span>'+t('ikePQ')+'</span><select id="ike-pq" class="ctl"><option value="auto">'+t('ikePQAuto')+'</option><option value="require">'+t('ikePQReq')+'</option><option value="off">'+t('ikePQOff')+'</option></select></label>';
  h+='<label title="'+esc(t('ikePQT'))+'"><span>ML-KEM</span><select id="ike-kem" class="ctl"><option value="mlkem768">ML-KEM-768</option><option value="mlkem1024">ML-KEM-1024</option></select></label>';
  h+='<label class="full ike-eap"><span>'+t('ikeCA')+' <span class="muted">('+t('ikeCASys')+')</span></span><input id="ike-ca" type="file" accept=".crt,.cer,.pem,.der,application/x-x509-ca-cert"></label>';
  h+='</div><div id="ike-res" class="note" hidden></div><div class="form-actions"><span id="ike-err" class="err" role="alert"></span><button class="btn btn-ghost" id="ike-test" onclick="ikeSubmit(true)">'+t('ikeTest')+'</button><button class="btn" onclick="ikeSubmit(false)">'+t('cnAdd')+'</button></div>';
  return h}
function ikeAuthSwitch(){const psk=document.getElementById('ike-auth').value==='psk';
  document.querySelectorAll('.ike-eap').forEach(e=>e.hidden=psk);document.querySelectorAll('.ike-psk').forEach(e=>e.hidden=!psk)}
async function ikeCA(){const f=document.getElementById('ike-ca');if(!f||!f.files||!f.files[0])return'';
  const b=new Uint8Array(await f.files[0].arrayBuffer());let s='';for(let i=0;i<b.length;i++)s+=String.fromCharCode(b[i]);return btoa(s)}
async function ikeSubmit(test){
  const v=id=>(document.getElementById(id)||{value:''}).value.trim();
  const psk=v('ike-auth')==='psk';
  const body={name:v('ike-name'),weight:parseInt(v('ike-w'))||100,server:v('ike-server'),remote_id:v('ike-rid'),pq:v('ike-pq'),kem:v('ike-kem')};
  if(psk){body.psk=document.getElementById('ike-psk').value;body.local_id=v('ike-lid')}
  else{body.username=v('ike-user');body.password=document.getElementById('ike-pass').value;body.ca=await ikeCA()}
  msg('ike-err','');const res=document.getElementById('ike-res');res.hidden=true;
  if(!body.server||(!test&&!body.name)){msg('ike-err',t('upMissing'));return}
  if(test){const b=document.getElementById('ike-test');b.disabled=true;b.textContent=t('ikeTesting');
    const r=await send('POST','/api/uplinks/ipsec/test',body);b.disabled=false;b.textContent=t('ikeTest');
    if(!r.ok){msg('ike-err',r.error);return}
    const d=r.data||{};res.hidden=false;
    if(d.ok){const p=d.probe||{};res.className='note ok';res.textContent=t('ikeOK').replace('{ip}',p.local_ip||'?').replace('{srv}',p.server||'').replace('{t}',p.took||'')+(p.dns&&p.dns.length?' · DNS '+p.dns.join(', '):'')+(p.key_exchange?' · '+(p.pq?'PQ':t('pqNoShort'))+' ('+p.key_exchange+')':'')}
    else{res.className='note warnbox';res.textContent=t('ikeFail')+': '+(d.error||'')}
    return}
  const r=await send('POST','/api/uplinks/ipsec',body);
  if(!r.ok){msg('ike-err',r.error);return}
  cnDone(t('cnCreated')+' '+body.name)}
async function addUplink(ty){
  const v=id=>{const e=document.getElementById(id);return e?e.value.trim():''};
  const name=v('nu-name'),ip=v('nu-ip'),weight=parseInt(v('nu-w'))||100;let conf=document.getElementById('nu-conf').value;
  if(!name||!conf.trim()){msg('nu-err',t('upMissing'));return}
  if(ty==='openvpn'){const pe=document.getElementById('nu-pass');conf=ovpnCreds(conf,v('nu-user'),pe?pe.value:'')}
  if(ty==='wireguard'||ty==='amneziawg')conf=cnTransport(conf);
  const r=await send('POST','/api/uplinks',{name,local_ip:ip,conf,weight,enabled:true,mtu:0,type:ty||'',certs:await certInput('nu-certs')});
  if(!r.ok){msg('nu-err',r.error);return}
  cnDone(t('cnCreated')+' '+name+certWarn(r.data&&r.data.warnings));
}
// Editing loads the whole WireGuard config; the private key stays masked
// until "show key" (the server keeps the stored key for a masked line).
const UPCONF={};
async function editUplink(id){const r=document.getElementById('ed-'+id);if(!r)return;r.hidden=!r.hidden;if(r.hidden)return;
  const ta=document.getElementById('ec-'+id);if(!ta||UPCONF[id]!==undefined)return;ta.placeholder=t('confLoading');
  const u=await api('/api/uplinks/'+id+'?conf=1');if(u&&typeof u.conf==='string'){UPCONF[id]=u.conf;ta.value=u.conf;ta.placeholder=''}}
async function revealKey(id){const ta=document.getElementById('ec-'+id);if(!ta)return;
  if(ta.value!==UPCONF[id]&&!(await ask(t('revealLose'))))return;
  const r=await send('GET','/api/uplinks/'+id+'?conf=reveal');const u=r.data;if(r.ok&&u&&typeof u.conf==='string'){UPCONF[id]=u.conf;ta.value=u.conf;const b=document.getElementById('rk-'+id);if(b)b.hidden=true}}
async function saveUplink(id){
  const body={weight:parseInt(document.getElementById('ew-'+id).value)||1,local_ip:document.getElementById('ei-'+id).value.trim(),enabled:document.getElementById('ee-'+id).checked,mtu:parseInt(document.getElementById('em2-'+id).value)||0};
  const pq=document.getElementById('epq-'+id);if(pq)body.pq=pq.checked;
  const conf=document.getElementById('ec-'+id).value;if(conf.trim()&&conf!==UPCONF[id])body.conf=conf;
  const certs=await certInput('ecf-'+id);if(certs.length)body.certs=certs;
  const r=await send('PUT','/api/uplinks/'+id,body);
  if(!r.ok){msg('em-'+id,r.error);return}
  delete UPCONF[id];const cw=certWarn(r.data&&r.data.warnings);if(cw)FLASH=t('saved')+cw;render();
}
async function delUplink(id){if(!(await ask(t('delUp'),t('askDel'))))return;await delReq('/api/uplinks/'+id);render()}
async function addRule(){
  const v=id=>document.getElementById(id).value.trim();
  const domain=v('nr-dom'),dst_ip=v('nr-ip'),src_ip=v('nr-src');
  if(!domain&&!dst_ip&&!src_ip){msg('nr-err',t('ruleMissing'));return}
  const r=await send('POST','/api/rules',{src_ip,domain,dst_ip,dst_port:parseInt(v('nr-port'))||0,proto:0,uplink_name:v('nr-up'),priority:parseInt(v('nr-prio'))||0,enabled:true});
  if(!r.ok){msg('nr-err',r.error);return}
  render();
}
async function delRule(id){if(!(await ask(t('delRule'),t('askDel'))))return;await delReq('/api/rules/'+id);render()}
// ---- Split DNS --------------------------------------------------------
// A list sends its traffic through one target uplink. It refers to a template
// (all its services, kept up to date from the central repository) and/or
// single services by key ("streaming/netflix"), plus own domains. Services
// and own domains can each go through another uplink (overrides). Edits stay
// in SD.work until saved.
const SD={lists:[],templates:[],aliases:{},status:null,ups:[],work:{},open:(()=>{try{return new Set(JSON.parse(localStorage.getItem('mpvpn-sd-open')||'[]'))}catch(e){return new Set()}})()};
function sdSaveOpen(){try{localStorage.setItem('mpvpn-sd-open',JSON.stringify([...SD.open]))}catch(e){}}
function sdIsOpen(l){const w=SD.work[l.id];return SD.open.has(l.id)||!!(w&&w.dirty)}
function sdToggle(id){if(SD.open.has(id)&&!(SD.work[id]&&SD.work[id].dirty))SD.open.delete(id);else SD.open.add(id);sdSaveOpen();const l=SD.lists.find(x=>x.id===id),el=document.getElementById('sd-'+id);if(l&&el)el.innerHTML=sdCard(l)}
function sdTargets(){return SD.ups.map(u=>({v:u.name,l:u.name})).concat([{v:'direct',l:t('directOpt')}])}
function upLabel(n){return n==='direct'?t('directOpt'):n}
function sdOpts(sel,inheritLabel){let o='';if(inheritLabel!==undefined)o+='<option value=""'+(sel?'':' selected')+'>'+esc(inheritLabel)+'</option>';
  for(const x of sdTargets())o+='<option value="'+esc(x.v)+'"'+(x.v===sel?' selected':'')+'>'+esc(x.l)+'</option>';return o}
function tplName(tp){return lang()==='de'?tp.name_de:tp.name_en}
function tplDesc(tp){return lang()==='de'?tp.desc_de:tp.desc_en}
const svcKeyRe=/^[a-z0-9][a-z0-9-]*\/[a-z0-9][a-z0-9-]*$/;
function sdServices(){const out=[];for(const tp of SD.templates)for(const sv of (tp.services||[]))out.push({tpl:tp,sv,key:tp.id+'/'+sv.id});return out}
function sdFind(key){return sdServices().find(x=>x.key===key)}
// IDs of renamed or split templates/services resolve through the aliases
// of the central repository ("streaming" -> streaming-de, streaming-us, …).
function sdTplIds(tid){return SD.templates.some(x=>x.id===tid)?[tid]:(SD.aliases[tid]||[])}
function sdTplKeys(tid){const k=[];for(const id of sdTplIds(tid)){const tp=SD.templates.find(x=>x.id===id);if(tp)for(const sv of tp.services||[])k.push(tp.id+'/'+sv.id)}return k}
function sdExpand(key){return sdFind(key)?[key]:(SD.aliases[key]||[]).filter(k=>sdFind(k))}
// keys of all services in the list: the template's, then the single ones
function sdKeys(w){const k=sdTplKeys(w.template);for(const x of w.services)if(!k.includes(x))k.push(x);return k}
// old service keys -> current keys (overrides move along)
function sdNormalize(w){const out=[];for(const k of w.services){const e=sdExpand(k);if(!e.length){if(!out.includes(k))out.push(k);continue}
    for(const n of e)if(!out.includes(n))out.push(n);if(e[0]!==k){const ov=w.overrides[k];delete w.overrides[k];if(ov)for(const n of e)if(!w.overrides[n])w.overrides[n]=ov}}
  for(const k of Object.keys(w.overrides)){if(!svcKeyRe.test(k)||sdFind(k))continue;const e=sdExpand(k);if(e.length){const ov=w.overrides[k];delete w.overrides[k];for(const n of e)if(!w.overrides[n])w.overrides[n]=ov}}
  w.services=out}
function sdWork(l){if(SD.work[l.id])return SD.work[l.id];
  const w={name:l.name,uplink:l.uplink_name,template:l.template||'',services:[...(l.services||[])],domains:[...(l.domains||[])],ips:[...(l.ips||[])],overrides:{...(l.overrides||{})},dirty:false,migrated:false};
  // Lists of older versions hold copies of template domains: turn complete
  // services into references, so they follow the central repository.
  const set=new Set(w.domains),used=new Set();
  for(const x of sdServices()){const ds=x.sv.domains||[];if(ds.length&&ds.every(d=>set.has(d))&&!ds.every(d=>used.has(d))&&!sdKeys(w).includes(x.key)){
    w.services.push(x.key);ds.forEach(d=>used.add(d));const ts=[...new Set(ds.map(d=>w.overrides[d]||''))];
    if(ts.length===1&&ts[0]){w.overrides[x.key]=ts[0]}if(ts.length===1)ds.forEach(d=>delete w.overrides[d]);w.migrated=true}}
  if(w.migrated){w.domains=w.domains.filter(d=>!used.has(d));w.dirty=true}
  sdNormalize(w);SD.work[l.id]=w;return w}
function sdOwnList(w){return w.domains}
function sdCountPatterns(w){const seen=new Set();for(const k of sdKeys(w)){const x=sdFind(k);if(x)x.sv.domains.forEach(d=>seen.add(d))}w.domains.forEach(d=>seen.add(d));return seen.size}
function sdSrcText(){const st=SD.status;if(!st)return '';const src=st.source==='builtin'?t('tplBuiltin'):st.source==='cache'?t('tplCache'):t('tplRepo');
  return t('tplVersion')+' '+esc(st.version||'?')+' · '+src+(st.fetched_at?' · '+esc(fmtTime(st.fetched_at)):'')+(st.last_error?' · <span class="err">'+t('tplErr')+': '+esc(st.last_error)+'</span>':'')}
function fmtTime(iso){const d=new Date(iso);return isNaN(d)?iso:fmt24(d,false)}

async function renderLists(el){
  const [lists,ups,tpl]=await Promise.all([api('/api/lists'),api('/api/uplinks'),api('/api/templates/split-dns')]);if(!lists)return;
  SD.lists=lists;SD.ups=ups||[];SD.templates=(tpl&&tpl.templates)||[];SD.aliases=(tpl&&tpl.aliases)||{};SD.status=(tpl&&tpl.status)||null;
  for(const id of Object.keys(SD.work))if(!lists.find(l=>String(l.id)===id))delete SD.work[id];
  let h='<h2>'+t('lists')+'</h2><p class="hint">'+t('listHint')+'</p>';
  h+='<div class="sd-src"><span id="sd-src" class="muted">'+sdSrcText()+'</span><button class="btn-sm" id="sd-refresh" onclick="sdRefresh()">'+t('tplRefresh')+'</button><span id="sd-src-msg" role="status"></span></div>';
  h+='<div class="card" id="newlist"><h3>'+t('addList')+'</h3><p class="hint">'+t('tplPick')+'</p><div class="tpl-grid">';
  for(const tp of SD.templates){h+='<button type="button" class="tpl" data-tpl="'+esc(tp.id)+'" onclick="sdPickTpl(\''+esc(tp.id)+'\')"><b>'+esc(tplName(tp))+'</b><span>'+num((tp.services||[]).length)+' '+t('services')+'</span><small>'+esc(tplDesc(tp))+'</small></button>'}
  h+='<button type="button" class="tpl" data-tpl="_empty" onclick="sdPickTpl(\'_empty\')"><b>'+t('tplEmpty')+'</b><small>'+t('tplEmptyHint')+'</small></button></div>';
  h+='<div class="form-grid three"><label>'+t('listName')+'<input id="nl-name" placeholder="streaming" spellcheck="false"></label>';
  h+='<label>'+t('listUp')+'<select id="nl-up">'+sdOpts('')+'</select></label><input type="hidden" id="nl-tpl" value=""></div>';
  h+='<div class="form-actions"><span id="nl-err" class="err" role="alert"></span><button class="btn" onclick="createList()">'+t('listCreate')+'</button></div></div>';
  for(const l of lists)h+='<div class="card sdcard" id="sd-'+num(l.id)+'">'+sdCard(l)+'</div>';
  el.innerHTML=h;
}
async function sdRefresh(){const b=document.getElementById('sd-refresh');if(b)b.disabled=true;
  const r=await send('POST','/api/templates/split-dns/refresh',{});if(b)b.disabled=false;
  if(!r.ok){msg('sd-src-msg',r.error);return}
  const tpl=await api('/api/templates/split-dns');if(tpl){SD.templates=tpl.templates||[];SD.aliases=tpl.aliases||{};SD.status=tpl.status||null}
  const src=document.getElementById('sd-src');if(src)src.innerHTML=sdSrcText();
  for(const l of SD.lists){const el=document.getElementById('sd-'+l.id);if(el)el.innerHTML=sdCard(l)}
  msg('sd-src-msg',r.data&&r.data.changed?t('tplUpdated'):t('tplCurrent'),true)}
function sdCard(l){const w=sdWork(l),id=num(l.id),keys=sdKeys(w),tps=sdTplIds(w.template).map(x=>SD.templates.find(tp=>tp.id===x)).filter(Boolean),open=sdIsOpen(l);
  let h='<button type="button" class="sd-bar" aria-expanded="'+open+'" aria-controls="sdb-'+id+'" onclick="sdToggle('+id+')"><span class="chev">'+(open?'▾':'▸')+'</span><b>'+esc(w.name)+'</b><span class="muted">'+t('via')+' '+esc(upLabel(w.uplink))+'</span>';
  h+='<span class="muted sd-sum">'+num(keys.length)+' '+t('services')+' · '+num(sdCountPatterns(w))+' '+t('patterns')+(Object.keys(w.overrides).length?' · '+num(Object.keys(w.overrides).length)+' '+t('sdOv'):'')+'</span>'+(w.dirty?'<span class="err sd-dirty">'+t('unsaved')+'</span>':'')+'</button>';
  if(!open)return h;
  h+='<div class="sd-body" id="sdb-'+id+'"><div class="sd-head"><input class="sd-name" value="'+esc(w.name)+'" onchange="sdSet('+id+',\'name\',this.value)" spellcheck="false" aria-label="'+t('listName')+'">';
  h+='<span class="muted">'+t('via')+'</span><select class="sd-up" onchange="sdSet('+id+',\'uplink\',this.value)" aria-label="'+t('listUp')+'">'+sdOpts(w.uplink)+'</select>';
  h+='<span class="sd-count muted">'+num(keys.length)+' '+t('services')+' · '+num(sdCountPatterns(w))+' '+t('patterns')+'</span></div>';
  if(w.template)h+='<p class="hint sd-tplnote">'+(tps.length?t('tplLinked').replace('{t}',esc(tps.map(tplName).join(', '))):t('tplGone').replace('{t}',esc(w.template)))+'</p>';
  if(w.migrated)h+='<p class="hint">'+t('migrated')+'</p>';
  h+='<table class="sd-table"><tbody>';
  if(keys.length)h+='<tr class="sd-sec"><td colspan="3">'+t('services')+'</td></tr>';
  for(const k of keys){const x=sdFind(k),tg=w.overrides[k]||'';
    const label=x?'<b>'+esc(x.sv.name)+'</b> <span class="muted" title="'+esc(x.sv.domains.join('\n'))+'">'+esc(tplName(x.tpl))+' · '+num(x.sv.domains.length)+'</span>':'<b>'+esc(k)+'</b> <span class="err">'+t('svcGone')+'</span>';
    h+='<tr><td>'+label+'</td>';
    h+='<td><select class="sd-ov'+(tg?' on':'')+'" data-key="'+esc(k)+'" onchange="sdOv('+id+',this.dataset.key,this.value)">'+sdOpts(tg,t('asList')+' ('+upLabel(w.uplink)+')')+'</select></td>';
    h+='<td><button class="btn-x" title="'+t('remove')+'" data-key="'+esc(k)+'" onclick="sdSvcDel('+id+',this.dataset.key)">✕</button></td></tr>'}
  h+='<tr class="sd-sec"><td colspan="3">'+t('ownDomains')+'</td></tr>';
  w.domains.forEach((d,k)=>{const tg=w.overrides[d]||'';
    h+='<tr><td><code>'+esc(d)+'</code></td><td><select class="sd-ov'+(tg?' on':'')+'" onchange="sdDomOv('+id+','+k+',this.value)">'+sdOpts(tg,t('asList')+' ('+upLabel(w.uplink)+')')+'</select></td>';
    h+='<td><button class="btn-x" title="'+t('remove')+'" onclick="sdDomDel('+id+','+k+')">✕</button></td></tr>'});
  h+='<tr><td colspan="3"><div class="sd-add"><input id="sd-new-'+id+'" placeholder="**.example.com" spellcheck="false" onkeydown="if(event.key===\'Enter\'){event.preventDefault();sdDomAdd('+id+')}"><button class="btn-sm" onclick="sdDomAdd('+id+')">'+t('addDomain')+'</button>';
  h+='<select onchange="sdSvcAdd('+id+',this.value);this.value=\'\'"><option value="">'+t('addService')+'</option>';
  for(const tp2 of SD.templates){let g='';for(const sv of tp2.services||[]){const key=tp2.id+'/'+sv.id;if(!keys.includes(key))g+='<option value="'+esc(key)+'">'+esc(sv.name)+'</option>'}if(g)h+='<optgroup label="'+esc(tplName(tp2))+'">'+g+'</optgroup>'}
  h+='</select></div></td></tr></tbody></table>';
  h+='<details class="sd-ips"'+(w.ips.length?' open':'')+'><summary>'+t('listIP')+'</summary><textarea id="sd-ips-'+id+'" class="conf" rows="3" onchange="sdSet('+id+',\'ips\',this.value)" placeholder="8.8.8.8/32">'+esc(w.ips.join('\n'))+'</textarea></details>';
  h+='<div class="form-actions"><span id="lm-'+id+'" class="'+(w.dirty?'err':'okmsg')+'" role="status">'+(w.dirty?t('unsaved'):'')+'</span><button class="btn-sm btn-red" onclick="delList('+id+')">'+t('del')+'</button><button class="btn-sm" onclick="saveList('+id+')">'+t('save')+'</button></div>';
  h+='</div>';
  return h}
function sdRedraw(id){const l=SD.lists.find(x=>x.id===id);const el=document.getElementById('sd-'+id);if(l&&el){SD.work[id].dirty=true;el.innerHTML=sdCard(l)}}
function sdSet(id,k,v){const w=SD.work[id];if(k==='ips')w.ips=v.split('\n').map(s=>s.trim()).filter(Boolean);else w[k]=k==='name'?v.trim():v;sdRedraw(id)}
function sdOv(id,key,v){const w=SD.work[id];if(!w)return;if(v)w.overrides[key]=v;else delete w.overrides[key];sdRedraw(id)}
// Removing one service of a template list turns the template into single
// services (the rest keeps following the repository's domains).
function sdSvcDel(id,key){const w=SD.work[id];if(!w)return;
  if(w.template&&sdTplKeys(w.template).includes(key)){w.services=sdKeys(w).filter(k=>k!==key);w.template=''}
  else w.services=w.services.filter(k=>k!==key);
  delete w.overrides[key];sdRedraw(id)}
function sdSvcAdd(id,key){const w=SD.work[id];if(!w||!svcKeyRe.test(key)||sdKeys(w).includes(key))return;w.services.push(key);sdRedraw(id)}
function sdDomOv(id,k,v){const w=SD.work[id],d=w&&w.domains[k];if(d===undefined)return;if(v)w.overrides[d]=v;else delete w.overrides[d];sdRedraw(id)}
function sdDomDel(id,k){const w=SD.work[id],d=w&&w.domains[k];if(d===undefined)return;w.domains=w.domains.filter(x=>x!==d);delete w.overrides[d];sdRedraw(id)}
function sdDomAdd(id){const w=SD.work[id],inp=document.getElementById('sd-new-'+id);const vals=(inp.value||'').split(/[\s,]+/).map(s=>s.trim().toLowerCase()).filter(Boolean);
  if(!vals.length)return;for(const v of vals)if(!w.domains.includes(v))w.domains.push(v);sdRedraw(id);const n=document.getElementById('sd-new-'+id);if(n)n.focus()}
function sdPickTpl(tid){document.querySelectorAll('#newlist .tpl').forEach(b=>b.classList.toggle('on',b.dataset.tpl===tid));
  document.getElementById('nl-tpl').value=tid;const n=document.getElementById('nl-name');if(tid&&tid!=='_empty'&&(!n.value||SD.templates.some(tp=>tp.id===n.value)))n.value=tid;n.focus()}
async function createList(){
  const tid=document.getElementById('nl-tpl').value,tp=SD.templates.find(x=>x.id===tid);
  if(!tid){msg('nl-err',t('listNeedTpl'));return}
  const body={name:document.getElementById('nl-name').value.trim(),uplink_name:document.getElementById('nl-up').value,template:tp?tp.id:'',services:[],domains:[],ips:[],overrides:{},priority:tp?num(tp.priority):0,enabled:true};
  const r=await send('POST','/api/lists',body);
  if(!r.ok){msg('nl-err',r.error);return}
  if(r.data&&r.data.id){SD.open.add(r.data.id);sdSaveOpen()}
  render();
}
async function saveList(id){const w=SD.work[id];const l=SD.lists.find(x=>x.id===id);
  const r=await send('PUT','/api/lists/'+id,{name:w.name,uplink_name:w.uplink,template:w.template||'-',services:w.services,domains:w.domains,ips:w.ips,overrides:w.overrides,priority:num(l&&l.priority),enabled:true});
  if(!r.ok){msg('lm-'+id,r.error);return}
  delete SD.work[id];const lists=await api('/api/lists');if(lists){SD.lists=lists;const nl=lists.find(x=>x.id===id);if(nl)document.getElementById('sd-'+id).innerHTML=sdCard(nl)}
  msg('lm-'+id,t('saved'),true);
}
async function delList(id){if(!(await ask(t('listDel'),t('askDel'))))return;if(await delReq('/api/lists/'+id))delete SD.work[id];render()}
const HOSTKEYS=['admin_listen','ssh_port','ssh_password','ssh_user','ssh_keys','dns_local','kill_switch','tun_address','tun_name'];
async function saveSettings(e){
  e.preventDefault();const f=e.target;const data={};
  f.querySelectorAll('input,select,textarea').forEach(i=>{if(i.name)data[i.name]=i.value});
  // Risky change (could lock the admin out): apply with a rollback window.
  const risky=HOSTKEYS.some(k=>k in data);
  const path='/api/settings'+(risky?'?confirm=90':'');
  const r=await send('PUT',path,data);
  if(!r.ok){msg('set-msg',t('saveErr')+trErr(r.error));return false}
  const rr=r.data.restart_required||[];
  msg('set-msg',rr.length?t('restartNote')+rr.join(', '):t('saved'),true);
  if(r.data.rollback_token)armConfirm(r.data.rollback_token,90);
  const al=(data.admin_listen||'').trim(),m=/:(\d+)$/.exec(al);
  if(m&&m[1]!==(location.port||(location.protocol==='https:'?'443':'80'))){msg('set-msg',t('admMoved')+m[1]+' …',true);setTimeout(()=>{location.href=location.protocol+'//'+location.hostname+':'+m[1]+location.pathname},1200)}
  return false;
}
// After a risky change: a banner with a countdown. If the admin still sees the
// UI and clicks "Keep", the change stays; otherwise the box rolls it back.
function armConfirm(token,secs){
  let el=document.getElementById('rollbar');
  if(!el){el=document.createElement('div');el.id='rollbar';document.body.appendChild(el)}
  let left=secs;const tick=()=>{el.innerHTML='<span>'+t('rbText')+' <b>'+left+'s</b></span><button class="btn-sm" id="rbkeep">'+t('rbKeep')+'</button>';
    document.getElementById('rbkeep').onclick=async()=>{const r=await send('POST','/api/apply/confirm',{token});el.remove();clearInterval(iv);if(r.ok)msg('set-msg',t('rbKept'),true)}};
  tick();const iv=setInterval(()=>{left--;if(left<=0){clearInterval(iv);el.innerHTML='<span>'+t('rbReverted')+'</span>';setTimeout(()=>el.remove(),4000);return}tick()},1000);
}
async function changePw(e){
  e.preventDefault();
  const cur=document.getElementById('pw-cur').value,nw=document.getElementById('pw-new').value,rep=document.getElementById('pw-rep').value;
  if(nw!==rep){msg('pw-msg',t('pwMismatch'));return false}
  const r=await send('POST','/api/auth/password',{current:cur,new:nw});
  if(!r.ok){msg('pw-msg',r.error);return false}
  e.target.reset();msg('pw-msg',t('pwDone'),true);return false;
}
function stat(k,v){return '<div class="stat"><span>'+k+'</span><span>'+esc(v)+'</span></div>'}
function field(name,label,val,ph){return '<label>'+label+'<input name="'+esc(name)+'" value="'+esc(val)+'" placeholder="'+esc(ph)+'"></label>'}
const STRATEGIES=['sticky','wrr','leastconn','lowest-rtt','failover','bandwidth'];
function selectField(name,label,val,opts){return '<label>'+label+'<select name="'+esc(name)+'">'+opts.map(o=>'<option'+(o===val?' selected':'')+' value="'+esc(o)+'">'+esc(o)+'</option>').join('')+'</select></label>'}
// yesNoField is a yes/no toggle (stored as the strings "yes"/"no", like
// ssh_password). An empty stored value defaults to "no".
function yesNoField(name,label,val,yesLbl,noLbl){const v=(val==='yes')?'yes':'no';return '<label>'+label+'<select name="'+esc(name)+'"><option value="yes"'+(v==='yes'?' selected':'')+'>'+esc(yesLbl)+'</option><option value="no"'+(v==='no'?' selected':'')+'>'+esc(noLbl)+'</option></select></label>'}
function fmtB(b){if(b<1024)return b+' B';if(b<1048576)return(b/1024).toFixed(1)+' KB';if(b<1073741824)return(b/1048576).toFixed(1)+' MB';return(b/1073741824).toFixed(2)+' GB'}
render();setInterval(()=>{if(currentTab==='dashboard')render();else if(currentTab==='audit')renderAudit(document.getElementById('app'),true);else if(currentTab==='dhcp')dhRefresh()},3000);
` + netJS + provJS + connJS + osuJS + leakJS + sinkJS + proxyJS + telegramJS + certsJS + `
</script></body></html>`

const cssSPA = `
.ctl,select.ctl-sm,input.ctl-sm,textarea.ctl{padding:.55rem .75rem;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font:inherit;font-size:.9rem;box-sizing:border-box}
select.ctl-sm,input.ctl-sm{padding:.35rem .55rem;font-size:.85rem;max-width:12rem}
.ctl:focus,.ctl-sm:focus{outline:none;border-color:var(--accent)}
textarea.ctl{width:100%;font-family:ui-monospace,monospace;font-size:.82rem;line-height:1.5;white-space:pre;overflow-x:auto;resize:vertical;margin-top:.6rem;min-height:0}
h4.sub{margin:1.6rem 0 .5rem;font-size:.95rem;color:var(--text);border-top:1px solid var(--border);padding-top:1rem}
.sg-body>h4.sub:first-child{border-top:0;padding-top:0;margin-top:.2rem}
.chip{display:inline-block;padding:.15rem .6rem;margin:0 .3rem .3rem 0;border-radius:999px;font-size:.82rem;background:#1e293b;color:#cbd5e1;border:1px solid var(--border)}
.chip.on{background:#14532d;color:#86efac;border-color:#166534}
.chip.rest{background:#1e293b;color:#94a3b8}
.chip.out{background:transparent;color:var(--muted);border-style:dashed}
.ro-status td{word-break:normal}
.dtable{width:100%;border-collapse:collapse;margin:.4rem 0 .8rem;font-size:.9rem}
.dtable th{text-align:left;font-weight:500;color:var(--muted);font-size:.78rem;text-transform:uppercase;letter-spacing:.04em;padding:.4rem .6rem;border-bottom:1px solid var(--border)}
.dtable td{padding:.5rem .6rem;border-bottom:1px solid var(--border);vertical-align:middle}
.dtable tr.ro-grp td{background:rgba(56,189,248,.05);padding-top:.7rem}
.dtable td.right{text-align:right}
.note{margin:.8rem 0;padding:.6rem .8rem;border-left:3px solid var(--accent);background:rgba(56,189,248,.06);border-radius:0 8px 8px 0;font-size:.85rem;color:var(--muted)}
.warnbox{margin:.6rem 0;padding:.6rem .8rem;border:1px solid #a16207;background:rgba(161,98,7,.12);color:#fde68a;border-radius:8px;font-size:.88rem}
.inline-add{display:flex;gap:.6rem;align-items:center;flex-wrap:wrap;margin-top:.8rem}
.inline-add .ctl{flex:1 1 14rem;max-width:22rem}
.newdev{margin-top:1rem;padding:1rem;border:1px solid var(--border);border-radius:10px;background:rgba(0,0,0,.12)}
.newdev h4.sub{border-top:0;padding-top:0;margin-top:0}
.newdev-grid{display:grid;grid-template-columns:auto minmax(0,1fr);gap:1.2rem;align-items:start;margin-top:.6rem}
.qrbox{text-align:center}.qrbox img{display:block;background:#fff;padding:8px;border-radius:8px;margin-bottom:.4rem}
.cfgbox textarea.ctl{margin-top:0;min-height:14rem}
@media (max-width:720px){.newdev-grid{grid-template-columns:1fr}.qrbox img{margin:0 auto .4rem}.dtable th:nth-child(5),.dtable td:nth-child(5){display:none}}

.build-badge{position:fixed;right:.6rem;bottom:.5rem;z-index:90;font:500 .7rem/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted,#8b98a9);background:var(--card);border:1px solid var(--border);border-radius:6px;padding:.15rem .5rem;opacity:.85;text-decoration:none}.build-badge:hover{opacity:1;color:var(--text,#e2e8f0)}@media print{.build-badge{display:none}}
.topnav{display:flex;align-items:center;padding:.75rem 1.5rem;background:var(--card);border-bottom:1px solid var(--border);position:sticky;top:0;z-index:100;gap:.75rem}
.navlogo{height:32px;width:auto}
.nav-links{display:flex;flex-wrap:wrap;gap:.2rem .5rem;flex:1;min-width:0}
.nav-link{color:var(--muted);text-decoration:none;padding:.4rem .6rem;border-radius:6px;font-size:.9rem;white-space:nowrap}
.nav-link:hover,.nav-link.active{color:var(--text);background:var(--bg)}
main{padding:1.5rem;max-width:1200px;margin:0 auto}
h2{font-size:1.4rem;margin-bottom:1rem}
h3{font-size:1rem;color:var(--accent);margin-bottom:.5rem}
.grid{display:grid;gap:1rem;grid-template-columns:repeat(auto-fit,minmax(280px,1fr))}
.card{background:var(--card);border-radius:12px;padding:1.25rem;border:1px solid var(--border)}
.top-card{margin-top:1rem}.top-head{display:flex;flex-wrap:wrap;gap:.5rem 1rem;align-items:center;cursor:pointer;list-style:none}.top-head::-webkit-details-marker{display:none}.top-head h3{margin:0}.top-head h3::before{content:'▸';display:inline-block;width:1.1em;transition:transform .15s}.top-card[open] .top-head h3::before{transform:rotate(90deg)}.top-card[open] .top-head{margin-bottom:.75rem}.top-head button{margin-left:auto}
.bk-lock{display:flex;gap:1rem;flex-wrap:wrap;margin:.25rem 0 .75rem}.bk-lock label{display:flex;gap:.4rem;align-items:center;font-weight:500}.bk-secret{background:var(--bg);border:1px solid var(--accent);border-radius:8px;padding:.75rem;margin:.5rem 0;word-break:break-all}.bk-secret code{font-size:.85rem;user-select:all}.bk-sum{margin:.75rem 0;line-height:1.7}.bk-cmd{display:block;margin-top:.35rem;white-space:pre-wrap;word-break:break-all}
.top-tbl{width:100%;border-collapse:collapse}.top-tbl td{padding:.35rem .5rem;border-top:1px solid var(--border);vertical-align:middle}.top-tbl td.num{text-align:right;white-space:nowrap}
.top-bar{width:30%;min-width:80px}.top-bar span{display:block;height:6px;border-radius:3px;background:var(--accent,#5cc8ff)}.badge.via{font-weight:500}
.stat{display:flex;justify-content:space-between;margin:.3rem 0;font-size:.9rem}
.stat span:last-child{font-weight:600}
.badge{display:inline-block;padding:.1rem .5rem;border-radius:999px;font-size:.7rem;font-weight:600}
.ok{background:#14532d;color:var(--green)}.bad{background:#450a0a;color:var(--red)}
.pbtn{background:#dc2626;color:#fff;border:0;border-radius:8px;font-weight:800;width:2.1rem;height:2.1rem;margin-left:.5rem;cursor:pointer;font-size:1rem}.pbtn:hover,.pbtn:focus-visible{background:#b91c1c;outline:2px solid #fca5a5}
.povl{position:fixed;inset:0;background:rgba(0,0,0,.65);display:flex;align-items:center;justify-content:center;z-index:100;padding:16px}.povl[hidden]{display:none}.pbox{background:var(--card);border:2px solid #dc2626;border-radius:14px;max-width:32rem;width:100%;padding:1.4rem}.pbox h3{color:#f87171;margin:0 0 .6rem}.pbtns{display:flex;justify-content:flex-end;gap:.6rem;margin-top:1rem}
.set-save{position:sticky;bottom:16px;display:flex;justify-content:flex-end;align-items:center;gap:.8rem;margin-top:1rem;pointer-events:none}.set-save>*{pointer-events:auto}.set-save .btn{box-shadow:0 4px 14px rgba(0,0,0,.45);min-width:9rem}.set-save #set-msg:not(:empty){background:var(--card);border-radius:8px;padding:.4rem .7rem}
.set-group{border:1px solid var(--border,#2a3441);border-radius:10px;margin:0 0 .8rem;background:var(--card)}.set-group>summary{cursor:pointer;padding:.8rem 1rem;font-weight:600;color:var(--accent);list-style:none}.set-group>summary::before{content:'▸ ';display:inline-block;width:1.1em}.set-group[open]>summary::before{content:'▾ '}.sg-body{padding:0 1rem 1rem}.sg-body>.card{margin-top:.6rem}
.ibtn{display:inline-flex;align-items:center;justify-content:center;width:1.25rem;height:1.25rem;border-radius:50%;border:1px solid var(--accent);background:transparent;color:var(--accent);font-size:.75rem;font-weight:700;cursor:pointer;margin-left:.3rem;padding:0;vertical-align:middle}.st-info{background:rgba(56,189,248,.07);border-radius:8px;padding:.6rem .9rem;font-size:.9rem}.st-info ul{margin:.4rem 0 0;padding-left:1.1rem}.st-info li{margin:.25rem 0}
.pm-protos{border:1px solid var(--border,#2a3441);border-radius:8px;padding:.5rem .8rem;margin:.6rem 0}.pm-protos .chk{margin-right:1rem;white-space:nowrap}
.em-dash{border-color:rgba(239,68,68,.45);margin-bottom:1rem}.em-row{display:flex;justify-content:space-between;align-items:flex-start;gap:1rem;flex-wrap:wrap}.em-row h3{margin:0 0 .2rem}.em-act{white-space:nowrap}.em-dm{margin-top:.5rem;border-top:1px solid var(--border,#2a3441);padding-top:.5rem}.em-banner{background:#7f1d1d;color:#fff;font-weight:600;border-radius:10px;padding:.7rem 1rem;margin:0 0 1rem}
.upd-banner{border:1px solid var(--accent);background:rgba(56,189,248,.08);border-radius:10px;padding:.7rem 1rem;margin:0 0 1rem;line-height:1.6}.upd-banner .btn-sm{margin:0 .3rem 0 0}.upd-log summary{cursor:pointer;color:var(--muted);margin-top:.3rem}.upd-log pre{white-space:pre-wrap;font-size:.82rem;margin:.4rem 0 0;max-height:16em;overflow:auto}
.badge.warn{border:0;margin:0 .2rem .2rem 0;padding:.1rem .5rem;font-size:.7rem;line-height:normal;background:#3b2a0b;color:#fbbf24}
.btn{padding:.6rem 1.2rem;border:none;border-radius:8px;background:var(--accent);color:#0f172a;font-weight:600;cursor:pointer;font-size:.9rem;margin-bottom:1rem}
.btn-sm{padding:.3rem .7rem;border:none;border-radius:6px;background:var(--accent);color:#0f172a;font-size:.8rem;cursor:pointer}
.btn-red{background:var(--red);color:#fff}
.table-wrap{overflow-x:auto;margin-top:1rem}
table{width:100%;border-collapse:collapse;font-size:.9rem}
th,td{padding:.6rem .8rem;text-align:left;border-bottom:1px solid var(--border)}
th{color:var(--muted);font-weight:500;font-size:.8rem;text-transform:uppercase}
.form-grid{display:grid;gap:.8rem;max-width:500px}
.form-grid label{display:flex;flex-direction:column;gap:.3rem;font-size:.85rem;color:var(--muted)}
.form-grid input{padding:.6rem .8rem;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font-size:.9rem}
.form-grid input:focus{outline:none;border-color:var(--accent)}
.form-grid.two{max-width:none;grid-template-columns:1fr 1fr}
.form-grid textarea{min-height:110px;padding:.6rem .8rem;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font-family:ui-monospace,monospace;font-size:.85rem;resize:vertical}
.form-grid select{padding:.6rem .8rem;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text)}
.hint{color:var(--muted);margin:-.4rem 0 1rem;font-size:.9rem}
.form-grid+.hint{margin-top:.6rem}
.form-grid input,.form-grid select,.form-grid textarea{min-width:0;width:100%;box-sizing:border-box}
.form-grid.three{max-width:none;grid-template-columns:2fr 1fr 2fr}
.form-grid .full{grid-column:1/-1}
ul.chk{list-style:none;padding:0;margin:.35rem 0 0;font-size:.82rem;text-align:left}
ul.chk li{margin:.15rem 0;line-height:1.35}
ul.chk li.error{color:var(--danger,#f87171)}ul.chk li.warn{color:#d97706}ul.chk li.fixed{color:var(--accent)}ul.chk li.info{color:var(--muted,#94a3b8)}
.form-grid textarea.conf{min-height:220px;line-height:1.5;white-space:pre;overflow-x:auto;tab-size:4}
.form-grid textarea:focus,.form-grid select:focus{outline:none;border-color:var(--accent)}
.form-actions{display:flex;align-items:center;justify-content:flex-end;gap:1rem;margin-top:1rem}
.form-actions .btn{margin:0}
.err{color:var(--red);font-size:.85rem;flex:1}
.err:empty,.okmsg:empty{display:none}
.okmsg{color:var(--green);font-size:.85rem;flex:1}
.form-actions.start{justify-content:flex-start}
.btn-ghost{background:transparent;color:var(--muted);border:1px solid var(--border)}
.editrow td{background:var(--bg);padding:1rem}
.nowrap{white-space:nowrap}
.form-grid label.check{flex-direction:row;align-items:center;gap:.5rem;align-self:end;padding-bottom:.6rem;color:var(--text)}
.form-grid label.check input{width:auto}
.pwcard{margin-top:1.5rem;max-width:540px}.lt-card h3 .btn-sm{margin-left:.6rem}.lt-sum{display:inline-block;margin:.2rem 0 .6rem}.lt-tbl{width:100%;border-collapse:collapse;margin-top:.4rem}.lt-tbl th,.lt-tbl td{text-align:left;padding:.3rem .6rem .3rem 0;border-bottom:1px solid var(--border);font-size:.85rem}#tfa-card{margin-top:1.5rem;max-width:640px}.tfa-keys{list-style:none;padding:0;margin:0 0 .5rem}.tfa-keys li{padding:.2rem 0}.tfa-qr{display:block;margin:.5rem 0;border:6px solid #fff;border-radius:8px;width:180px;height:180px}.tfa-enr{margin-top:.8rem;padding-top:.8rem;border-top:1px solid var(--border)}.tfa-enr input{padding:.5rem;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);margin-right:.5rem;width:7rem}.ok-msg{color:var(--green)}#rollbar{position:fixed;left:50%;bottom:1.2rem;transform:translateX(-50%);background:var(--card);border:1px solid var(--accent);border-radius:12px;padding:.7rem 1rem;display:flex;gap:1rem;align-items:center;box-shadow:0 6px 24px rgba(0,0,0,.3);z-index:50;font-size:.9rem}#lic-card{margin-top:1.5rem;max-width:640px}.kv{border-collapse:collapse;margin-bottom:.8rem}.kv th{text-align:left;font-weight:500;color:var(--muted);padding:.3rem 1rem .3rem 0;vertical-align:top;white-space:nowrap}.kv td{padding:.3rem 0;word-break:break-all}.kv .badge{margin:0 .2rem .2rem 0;background:#0c2d3d;color:#7dd3fc}.kv .badge.ok{background:#14532d;color:#86efac}
.sd-src{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:0 0 12px}.sd-src .err{color:var(--red)}
.sd-src{display:flex;gap:.6rem;align-items:center;flex-wrap:wrap;margin:0 0 1rem;font-size:.85rem}.sd-src .err{color:var(--red)}
.dns-presets{display:flex;flex-wrap:wrap;gap:.4rem;align-items:center;font-size:.85rem}.dns-presets .muted:last-child{flex-basis:100%}
.map-card{padding:1rem 1rem .5rem}.map-head{display:flex;gap:.6rem;align-items:center;margin-bottom:.6rem}.map-head h3{flex:1;margin:0}.map-head select{width:auto;max-width:16rem;padding:.4rem .6rem;border-radius:8px;background:var(--bg);color:var(--text);border:1px solid var(--border)}.map-wait{padding:2rem;text-align:center}
.map-box{position:relative;background:#000;border-radius:10px;overflow:hidden;touch-action:none;min-height:8rem;border:1px solid #0a3d16;box-shadow:inset 0 0 40px rgba(0,255,65,.08)}
#map-rain{position:absolute;inset:0;width:100%;height:100%;opacity:.28;pointer-events:none}
#map-svg{position:relative;display:block;width:100%;height:auto;cursor:grab;user-select:none}#map-svg:active{cursor:grabbing}
.map-land{fill:url(#mx-dots);opacity:.55}.map-coast{fill:none;stroke:#00ff41;stroke-width:.6;opacity:.35;vector-effect:non-scaling-stroke}
.map-arc{fill:none;stroke:#00ff41;stroke-width:1.6;opacity:.75;vector-effect:non-scaling-stroke;filter:url(#mx-glow);stroke-dasharray:6 3;animation:mxdash 1.2s linear infinite}
.map-arc.down{stroke:#ff3b3b;opacity:.6;animation:none}@keyframes mxdash{to{stroke-dashoffset:-9}}
.map-dot{fill:#002b0c;stroke:#00ff41;stroke-width:2;vector-effect:non-scaling-stroke;cursor:pointer;transition:r .6s ease;filter:url(#mx-glow)}.map-dot.down{fill:#2b0000;stroke:#ff3b3b}
.map-dot.wan{fill:none;stroke:#e6ffe9;stroke-dasharray:2 3}.map-dot:focus{outline:none;stroke:#e6ffe9}
.map-part{fill:#d4ffdc;font-family:monospace;pointer-events:none;filter:url(#mx-glow)}
.map-home .ring{fill:none;stroke:#e6ffe9;stroke-width:1.4;vector-effect:non-scaling-stroke;transform-origin:0 0;animation:mxping 2.4s ease-out infinite}.map-home .r2{animation-delay:1.2s}
.map-home path{stroke:#e6ffe9;stroke-width:1.6;vector-effect:non-scaling-stroke}.map-home .core{fill:#e6ffe9;filter:url(#mx-glow)}
@keyframes mxping{from{transform:scale(.3);opacity:1}to{transform:scale(1.6);opacity:0}}
@media (prefers-reduced-motion:reduce){.map-arc,.map-home .ring{animation:none}}
.dim{opacity:.12!important}.map-tip{position:absolute;z-index:3;min-width:190px;max-width:235px;padding:.5rem .65rem;border-radius:6px;background:rgba(0,10,3,.92);border:1px solid #00ff41;color:#b6ffc4;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.8rem;line-height:1.45;pointer-events:none;box-shadow:0 0 18px rgba(0,255,65,.25)}
.map-tip b{color:#e6ffe9}.map-tip .muted{color:#4ade80}.map-tip code{color:#e6ffe9;background:none}
.map-zoom{position:absolute;right:.6rem;top:50%;transform:translateY(-50%);display:flex;flex-direction:column;gap:.4rem;z-index:2}
.btn-ico{width:2.1rem;height:2.1rem;border-radius:50%;border:1.5px solid #00ff41;background:rgba(0,0,0,.75);color:#00ff41;font-size:1.1rem;line-height:1;cursor:pointer;padding:0;box-shadow:0 0 8px rgba(0,255,65,.3)}.btn-ico:hover{background:#00330f}
.map-card.off .map-box,.map-card.off #map-table,.map-card.off .map-hint,.map-card.off .map-views,.map-card.off .map-chips,.map-card.off #map-style,.map-card.off .map-head .btn-ico{display:none}.map-card.off{padding-bottom:1rem}
.switch{position:relative;display:inline-block;width:2.4rem;height:1.35rem;flex:none}.switch input{opacity:0;width:0;height:0}.switch span{position:absolute;inset:0;border-radius:1rem;background:#334155;cursor:pointer;transition:.2s}
.switch span:before{content:"";position:absolute;width:1rem;height:1rem;left:.18rem;top:.18rem;border-radius:50%;background:#fff;transition:.2s}.switch input:checked+span{background:#00c853}.switch input:checked+span:before{transform:translateX(1.05rem)}.switch input:focus-visible+span{outline:2px solid var(--accent)}
#map-style{width:auto;padding:.4rem .6rem;border-radius:8px;background:var(--bg);color:var(--text);border:1px solid var(--border)}
/* classic: blue map as in the reference */
.st-classic .map-box{background:#1b2433;border-color:var(--border);box-shadow:none}.st-classic #map-rain{display:none}.st-classic .map-land{fill:#5b6b85;opacity:1}.st-classic .map-coast{display:none}
.st-classic .map-arc{stroke:#60a5fa;filter:none;stroke-dasharray:none;animation:none;opacity:.6}.st-classic .map-dot{fill:#60a5fa;stroke:#fff;filter:none}.st-classic .map-dot.down{fill:#ef4444}.st-classic .map-dot.wan{stroke:#f472b6}
.st-classic .map-part{fill:#dbeafe;filter:none}.st-classic .map-home .ring{stroke:#f472b6}.st-classic .map-home path{stroke:#f472b6}.st-classic .map-home .core{fill:#ec4899;filter:none}
.st-classic .map-tip{background:#0f172a;border-color:var(--border);color:var(--text);font-family:inherit;box-shadow:0 6px 18px rgba(0,0,0,.4)}.st-classic .map-tip b,.st-classic .map-tip code{color:var(--text)}.st-classic .map-tip .muted{color:var(--muted)}
.st-classic .btn-ico{border-color:#60a5fa;color:#93c5fd;box-shadow:none}.st-classic h3{color:var(--accent);text-shadow:none;font-family:inherit}.st-classic #map-table{font-family:inherit}
.st-classic .mk{background:#60a5fa;box-shadow:none}.st-classic .mk.bad{background:#ef4444}.st-classic .mk.wan{background:#f472b6}
.st-classic .net-node rect{fill:#0f172a;stroke:#60a5fa;filter:none}.st-classic .net-node text{fill:var(--text)}.st-classic .net-lane{stroke:#60a5fa}.st-classic .net-block{filter:none}.st-classic .net-block.up{fill:#60a5fa}.st-classic .net-block.dn{fill:#f472b6}
.st-classic .map-views{border-color:var(--border)}.st-classic .map-views button{background:var(--bg);color:var(--muted);font-family:inherit}.st-classic .map-views button.on{background:var(--accent);color:#0f172a}
/* radar: amber phosphor screen */
.st-radar .map-box{background:radial-gradient(ellipse at center,#1a0f00 0,#080400 75%);border-color:#5c3a00;box-shadow:inset 0 0 60px rgba(255,170,0,.12)}
.st-radar .map-box:after{content:"";position:absolute;inset:0;pointer-events:none;background:repeating-linear-gradient(0deg,rgba(0,0,0,.28) 0 1px,transparent 1px 3px);z-index:1}
.st-radar #map-rain{display:none}.st-radar .map-land{fill:#ffb000;opacity:.07}.st-radar .map-coast{stroke:#ffb000;opacity:.75;stroke-width:.9;filter:url(#mx-glow)}
.st-radar .map-arc{stroke:#ffcc66;stroke-dasharray:1 5;stroke-linecap:round;stroke-width:2.2;opacity:.8}.st-radar .map-arc.down{stroke:#ff5533}
.st-radar .map-dot{fill:none;stroke:#ffb000;stroke-width:2}.st-radar .map-dot.down{stroke:#ff5533}.st-radar .map-dot.wan{stroke:#fff1cc}
.st-radar .map-part{fill:#ffe9b0;animation:rblink .8s steps(2) infinite}@keyframes rblink{50%{opacity:.2}}
.map-home .sweep,.map-home .rr{display:none}.st-radar .map-home .sweep{display:block;animation:rsweep 4s linear infinite;transform-origin:0 0}.st-radar .map-home .sweep path{fill:#ffb000;opacity:.18;stroke:none}
.st-radar .map-home .rr{display:block;fill:none;stroke:#ffb000;stroke-opacity:.3;stroke-width:1;vector-effect:non-scaling-stroke}@keyframes rsweep{to{transform:rotate(360deg)}}
.st-radar .map-home .ring,.st-radar .map-home path{stroke:#fff1cc}.st-radar .map-home .core{fill:#fff1cc}
.st-radar .map-tip{background:rgba(20,10,0,.94);border-color:#ffb000;color:#ffd27a;box-shadow:0 0 18px rgba(255,176,0,.25)}.st-radar .map-tip b,.st-radar .map-tip code{color:#fff1cc}.st-radar .map-tip .muted{color:#d18f00}
.st-radar .btn-ico{border-color:#ffb000;color:#ffb000;box-shadow:0 0 8px rgba(255,176,0,.3)}.st-radar .btn-ico:hover{background:#2a1a00}.st-radar h3{color:#ffb000;text-shadow:0 0 8px rgba(255,176,0,.5)}
.st-radar .mk{background:#ffb000;box-shadow:0 0 6px #ffb000}.st-radar .mk.bad{background:#ff5533;box-shadow:0 0 6px #ff5533}.st-radar .mk.wan{background:#fff1cc}
.st-radar .net-node rect{fill:#0d0700;stroke:#ffb000}.st-radar .net-node text{fill:#ffd27a}.st-radar .net-node .t1{fill:#fff1cc}.st-radar .net-lane{stroke:#ffb000}.st-radar .net-block.up{fill:#ffb000}.st-radar .net-block.dn{fill:#fff1cc}
.st-radar .map-views{border-color:#5c3a00}.st-radar .map-views button{color:#d18f00}.st-radar .map-views button.on{background:#ffb000;color:#000}
@media (prefers-reduced-motion:reduce){.st-radar .map-home .sweep,.st-radar .map-part{animation:none}}
/* pixel: flat 2D game art */
.st-pixel .map-box{background:#24305e;border:3px solid #10162e;border-radius:0;box-shadow:none;image-rendering:pixelated}.st-pixel #map-rain{display:none}
.st-pixel #map-svg{shape-rendering:crispEdges}.st-pixel .map-land{fill:url(#px-land);opacity:1}.st-pixel .map-coast{stroke:#1d6b33;opacity:1;stroke-width:2}
.st-pixel .map-arc{stroke:#ffd23f;stroke-width:3;stroke-dasharray:6 6;filter:none;opacity:1;stroke-linecap:butt;animation:mxdash .6s steps(3) infinite}.st-pixel .map-arc.down{stroke:#e43b44;animation:none}
.st-pixel .map-dot{fill:#ffd23f;stroke:#10162e;stroke-width:3;filter:none}.st-pixel .map-dot.down{fill:#e43b44}.st-pixel .map-dot.wan{fill:none;stroke:#f9f4e6;stroke-dasharray:4 4}
.st-pixel .map-part{fill:#f9f4e6;filter:none;font-family:monospace}.st-pixel .map-home .ring{stroke:#ff8fb1;stroke-width:3;animation-timing-function:steps(4)}.st-pixel .map-home path{stroke:#10162e;stroke-width:3}.st-pixel .map-home .core{fill:#ff8fb1;filter:none}
.st-pixel .map-tip{background:#10162e;border:3px solid #ffd23f;border-radius:0;color:#f9f4e6;box-shadow:4px 4px 0 #000}.st-pixel .map-tip b{color:#ffd23f}.st-pixel .map-tip .muted{color:#8fa3d9}.st-pixel .map-tip code{color:#f9f4e6}
.st-pixel .btn-ico{border-radius:0;border:3px solid #10162e;background:#ffd23f;color:#10162e;box-shadow:3px 3px 0 #000;font-weight:700}.st-pixel .btn-ico:hover{background:#fff}
.st-pixel h3{color:#ffd23f;text-shadow:3px 3px 0 #000;font-family:ui-monospace,monospace;text-transform:uppercase;letter-spacing:.08em}
.st-pixel .mk{border-radius:0;background:#ffd23f;box-shadow:none}.st-pixel .mk.bad{background:#e43b44}.st-pixel .mk.wan{background:#f9f4e6}
.st-pixel .net-node rect{fill:#10162e;stroke:#ffd23f;stroke-width:3;rx:0;filter:none}.st-pixel .net-node text{fill:#f9f4e6}.st-pixel .net-node .t1{fill:#ffd23f}.st-pixel .net-node.down rect{stroke:#e43b44}.st-pixel .net-node.wan rect{stroke:#f9f4e6}
.st-pixel .net-lane{stroke:#8fa3d9;stroke-dasharray:4 4;stroke-width:2}.st-pixel .net-block{rx:0;filter:none}.st-pixel .net-block.up{fill:#ffd23f}.st-pixel .net-block.dn{fill:#ff8fb1}
.st-pixel .map-views{border:3px solid #10162e;border-radius:0}.st-pixel .map-views button{background:#24305e;color:#f9f4e6}.st-pixel .map-views button.on{background:#ffd23f;color:#10162e}
/* cyberpunk: neon magenta/cyan, hex land, glitch title */
.holo-scan{display:none}
.st-cyberpunk .map-box{background:radial-gradient(ellipse at 50% 120%,#3a0d4d 0,#0d0221 60%);border-color:#ff2bd6;box-shadow:0 0 0 1px #00f0ff inset,0 0 24px rgba(255,43,214,.35)}
.st-cyberpunk #map-rain{display:none}.st-cyberpunk .map-land{fill:url(#cp-hex);opacity:.8}.st-cyberpunk .map-coast{stroke:#00f0ff;opacity:.9;stroke-width:1.1;filter:url(#mx-glow)}
.st-cyberpunk .map-arc{stroke:url(#cp-grad);stroke-width:2.4;opacity:1;stroke-dasharray:10 4 2 4;animation:mxdash .7s linear infinite}.st-cyberpunk .map-arc.down{stroke:#ff003c;opacity:.7}
.st-cyberpunk .map-dot{fill:#0d0221;stroke:#00f0ff;stroke-width:2.5}.st-cyberpunk .map-dot.down{stroke:#ff003c}.st-cyberpunk .map-dot.wan{stroke:#fcee0a}
.st-cyberpunk .map-part{fill:#fcee0a}.st-cyberpunk .map-home .ring{stroke:#ff2bd6}.st-cyberpunk .map-home path{stroke:#fcee0a}.st-cyberpunk .map-home .core{fill:#ff2bd6}
.st-cyberpunk h3{color:#fcee0a;font-family:ui-monospace,monospace;text-transform:uppercase;letter-spacing:.12em;text-shadow:2px 0 #ff2bd6,-2px 0 #00f0ff;animation:cpglitch 3s infinite steps(1)}
@keyframes cpglitch{0%,92%,100%{transform:none;text-shadow:2px 0 #ff2bd6,-2px 0 #00f0ff}93%{transform:translateX(2px) skewX(-8deg);text-shadow:-3px 0 #ff2bd6,3px 0 #00f0ff}96%{transform:translateX(-2px);text-shadow:3px 1px #ff2bd6,-3px -1px #00f0ff}}
.st-cyberpunk .map-tip{background:rgba(13,2,33,.95);border:1px solid #ff2bd6;border-radius:0;color:#e0d9ff;box-shadow:4px 4px 0 #00f0ff;clip-path:polygon(0 0,100% 0,100% calc(100% - 10px),calc(100% - 10px) 100%,0 100%)}
.st-cyberpunk .map-tip b{color:#fcee0a}.st-cyberpunk .map-tip .muted{color:#00f0ff}.st-cyberpunk .map-tip code{color:#ff2bd6}
.st-cyberpunk .btn-ico{border-radius:0;border-color:#00f0ff;color:#00f0ff;background:#0d0221;box-shadow:0 0 10px rgba(0,240,255,.4)}.st-cyberpunk .btn-ico:hover{background:#ff2bd6;color:#0d0221}
.st-cyberpunk .mk{background:#00f0ff;box-shadow:0 0 6px #00f0ff;border-radius:0}.st-cyberpunk .mk.bad{background:#ff003c}.st-cyberpunk .mk.wan{background:#fcee0a}
.st-cyberpunk .net-node rect{fill:#0d0221;stroke:#ff2bd6;rx:0}.st-cyberpunk .net-node.core rect{stroke:#00f0ff;fill:#1a0533}.st-cyberpunk .net-node text{fill:#e0d9ff}.st-cyberpunk .net-node .t1{fill:#fcee0a}
.st-cyberpunk .net-lane{stroke:#00f0ff;stroke-opacity:.5}.st-cyberpunk .net-block.up{fill:#ff2bd6}.st-cyberpunk .net-block.dn{fill:#00f0ff}
.st-cyberpunk .map-views{border-color:#ff2bd6;border-radius:0}.st-cyberpunk .map-views button{background:#0d0221;color:#ff2bd6}.st-cyberpunk .map-views button.on{background:#fcee0a;color:#0d0221}
/* hologram: cyan wireframe with a scanning line */
.st-holo .map-box{background:radial-gradient(ellipse at center,#04202b 0,#010a10 70%);border-color:#1c6f80;box-shadow:inset 0 0 50px rgba(94,242,255,.12)}
.st-holo #map-rain{display:none}.st-holo .map-land{fill:url(#hl-grid);opacity:.9}.st-holo .map-coast{stroke:#5ef2ff;opacity:.8;stroke-width:1;filter:url(#mx-glow)}
.st-holo .holo-scan{display:block;position:absolute;left:0;right:0;height:2px;top:0;background:linear-gradient(90deg,transparent,#5ef2ff,transparent);box-shadow:0 0 14px 4px rgba(94,242,255,.35);animation:hlscan 5s linear infinite;pointer-events:none;z-index:1}
@keyframes hlscan{from{transform:translateY(0)}to{transform:translateY(560px)}}
.st-holo #map-svg{animation:hlflicker 6s infinite}@keyframes hlflicker{0%,97%,100%{opacity:1}98%{opacity:.82}99%{opacity:.95}}
.st-holo .map-arc{stroke:#a8f7ff;stroke-width:1.4;stroke-dasharray:none;opacity:.85;animation:none}.st-holo .map-arc.down{stroke:#ff6b81}
.st-holo .map-dot{fill:rgba(94,242,255,.12);stroke:#5ef2ff;stroke-width:1.5}.st-holo .map-dot.down{stroke:#ff6b81}.st-holo .map-dot.wan{stroke:#ffffff}
.st-holo .map-part{fill:#ffffff}.st-holo .map-home .ring,.st-holo .map-home path{stroke:#ffffff}.st-holo .map-home .core{fill:#ffffff}
.st-holo h3{color:#a8f7ff;font-weight:300;letter-spacing:.3em;text-transform:uppercase;text-shadow:0 0 10px rgba(94,242,255,.8);font-family:inherit}
.st-holo .map-tip{background:rgba(1,20,28,.85);border:1px solid #5ef2ff;color:#c8fbff;backdrop-filter:blur(3px);box-shadow:0 0 20px rgba(94,242,255,.3)}.st-holo .map-tip b{color:#fff}.st-holo .map-tip .muted{color:#5ec7d6}.st-holo .map-tip code{color:#fff}
.st-holo .btn-ico{border-color:#5ef2ff;color:#a8f7ff;background:rgba(1,20,28,.7);box-shadow:0 0 10px rgba(94,242,255,.35)}
.st-holo .mk{background:#5ef2ff;box-shadow:0 0 8px #5ef2ff}.st-holo .mk.bad{background:#ff6b81}.st-holo .mk.wan{background:#fff}
.st-holo .net-node rect{fill:rgba(94,242,255,.06);stroke:#5ef2ff;stroke-width:1}.st-holo .net-node text{fill:#c8fbff;font-family:inherit}.st-holo .net-node .t1{fill:#fff}
.st-holo .net-lane{stroke:#5ef2ff}.st-holo .net-block.up{fill:#a8f7ff}.st-holo .net-block.dn{fill:#ffffff}
.st-holo .map-views{border-color:#1c6f80}.st-holo .map-views button{background:transparent;color:#a8f7ff;font-family:inherit}.st-holo .map-views button.on{background:#5ef2ff;color:#01141c}
@media (prefers-reduced-motion:reduce){.st-cyberpunk h3,.st-holo .holo-scan,.st-holo #map-svg{animation:none}}
/* shared: X marks and compass only on the old maps */
.map-x,.map-compass{display:none}
/* pirate chart: parchment, ink coasts, red dashed routes, X marks the spot */
.st-pirate .map-box{background:radial-gradient(ellipse at center,#efdcae 0,#e2c48a 55%,#b98c4e 100%);border:3px double #6b4423;border-radius:4px;box-shadow:inset 0 0 70px rgba(80,45,10,.55)}
.st-pirate #map-rain{display:none}.st-pirate .map-land{fill:#d8b878;opacity:1;filter:url(#pp-rough)}.st-pirate .map-coast{stroke:#4a2e14;stroke-width:1.4;opacity:.9;filter:url(#pp-rough)}
.st-pirate .map-arc{stroke:#a3241b;stroke-width:2.2;stroke-dasharray:7 5;opacity:.9;filter:none;animation:mxdash 2.4s linear infinite}.st-pirate .map-arc.down{stroke:#4a2e14;opacity:.4}
.st-pirate .map-dot{fill:rgba(163,36,27,.08);stroke:#a3241b;stroke-width:1.2;stroke-dasharray:2 2;filter:none}.st-pirate .map-dot.wan{stroke:#4a2e14}
.st-pirate .map-x{display:block;fill:none;stroke:#a3241b;stroke-width:3;stroke-linecap:round;vector-effect:non-scaling-stroke}.st-pirate .map-x.down{stroke:#4a2e14}
.st-pirate .map-part{fill:#3a2410;filter:none}.st-pirate .map-home .ring{stroke:#4a2e14}.st-pirate .map-home path{stroke:#4a2e14}.st-pirate .map-home .core{fill:#a3241b;filter:none}
.st-pirate .map-compass{display:block}.st-pirate .map-compass circle{fill:none;stroke:#4a2e14;stroke-width:1.2}.st-pirate .map-compass .nw{fill:#4a2e14}.st-pirate .map-compass .ew{fill:#a3241b}
.st-pirate .map-compass text{fill:#4a2e14;font:bold 14px Georgia,serif;text-anchor:middle}
.st-pirate h3{color:#e2c48a;font-family:Georgia,'Palatino Linotype',serif;font-style:italic;text-shadow:1px 1px 0 #4a2e14;letter-spacing:.02em}
.st-pirate .map-tip{background:#f3e3bb;border:1px solid #6b4423;border-radius:2px;color:#3a2410;font-family:Georgia,serif;box-shadow:3px 3px 10px rgba(60,30,5,.5)}.st-pirate .map-tip b{color:#a3241b}.st-pirate .map-tip .muted{color:#6b4423}.st-pirate .map-tip code{color:#3a2410;background:none}
.st-pirate .btn-ico{border-color:#6b4423;color:#4a2e14;background:#efdcae;box-shadow:none;font-family:Georgia,serif}.st-pirate .btn-ico:hover{background:#d8b878}
.st-pirate #map-table{font-family:Georgia,serif}.st-pirate .mk{background:#a3241b;box-shadow:none}.st-pirate .mk.bad{background:#4a2e14}.st-pirate .mk.wan{background:#6b4423}
.st-pirate .net-node rect{fill:#efdcae;stroke:#4a2e14;filter:url(#pp-rough)}.st-pirate .net-node text{fill:#3a2410;font-family:Georgia,serif}.st-pirate .net-node .t1{fill:#a3241b}
.st-pirate .net-lane{stroke:#4a2e14;stroke-opacity:.6}.st-pirate .net-block{filter:none}.st-pirate .net-block.up{fill:#a3241b}.st-pirate .net-block.dn{fill:#4a2e14}
.st-pirate .map-views{border-color:#6b4423}.st-pirate .map-views button{background:#efdcae;color:#4a2e14;font-family:Georgia,serif}.st-pirate .map-views button.on{background:#a3241b;color:#efdcae}
/* antique: terracotta and ochre, meander border, small caps, roman numerals */
.st-antique .map-box{background:#e9d3a6;border:10px solid transparent;border-image:repeating-linear-gradient(90deg,#8c3b1f 0 6px,#e9d3a6 6px 9px,#8c3b1f 9px 12px,#e9d3a6 12px 18px) 10;border-radius:0;box-shadow:inset 0 0 40px rgba(140,59,31,.35)}
.st-antique #map-rain{display:none}.st-antique .map-land{fill:#c9874a;opacity:.85}.st-antique .map-coast{stroke:#5e2a12;stroke-width:1.6;opacity:.85}
.st-antique .map-arc{stroke:#5e2a12;stroke-width:1.6;stroke-dasharray:none;opacity:.85;filter:none;animation:none}.st-antique .map-arc.down{stroke:#8a7a60;stroke-dasharray:3 3}
.st-antique .map-dot{fill:#e9d3a6;stroke:#8c3b1f;stroke-width:2.5;filter:none}.st-antique .map-dot.down{stroke:#8a7a60}.st-antique .map-dot.wan{stroke:#5e2a12;stroke-dasharray:4 2}
.st-antique .map-part{fill:#5e2a12;filter:none}.st-antique .map-home .ring{stroke:#8c3b1f}.st-antique .map-home path{stroke:#5e2a12}.st-antique .map-home .core{fill:#8c3b1f;filter:none}
.st-antique .map-compass{display:block}.st-antique .map-compass circle{fill:none;stroke:#5e2a12;stroke-width:1}.st-antique .map-compass .nw,.st-antique .map-compass .ew{fill:#8c3b1f}.st-antique .map-compass text{fill:#5e2a12;font:600 13px 'Palatino Linotype',Palatino,Georgia,serif;text-anchor:middle;letter-spacing:.1em}
.st-antique h3{color:#d9a066;font-family:'Palatino Linotype',Palatino,Georgia,serif;font-variant:small-caps;letter-spacing:.18em;text-shadow:none}
.st-antique .map-tip{background:#f1e1bf;border:2px solid #8c3b1f;border-radius:0;color:#3d1c0b;font-family:'Palatino Linotype',Palatino,Georgia,serif;font-variant:small-caps;box-shadow:none}.st-antique .map-tip b{color:#8c3b1f}.st-antique .map-tip .muted{color:#6e4a2e}.st-antique .map-tip code{color:#3d1c0b;background:none;font-variant:normal}
.st-antique .btn-ico{border-radius:0;border:2px solid #8c3b1f;color:#8c3b1f;background:#e9d3a6;box-shadow:none;font-family:serif}.st-antique .btn-ico:hover{background:#d9a066}
.st-antique #map-table{font-family:'Palatino Linotype',Palatino,Georgia,serif;font-variant:small-caps}.st-antique .mk{border-radius:0;transform:rotate(45deg);background:#8c3b1f;box-shadow:none}.st-antique .mk.bad{background:#8a7a60}.st-antique .mk.wan{background:#5e2a12}
.st-antique .net-node rect{fill:#e9d3a6;stroke:#8c3b1f;stroke-width:2;rx:0;filter:none}.st-antique .net-node text{fill:#3d1c0b;font-family:'Palatino Linotype',Palatino,Georgia,serif;font-variant:small-caps}.st-antique .net-node .t1{fill:#8c3b1f}
.st-antique .net-lane{stroke:#5e2a12}.st-antique .net-block{filter:none}.st-antique .net-block.up{fill:#8c3b1f}.st-antique .net-block.dn{fill:#5e2a12}
.st-antique .map-views{border-color:#8c3b1f;border-radius:0}.st-antique .map-views button{background:#e9d3a6;color:#8c3b1f;font-family:serif;font-variant:small-caps}.st-antique .map-views button.on{background:#8c3b1f;color:#e9d3a6}
/* nerds: colours follow the style through currentColor */
.nerd{color:#00ff41;pointer-events:none}.nerd.dn{color:#b6ffc4}.nerd .head{fill:#ffd9b3;stroke:#1a1a1a;stroke-width:1}.nerd .hair{fill:none;stroke:#3b2a1a;stroke-width:2;stroke-linecap:round}
.nerd .gl{fill:none;stroke:#111;stroke-width:1.1}.nerd .body,.nerd .arm,.nerd .leg{fill:none;stroke:currentColor;stroke-width:2.2;stroke-linecap:round}.nerd .box{fill:currentColor;stroke:#111;stroke-width:.8}
.nerd .l1{transform-origin:0 2px;animation:nwalk .42s ease-in-out infinite alternate}.nerd .l2{transform-origin:0 2px;animation:nwalk .42s ease-in-out infinite alternate-reverse}
.nerd .nb{animation:nbob .21s ease-in-out infinite alternate}@keyframes nwalk{from{transform:rotate(-24deg)}to{transform:rotate(24deg)}}@keyframes nbob{to{transform:translateY(-1.2px)}}
.st-cyberpunk .nerd{color:#ff2bd6}.st-cyberpunk .nerd.dn{color:#00f0ff}.st-holo .nerd{color:#a8f7ff}.st-holo .nerd.dn{color:#fff}.st-radar .nerd{color:#ffb000}.st-radar .nerd.dn{color:#fff1cc}
.st-pixel .nerd{color:#ffd23f}.st-pixel .nerd.dn{color:#ff8fb1}.st-classic .nerd{color:#60a5fa}.st-classic .nerd.dn{color:#f472b6}.st-pirate .nerd{color:#a3241b}.st-pirate .nerd.dn{color:#4a2e14}.st-antique .nerd{color:#8c3b1f}.st-antique .nerd.dn{color:#5e2a12}
@media (prefers-reduced-motion:reduce){.nerd .l1,.nerd .l2,.nerd .nb{animation:none}}
/* binary only / hex only: monochrome terminals, numbers in base 2 / 16 */
.st-binary .map-box,.st-hex .map-box{background:#000;border-color:#333;box-shadow:none}.st-binary #map-rain,.st-hex #map-rain{display:none}
.st-binary .map-land{fill:url(#bn-land);opacity:.7}.st-binary .map-coast{stroke:#e5e5e5;opacity:.35;stroke-width:.8;filter:none}
.st-hex .map-land{fill:url(#hx-land);opacity:.75}.st-hex .map-coast{stroke:#7dd3fc;opacity:.35;stroke-width:.8;filter:none}
.st-binary .map-arc{stroke:#e5e5e5;filter:none;stroke-dasharray:1 3;animation:mxdash 1s steps(4) infinite}.st-hex .map-arc{stroke:#7dd3fc;filter:none;stroke-dasharray:4 2;animation:mxdash 1s steps(4) infinite}
.st-binary .map-dot{fill:#000;stroke:#fff;filter:none}.st-hex .map-dot{fill:#000;stroke:#7dd3fc;filter:none}.st-binary .map-dot.down,.st-hex .map-dot.down{stroke:#f87171}
.st-binary .map-part{fill:#fff;filter:none;font-weight:700}.st-hex .map-part{fill:#e0f2fe;filter:none;font-weight:700}
.st-binary .map-home .ring,.st-binary .map-home path{stroke:#fff}.st-binary .map-home .core{fill:#fff;filter:none}.st-hex .map-home .ring,.st-hex .map-home path{stroke:#e0f2fe}.st-hex .map-home .core{fill:#7dd3fc;filter:none}
.st-binary h3{color:#fff;text-shadow:none}.st-hex h3{color:#7dd3fc;text-shadow:none}.st-binary h3,.st-hex h3,.st-binary #map-table,.st-hex #map-table{font-family:ui-monospace,Menlo,Consolas,monospace}
.st-binary .map-tip{background:#000;border:1px solid #fff;color:#e5e5e5;border-radius:0;box-shadow:none}.st-hex .map-tip{background:#000;border:1px solid #7dd3fc;color:#e0f2fe;border-radius:0;box-shadow:none}
.st-binary .map-tip b,.st-binary .map-tip code{color:#fff}.st-hex .map-tip b,.st-hex .map-tip code{color:#7dd3fc}.st-binary .map-tip .muted,.st-hex .map-tip .muted{color:#a3a3a3}
.st-binary .btn-ico{border-color:#fff;color:#fff;background:#000;box-shadow:none;border-radius:0}.st-hex .btn-ico{border-color:#7dd3fc;color:#7dd3fc;background:#000;box-shadow:none;border-radius:0}
.st-binary .mk{background:#fff;box-shadow:none;border-radius:0}.st-hex .mk{background:#7dd3fc;box-shadow:none;border-radius:0}.st-binary .mk.bad,.st-hex .mk.bad{background:#f87171}
.st-binary .net-node rect{fill:#000;stroke:#fff;filter:none;rx:0}.st-hex .net-node rect{fill:#000;stroke:#7dd3fc;filter:none;rx:0}.st-binary .net-node text{fill:#e5e5e5}.st-hex .net-node text{fill:#e0f2fe}
.st-binary .net-lane{stroke:#fff}.st-hex .net-lane{stroke:#7dd3fc}.st-binary .net-block,.st-hex .net-block{filter:none}.st-binary .net-block.up{fill:#fff}.st-binary .net-block.dn{fill:#737373}.st-hex .net-block.up{fill:#7dd3fc}.st-hex .net-block.dn{fill:#e0f2fe}
.st-binary .nerd{color:#fff}.st-binary .nerd.dn{color:#a3a3a3}.st-hex .nerd{color:#7dd3fc}.st-hex .nerd.dn{color:#e0f2fe}
.st-binary .map-views,.st-hex .map-views{border-radius:0;border-color:#333}.st-binary .map-views button,.st-hex .map-views button{background:#000;color:#a3a3a3}.st-binary .map-views button.on{background:#fff;color:#000}.st-hex .map-views button.on{background:#7dd3fc;color:#000}
/* minimal: static, no glow, no rain */
.st-minimal #map-rain{display:none}.st-minimal .map-arc{animation:none;filter:none;stroke-dasharray:none}.st-minimal .map-dot,.st-minimal .net-node rect{filter:none}.st-minimal .map-home .ring{animation:none;opacity:.6}.st-minimal .map-coast{opacity:.5}.st-minimal .map-land{opacity:.35}
.map-chips{display:flex;flex-wrap:wrap;gap:.4rem;margin:0 0 .6rem}.chip{display:inline-flex;align-items:center;padding:.25rem .65rem;border-radius:999px;border:1px solid var(--border);background:transparent;color:var(--muted);font-size:.82rem;cursor:pointer}.chip.on{background:rgba(56,189,248,.14);border-color:var(--accent);color:var(--text)}.chip .mk{margin-right:.4rem}.chip:not(.on) .mk{opacity:.35}.chip.clear{border-style:dashed}
.wan-box{margin:.8rem 0 .4rem;padding:.75rem .9rem;border:1px solid var(--border);border-radius:10px;background:rgba(15,23,42,.45)}
.wan-title{display:flex;align-items:center;font-weight:600;font-size:.9rem;margin-bottom:.6rem;color:var(--text)}
.wan-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.6rem 1rem}
.wan-kv{display:flex;flex-direction:column;gap:.15rem;min-width:0}.wan-kv span{font-size:.72rem;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.wan-kv b{font-weight:500;font-size:.9rem;color:var(--text);overflow-wrap:anywhere}.wan-kv small{display:block;color:var(--muted);font-size:.75rem;font-weight:400}
.wan-kv.wide{grid-column:1/-1}.wan-kv .nw{white-space:nowrap;font-size:inherit;text-transform:none;letter-spacing:0;color:inherit}.wan-kv code{font-size:.85rem;background:none;padding:0}.wan-kv .dns-item{display:inline-block;margin:.15rem .35rem .15rem 0;padding:.15rem .5rem;border:1px solid var(--border);border-radius:999px;font-size:.78rem}
.map-hint{font-size:.78rem;line-height:1.45;margin-top:.5rem}
.st-matrix .wan-box{background:rgba(0,20,6,.6);border-color:#0a5c22}.st-matrix .wan-kv span{color:#4ade80}.st-matrix .wan-kv b,.st-matrix .wan-title{color:#b6ffc4;font-family:ui-monospace,Menlo,Consolas,monospace}
.st-cyberpunk .wan-box{background:#0d0221;border-color:#ff2bd6}.st-cyberpunk .wan-kv span{color:#00f0ff}.st-cyberpunk .wan-kv b{color:#e0d9ff}
.st-holo .wan-box{background:rgba(1,20,28,.6);border-color:#1c6f80}.st-holo .wan-kv span{color:#5ec7d6}
.st-radar .wan-box{background:#0d0700;border-color:#5c3a00}.st-radar .wan-kv span{color:#d18f00}.st-radar .wan-kv b,.st-radar .wan-title{color:#ffd27a}
.st-pixel .wan-box{background:#10162e;border:3px solid #000;border-radius:0}.st-pixel .wan-kv span{color:#ffd23f}
.st-pirate .wan-box{background:#efdcae;border-color:#6b4423}.st-pirate .wan-kv span{color:#6b4423}.st-pirate .wan-kv b,.st-pirate .wan-title,.st-pirate .wan-kv code{color:#3a2410;font-family:Georgia,serif}
.st-antique .wan-box{background:#e9d3a6;border:2px solid #8c3b1f;border-radius:0}.st-antique .wan-kv span{color:#8c3b1f}.st-antique .wan-kv b,.st-antique .wan-title,.st-antique .wan-kv code{color:#3d1c0b;font-family:'Palatino Linotype',Palatino,Georgia,serif}
.st-binary .wan-box,.st-hex .wan-box{background:#000;border-color:#333;border-radius:0}.st-binary .wan-kv b,.st-hex .wan-kv b{font-family:ui-monospace,monospace}
@media (max-width:640px){.wan-grid{grid-template-columns:1fr 1fr}.map-head{flex-wrap:wrap}.map-head h3{flex-basis:calc(100% - 3.2rem)}#map-table td,#map-table th{padding:.4rem .5rem;font-size:.78rem}}
.map-tile .lead{stroke:#00ff41;stroke-width:1.2;stroke-dasharray:2 2;vector-effect:non-scaling-stroke}.map-tile>rect{fill:rgba(0,12,4,.88);stroke:#00ff41;stroke-width:1.2;vector-effect:non-scaling-stroke}
.map-tile text{font:12px ui-monospace,Menlo,Consolas,monospace;fill:#b6ffc4}.map-tile .tt{font-weight:700;fill:#e6ffe9;letter-spacing:.04em}.map-tile .rt{text-anchor:end;fill:#4ade80}
.map-tile .tl{cursor:pointer}.map-tile .hit{fill:transparent}.map-tile .tl:hover .hit,.map-tile .tl:focus .hit{fill:rgba(0,255,65,.12)}.map-tile circle.ok{fill:#00ff41}.map-tile circle.bad{fill:#ff3b3b}.map-tile .tl:focus{outline:none}
.st-classic .map-tile>rect{fill:rgba(15,23,42,.92);stroke:#60a5fa}.st-classic .map-tile .lead{stroke:#60a5fa}.st-classic .map-tile text{fill:#e2e8f0;font-family:inherit}.st-classic .map-tile .rt{fill:#93c5fd}.st-classic .map-tile circle.ok{fill:#60a5fa}
.st-cyberpunk .map-tile>rect{fill:rgba(13,2,33,.92);stroke:#ff2bd6}.st-cyberpunk .map-tile .lead{stroke:#00f0ff}.st-cyberpunk .map-tile text{fill:#e0d9ff}.st-cyberpunk .map-tile .tt{fill:#fcee0a}.st-cyberpunk .map-tile .rt{fill:#00f0ff}.st-cyberpunk .map-tile circle.ok{fill:#00f0ff}
.st-holo .map-tile>rect{fill:rgba(1,20,28,.85);stroke:#5ef2ff}.st-holo .map-tile .lead{stroke:#5ef2ff}.st-holo .map-tile text{fill:#c8fbff;font-family:inherit}.st-holo .map-tile .tt{fill:#fff}.st-holo .map-tile circle.ok{fill:#5ef2ff}
.st-radar .map-tile>rect{fill:rgba(13,7,0,.9);stroke:#ffb000}.st-radar .map-tile .lead{stroke:#ffb000}.st-radar .map-tile text{fill:#ffd27a}.st-radar .map-tile .tt{fill:#fff1cc}.st-radar .map-tile circle.ok{fill:#ffb000}
.st-pixel .map-tile>rect{fill:#10162e;stroke:#ffd23f;stroke-width:3;rx:0}.st-pixel .map-tile .lead{stroke:#ffd23f}.st-pixel .map-tile text{fill:#f9f4e6}.st-pixel .map-tile .tt{fill:#ffd23f}.st-pixel .map-tile circle.ok{fill:#ffd23f}
.st-pirate .map-tile>rect{fill:#f3e3bb;stroke:#6b4423}.st-pirate .map-tile .lead{stroke:#a3241b}.st-pirate .map-tile text{fill:#3a2410;font-family:Georgia,serif}.st-pirate .map-tile .tt{fill:#a3241b}.st-pirate .map-tile .rt{fill:#6b4423}.st-pirate .map-tile circle.ok{fill:#a3241b}
.st-antique .map-tile>rect{fill:#f1e1bf;stroke:#8c3b1f;stroke-width:2;rx:0}.st-antique .map-tile .lead{stroke:#8c3b1f}.st-antique .map-tile text{fill:#3d1c0b;font-family:'Palatino Linotype',Palatino,Georgia,serif;font-variant:small-caps}.st-antique .map-tile .tt{fill:#8c3b1f}.st-antique .map-tile circle.ok{fill:#8c3b1f}
.st-binary .map-tile>rect,.st-hex .map-tile>rect{fill:#000;stroke:#e5e5e5;rx:0}.st-binary .map-tile text{fill:#e5e5e5}.st-hex .map-tile>rect{stroke:#7dd3fc}.st-hex .map-tile text{fill:#e0f2fe}.st-binary .map-tile circle.ok{fill:#fff}.st-hex .map-tile circle.ok{fill:#7dd3fc}
.st-minimal .map-tile>rect{fill:rgba(0,12,4,.9)}
.map-views{display:flex;border:1px solid #0a5c22;border-radius:8px;overflow:hidden}.map-views button{background:#000;color:#4ade80;border:0;padding:.35rem .8rem;font-family:ui-monospace,Menlo,Consolas,monospace;cursor:pointer}.map-views button.on{background:#00ff41;color:#000}
#map-svg.net{cursor:default}.net-lane{fill:none;stroke:#00ff41;stroke-opacity:.35;stroke-width:1.5;stroke-dasharray:2 4}.net-lane.down{stroke:#ff3b3b}
.net-block{rx:1.5;filter:url(#mx-glow)}.net-block.up{fill:#00ff41}.net-block.dn{fill:#b6ffc4}
.net-node rect{fill:#000;stroke:#00ff41;stroke-width:1.5;filter:url(#mx-glow)}.net-node.core rect{stroke-width:2.5;fill:#001a07}.net-node.down rect{stroke:#ff3b3b}.net-node.wan rect{stroke:#e6ffe9;stroke-dasharray:4 3}
.net-node text{text-anchor:middle;font-family:ui-monospace,Menlo,Consolas,monospace;fill:#b6ffc4}.net-node .t1{font-size:14px;fill:#e6ffe9}.net-node .t2{font-size:12px}.net-node .t3{font-size:11px;opacity:.75}.net-node[data-n]{cursor:pointer}
.map-card.st-matrix h3,.map-card.st-minimal h3{font-family:ui-monospace,Menlo,Consolas,monospace;color:#00ff41;text-shadow:0 0 8px rgba(0,255,65,.5);letter-spacing:.04em}
#map-table{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.85rem}#map-table tr{cursor:pointer}#map-table tr.sel td{background:rgba(0,255,65,.1)}
.mk{display:inline-block;width:.6rem;height:.6rem;border-radius:50%;margin-right:.45rem;background:#00ff41;box-shadow:0 0 6px #00ff41}.mk.bad{background:#ff3b3b;box-shadow:0 0 6px #ff3b3b}.mk.wan{background:#e6ffe9;box-shadow:0 0 6px #e6ffe9}
.wan-line code{font-size:.8rem}
.upform.closed .nu-body{display:none}.imp-drop{position:relative;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:.35rem;border:2px dashed var(--border);border-radius:12px;padding:1.4rem;cursor:pointer;text-align:center;margin:.4rem 0 .8rem}.imp-drop.over,.imp-drop:hover{border-color:var(--accent);background:rgba(56,189,248,.06)}.imp-drop input{position:absolute;width:1px;height:1px;opacity:0}.imp-drop b{color:var(--accent)}.imp-tbl input[type=text],.imp-tbl input:not([type]){min-width:12rem}.imp-file,.imp-srv{word-break:break-all;font-size:.85rem}.badge.ovpn{background:#3b2a0b;color:#fbbf24}.badge.pq{background:#14532d;color:#86efac}.badge.nopq{background:#334155;color:#cbd5e1}.badge.psk{background:#1e3a2f;color:#a7f3d0;border:1px dashed #34d399}.badge.wg{background:#0c2d3d;color:#7dd3fc}.badge.awg{background:#3f1d38;color:#f9a8d4}.badge.ike{background:#2e1065;color:#c4b5fd}.note.ok{border-color:#166534;color:#86efac}.imp-auth{margin-top:.6rem}.nu-manual{margin-top:1rem;border-top:1px solid var(--border);padding-top:.8rem}.nu-manual summary{cursor:pointer;color:var(--muted);font-weight:600}.nu-manual[open] summary{margin-bottom:.6rem}.nu-body{margin-top:.6rem}.sd-bar .accent{color:var(--accent);font-size:1.1rem}
.form-grid.edit-grid{max-width:none;grid-template-columns:minmax(90px,130px) minmax(150px,240px) minmax(90px,120px) 1fr;align-items:end}
.edit-grid .full{grid-column:1/-1}.editrow td{background:rgba(15,23,42,.55);padding:1rem 1rem .8rem}.editrow .conf{min-height:15rem}
.switch-label{gap:.3rem}.switch-row{display:flex;align-items:center;gap:.5rem;height:2.4rem;color:var(--text)}
.form-grid.three{grid-template-columns:minmax(160px,2fr) minmax(90px,130px) minmax(160px,2fr)}
@media (max-width:640px){.form-grid.edit-grid,.form-grid.three{grid-template-columns:1fr 1fr}.form-grid.three label:first-child{grid-column:1/-1}}
@media (max-width:640px){
 .uptable thead{display:none}.uptable,.uptable tbody,.uptable tr,.uptable td{display:block;width:100%;box-sizing:border-box}
 .uptable tr.uprow{display:grid;grid-template-columns:1fr 1fr;gap:.2rem .8rem;padding:.7rem .2rem;border-bottom:1px solid var(--border)}
 .uptable tr.uprow td{border:0;padding:.15rem 0}.uptable tr.uprow td:before{content:attr(data-l);display:block;font-size:.7rem;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
 .uptable tr.uprow td:first-child{grid-column:1/-1}.uptable tr.uprow td:last-child{grid-column:1/-1;display:flex;gap:.5rem}.uptable tr.uprow td:last-child:before{display:none}
 .uptable tr[hidden]{display:none}.uptable tr.editrow td{padding:.8rem .6rem}.uptable .form-actions{flex-wrap:wrap}.uptable .form-actions button{flex:1}
}
.set-sec{margin:1rem 0 0;font-size:1rem;color:var(--accent)}
.form-grid textarea.short{min-height:3.4rem}.dh-grid{max-width:none;grid-template-columns:repeat(auto-fit,minmax(180px,1fr))}.dh-st{max-width:none;grid-template-columns:minmax(160px,1fr) minmax(130px,1fr) minmax(120px,1fr) auto;align-items:end}.warn{border:1px solid #f59e0b;background:rgba(245,158,11,.1);color:#fde68a;padding:.6rem .8rem;border-radius:8px;margin:.6rem 0;font-size:.88rem;line-height:1.5}.small{font-size:.8rem}h3.nomono{font-family:inherit}
@media (max-width:640px){.dh-st{grid-template-columns:1fr 1fr}}
.sd-bar{display:flex;gap:.6rem;align-items:center;width:100%;background:none;border:0;color:var(--text);font:inherit;text-align:left;padding:0;cursor:pointer}.sd-bar b{font-size:1.02rem}.sd-bar .chev{width:1rem;color:var(--accent)}.sd-bar .sd-sum{margin-left:auto}.sd-dirty{font-size:.8rem}.sd-body{margin-top:.8rem}
.live{font-size:.72rem;font-weight:600;color:var(--green);vertical-align:middle;margin-left:.5rem;animation:lv 2s ease-in-out infinite}.live.paused{color:var(--muted);animation:none}@keyframes lv{50%{opacity:.4}}tr.fresh td{animation:fr 2.5s ease-out}@keyframes fr{from{background:rgba(34,197,94,.25)}to{background:transparent}}
.tpl-grid{display:grid;gap:.6rem;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));margin-bottom:1rem}
.tpl{display:flex;flex-direction:column;gap:.2rem;text-align:left;padding:.7rem .8rem;border:1px solid var(--border);border-radius:10px;background:var(--bg);color:var(--text);cursor:pointer}
.tpl b{color:var(--accent);font-size:.95rem}.tpl span{color:var(--muted);font-size:.75rem}.tpl small{color:var(--muted);font-size:.75rem;line-height:1.35;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}
.tpl:hover{border-color:var(--accent)}.tpl.on{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent) inset}
.sd-head{display:flex;flex-wrap:wrap;align-items:center;gap:.6rem;margin-bottom:.8rem}
.sd-head .sd-name{font-size:1.05rem;font-weight:600;color:var(--accent);background:transparent;border:1px solid transparent;border-radius:6px;padding:.3rem .5rem;min-width:0;width:14rem}
.sd-head .sd-name:hover,.sd-head .sd-name:focus{border-color:var(--border);outline:none}
.sd-head select,.sd-table select,.sd-add input,.sd-add select{padding:.4rem .6rem;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font-size:.85rem;min-width:0}
.sd-count{margin-left:auto}
.sd-table td{padding:.35rem .5rem;vertical-align:middle}
.sd-table tr.sd-sec td{color:var(--muted);font-size:.72rem;text-transform:uppercase;letter-spacing:.05em;padding-top:.9rem;border-bottom:none}
.sd-table td:nth-child(2){width:15rem}.sd-table td:nth-child(3){width:2.5rem;text-align:right}
.sd-table select.sd-ov{width:100%}.sd-table select.sd-ov.on{border-color:var(--accent);color:var(--accent)}
.sd-table code{font-size:.82rem}
.btn-x{background:transparent;border:1px solid var(--border);color:var(--muted);border-radius:6px;cursor:pointer;padding:.15rem .45rem}
.btn-x:hover{color:var(--red);border-color:var(--red)}
.sd-add{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center}.sd-add input{flex:1 1 12rem}.sd-add select{flex:0 1 16rem}
.sd-ips{margin-top:.8rem}.sd-ips summary{cursor:pointer;color:var(--muted);font-size:.85rem}.sd-ips textarea{width:100%;box-sizing:border-box;margin-top:.4rem;padding:.6rem .8rem;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font-family:ui-monospace,monospace}
@media(max-width:768px){.sd-table td:nth-child(2){width:auto}.sd-head .sd-name{width:100%}.sd-count{margin-left:0}}
.card+.card{margin-top:1rem}.grid>.card+.card{margin-top:0}
.muted{color:var(--muted);font-size:.85rem}
@media(max-width:768px){.topnav{flex-wrap:wrap;padding:.6rem 1rem;row-gap:.5rem}.langsw{margin-left:auto}
.nav-links{order:3;flex:0 0 100%;flex-wrap:nowrap;overflow-x:auto;-webkit-overflow-scrolling:touch;scrollbar-width:none;gap:.25rem}
.nav-links::-webkit-scrollbar{display:none}.nav-link{white-space:nowrap;padding:.4rem .7rem}main{padding:1rem}
.form-grid.two,.form-grid.three{grid-template-columns:1fr}.form-actions{flex-direction:column;align-items:stretch}}
`
