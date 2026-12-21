package web

// Menu "Verbindung": add uplinks by connection type. One collapsible card
// "Uplink hinzufügen" with a collapsible section per type (WireGuard,
// OpenVPN, IPsec/IKEv2, AmneziaWG); each has the optional file import
// (several files, preview, names) and the fields to enter it by hand. Only
// one section is open (its body is built on opening, the others are
// emptied, so the shared form ids exist once). New uplinks then show up
// under Uplinks – the page switches there.

const connCSS = `
.cn-type{margin:.6rem 0;background:var(--bg)}
.cn-type>summary{display:flex;flex-wrap:wrap;align-items:baseline;gap:.5rem}
.cn-type>summary .cn-name{font-weight:700;font-size:1rem}
.cn-type>summary .cn-sub{flex-basis:100%;color:var(--muted);font-size:.85rem;font-weight:400}
.cn-type .sg-body>.card{background:var(--card)}
.cn-type>summary .cn-name{border-left:3px solid var(--border);padding-left:.5rem}
.cn-type>summary .cn-wg{border-color:#7dd3fc}.cn-type>summary .cn-ovpn{border-color:#fbbf24}.cn-type>summary .cn-ike{border-color:#c4b5fd}.cn-type>summary .cn-awg{border-color:#f9a8d4}
@media (max-width:640px){#cn-add{padding:.6rem}.cn-type .sg-body>.card{padding:.75rem}.cn-type .sg-body{padding:.4rem}}
.cn-part{margin:0 0 .4rem;font-size:.95rem}
.cn-part .muted{font-weight:400}
.badge.awg{background:#3f1d38;color:#f9a8d4}.badge.ts{background:#1e293b;color:#93c5fd}.cn-type>summary .cn-ts{border-color:#93c5fd}.badge.fc{background:#2e1f0e;color:#fdba74}.cn-type>summary .cn-fc{border-color:#fdba74}.badge.socks{background:#1f2f1a;color:#bef264}.cn-type>summary .cn-socks{border-color:#bef264}.cn-tr{margin-top:.2rem}
.flash{margin:.2rem 0 1rem}
.up-addlink{display:flex;flex-wrap:wrap;align-items:center;gap:.6rem;justify-content:space-between}
`

const connJS = `
Object.assign(I18N.de,{
 cnT_client:'Anbieter-Client',cnS_client:'Offizieller Linux-Client des Anbieters in eigenem Netz-Namespace – AdGuard VPN, NordVPN mit NordWhisper',cnF_client:'[Client]-Profile (Textdatei mit Preset = …, Location = …).',
 cnFcHint:'MPVPN startet den Linux-Client des Anbieters abgeschottet in einem eigenen Netz-Namespace und schickt die Verbindungen dieses Uplinks durch dessen Tunnel; der Kill-Switch im Namespace lässt nichts am Tunnel vorbei. Der Client gehört nicht zu MPVPN: Installation siehe docs/fremd-client.md (AdGuard: adguardvpn-cli nach /etc/mpvpn/fremd/bin, NordVPN: entpacktes .deb nach /etc/mpvpn/fremd/bin/nordvpn, dazu gcompat). AdGuard meldest du einmal in der Shell an: mpvpn -client-run NAME -- adguardvpn-cli login.',
 cnFcPreset:'Client',cnFcLoc:'Ort (Land, Stadt oder Server)',cnFcProto:'Protokoll',cnFcToken:'Access-Token (NordVPN)',cnFcBin:'Installationsort',cnFcDefault:'Standard',fcRunning:'Client läuft',fcConnected:'verbunden',fcNotConnected:'nicht verbunden',fcStopped:'gestoppt',fcLoginHint:'Shell:',
 cnT_tailscale:'Tailscale / Headscale',cnS_tailscale:'Ausgang über einen Exit-Node deines Tailnets – angemeldet an deinem Headscale-Server oder bei Tailscale',cnF_tailscale:'[Tailscale]-Profile (Textdatei mit LoginServer = …, AuthKey = …, ExitNode = …).',
 cnTsHint:'MPVPN startet für diesen Uplink einen eigenen tailscaled (Userspace, ohne eigene Schnittstelle), meldet ihn mit dem Pre-Auth-Key an deinem Headscale-Server bzw. bei Tailscale an und schickt den Verkehr über den gewählten Exit-Node. Voraussetzung: Paket tailscale (Alpine: apk add tailscale; im RAM-Disk-Image enthalten). Ohne Pre-Auth-Key steht der Anmelde-Link nach dem Anlegen unter Uplinks. Der Exit-Node muss im Tailnet freigegeben sein (Headscale: headscale nodes approve-routes).',
 cnTsServer:'Login-Server (Headscale-URL, leer = Tailscale)',cnTsKey:'Pre-Auth-Key',cnTsExit:'Exit-Node (Name oder 100.x-Adresse)',cnTsHost:'Name im Tailnet',cnTsEph:'Kurzlebiger Knoten (Zustand nur im RAM)',tsExit:'Exit-Node',tsOffline:'offline',tsLogin:'Anmeldung nötig:',
 cnT_socks5:'SOCKS5-Proxy',cnS_socks5:'Verbindungen über einen SOCKS5-Proxy – z. B. Mullvads Proxy durch einen Mullvad-Tunnel (Ausgang an einem anderen Server)',cnF_socks5:'[SOCKS5]-Profile (Textdatei mit Server = …, Via = …).',
 cnSocksHint:'Ein SOCKS5-Uplink schickt seine Verbindungen über einen Proxy. Mit „Über“ einem Tunnel-Uplink erreicht MPVPN den Proxy durch diesen Tunnel – so nutzt du Mullvads Proxy: 10.64.0.1:1080 (Ausgang am selben Server) oder &lt;Server&gt;-wg-socks5-NNN.relays.mullvad.net:1080 (Ausgang an diesem Server, Multihop ohne zweiten Schlüssel; die Liste gibt es unter Anbieter → Mullvad). Ohne „Über“ geht es direkt über den WAN-Anschluss zu einem SOCKS5-Anbieter.',
 cnVia:'Über',cnViaDirect:'direkt (WAN)',cnSkServer:'Proxy (Host:Port)',cnSkUDPauto:'automatisch',cnSkUDPproxy:'nur über den Proxy',cnSkUDPvia:'durch den Tunnel („Über“)',cnSkUDPoff:'aus',
 cnTr:'Transport-Fallback',cnTrHint:'Wird WireGuard gesperrt, wechselt der Uplink auf diese Wege, bis ein Handshake gelingt, und prüft regelmäßig, ob UDP wieder geht. Shadowsocks: ss://Verfahren:Passwort@Host:Port (aes-*-gcm, chacha20-ietf-poly1305). SOCKS5 braucht UDP ASSOCIATE. Reihenfolge leer = udp, dann die eingetragenen.',
 cnTrOrder:'Reihenfolge',cnTrSwitch:'Wechsel nach',cnTab:'Verbindung',cnTitle:'Verbindung',cnHint:'Neue Verbindungen zu deinem VPN-Anbieter anlegen – je Verbindungstyp mit Dateien des Anbieters oder von Hand. Angelegte Verbindungen erscheinen unter Uplinks, wo du sie bearbeitest, ein- und ausschaltest oder löschst.',
 cnAdd:'Uplink hinzufügen',cnFiles:'Dateien auswählen',cnOptional:'optional',cnByHand:'Von Hand eingeben',cnOr:'oder',
 cnT_wireguard:'WireGuard',cnT_openvpn:'OpenVPN',cnT_ipsec:'IPsec/IKEv2',cnT_amneziawg:'AmneziaWG',
 cnS_wireguard:'Schnell und schlank – eine .conf (wg-quick) des Anbieters',cnS_openvpn:'.ovpn-Profil, optional mit Benutzername und Passwort',cnS_ipsec:'Router-Zugang per IKEv2 (EAP oder PSK), optional mit Zertifikat',cnS_amneziawg:'WireGuard mit Tarnung gegen DPI-Sperren (Junk-Pakete, eigene Header) – .conf aus der Amnezia-App',
 cnF_wireguard:'WireGuard-Dateien (.conf), auch mehrere: MPVPN zeigt eine Vorschau mit Namen, dann legst du sie an.',cnF_openvpn:'OpenVPN-Profile (.ovpn), auch mehrere. Verlangen sie eine Anmeldung, fragt die Vorschau nach Benutzername und Passwort.',cnF_ipsec:'[IKEv2]-Profile (.conf, .ikev2) – das Zertifikat des Anbieters (.crt, .cer, .der, .pem) einfach mit auswählen.',cnF_amneziawg:'AmneziaWG-Dateien (.conf), z. B. aus der Amnezia-App (Teilen → AmneziaWG-Format) oder vom eigenen AmneziaWG-Server.',
 cnConf_wireguard:'WireGuard-Konfiguration',cnConf_openvpn:'OpenVPN-Profil (.ovpn)',cnConf_amneziawg:'AmneziaWG-Konfiguration',
 cnUserHint:'nur wenn das Profil eine Anmeldung verlangt (auth-user-pass)',
 cnAWGHint:'Wie WireGuard, dazu im [Interface] die Tarn-Werte des Servers: Jc, Jmin, Jmax (Junk-Pakete), S1–S4 (Auffüllung), H1–H4 (Header), I1–I5 (Imitationspakete), bei AWG 3 HeaderProtectionKey. Sie müssen zum Server passen – am besten die Datei des Anbieters bzw. der Amnezia-App übernehmen. Alle Werte 0 = normales WireGuard.',
 cnWGHint:'Die wg-quick-Datei des Anbieters einfügen ([Interface] mit PrivateKey und Address, [Peer] mit PublicKey, Endpoint, AllowedIPs). Nur IPv4; Schlüssel werden verschlüsselt gespeichert.',
 cnCreated:'Uplink angelegt:',cnCreatedN:'Uplinks angelegt',upAddHint:'Neue Uplinks legst du unter Verbindung an – WireGuard, OpenVPN, IPsec/IKEv2, AmneziaWG, SOCKS5-Proxy, Tailscale/Headscale oder den Client des Anbieters, mit Dateien des Anbieters oder von Hand.',upAddGo:'+ Uplink hinzufügen'});
Object.assign(I18N.en,{
 cnT_client:'Provider client',cnS_client:'The provider\'s official Linux client in a network namespace of its own – AdGuard VPN, NordVPN with NordWhisper',cnF_client:'[Client] profiles (text file with Preset = …, Location = …).',
 cnFcHint:'MPVPN starts the provider\'s Linux client isolated in a network namespace of its own and sends this uplink\'s connections through its tunnel; the kill switch in the namespace lets nothing past the tunnel. The client is not part of MPVPN: installation in docs/fremd-client.md (AdGuard: adguardvpn-cli to /etc/mpvpn/fremd/bin, NordVPN: unpacked .deb to /etc/mpvpn/fremd/bin/nordvpn, plus gcompat). Log in to AdGuard once in the shell: mpvpn -client-run NAME -- adguardvpn-cli login.',
 cnFcPreset:'Client',cnFcLoc:'Location (country, city or server)',cnFcProto:'Protocol',cnFcToken:'Access token (NordVPN)',cnFcBin:'Installed at',cnFcDefault:'default',fcRunning:'client running',fcConnected:'connected',fcNotConnected:'not connected',fcStopped:'stopped',fcLoginHint:'Shell:',
 cnT_tailscale:'Tailscale / Headscale',cnS_tailscale:'Exit through an exit node of your tailnet – logged in at your Headscale server or at Tailscale',cnF_tailscale:'[Tailscale] profiles (text file with LoginServer = …, AuthKey = …, ExitNode = …).',
 cnTsHint:'MPVPN starts a tailscaled of its own for this uplink (userspace, no interface of its own), logs it in at your Headscale server or at Tailscale with the pre-auth key and sends the traffic through the chosen exit node. Needs the tailscale package (Alpine: apk add tailscale; included in the RAM-disk image). Without a pre-auth key the login link shows under Uplinks after creating it. The exit node must be approved in the tailnet (Headscale: headscale nodes approve-routes).',
 cnTsServer:'Login server (Headscale URL, empty = Tailscale)',cnTsKey:'Pre-auth key',cnTsExit:'Exit node (name or 100.x address)',cnTsHost:'Name in the tailnet',cnTsEph:'Ephemeral node (state in RAM only)',tsExit:'Exit node',tsOffline:'offline',tsLogin:'Login needed:',
 cnT_socks5:'SOCKS5 proxy',cnS_socks5:'Connections through a SOCKS5 proxy – e.g. Mullvad\'s proxy through a Mullvad tunnel (exit at another server)',cnF_socks5:'[SOCKS5] profiles (text file with Server = …, Via = …).',
 cnSocksHint:'A SOCKS5 uplink sends its connections through a proxy. With “Via” a tunnel uplink, MPVPN reaches the proxy through that tunnel – that is how Mullvad\'s proxy works: 10.64.0.1:1080 (exit at the same server) or &lt;server&gt;-wg-socks5-NNN.relays.mullvad.net:1080 (exit at that server, multihop without a second key; the list is under Providers → Mullvad). Without “Via” it goes straight over the WAN to a SOCKS5 provider.',
 cnVia:'Via',cnViaDirect:'direct (WAN)',cnSkServer:'Proxy (host:port)',cnSkUDPauto:'automatic',cnSkUDPproxy:'only through the proxy',cnSkUDPvia:'through the tunnel (“Via”)',cnSkUDPoff:'off',
 cnTr:'Transport fallback',cnTrHint:'If WireGuard is blocked, the uplink moves to these paths until a handshake succeeds, and checks regularly whether UDP works again. Shadowsocks: ss://method:password@host:port (aes-*-gcm, chacha20-ietf-poly1305). SOCKS5 needs UDP ASSOCIATE. Empty order = udp, then the ones entered.',
 cnTrOrder:'Order',cnTrSwitch:'Switch after',cnTab:'Connection',cnTitle:'Connection',cnHint:'Add new connections to your VPN provider – per connection type with the provider\'s files or by hand. They then show up under Uplinks, where you edit, switch or delete them.',
 cnAdd:'Add uplink',cnFiles:'Choose files',cnOptional:'optional',cnByHand:'Enter by hand',cnOr:'or',
 cnT_wireguard:'WireGuard',cnT_openvpn:'OpenVPN',cnT_ipsec:'IPsec/IKEv2',cnT_amneziawg:'AmneziaWG',
 cnS_wireguard:'Fast and lean – a .conf (wg-quick) from the provider',cnS_openvpn:'.ovpn profile, optionally with user name and password',cnS_ipsec:'Router login via IKEv2 (EAP or PSK), optionally with a certificate',cnS_amneziawg:'WireGuard disguised against DPI blocking (junk packets, own headers) – .conf from the Amnezia app',
 cnF_wireguard:'WireGuard files (.conf), several at once: MPVPN shows a preview with names, then you create them.',cnF_openvpn:'OpenVPN profiles (.ovpn), several at once. If they need a login, the preview asks for user name and password.',cnF_ipsec:'[IKEv2] profiles (.conf, .ikev2) – just choose the provider\'s certificate (.crt, .cer, .der, .pem) with them.',cnF_amneziawg:'AmneziaWG files (.conf), e.g. from the Amnezia app (Share → AmneziaWG format) or your own AmneziaWG server.',
 cnConf_wireguard:'WireGuard configuration',cnConf_openvpn:'OpenVPN profile (.ovpn)',cnConf_amneziawg:'AmneziaWG configuration',
 cnUserHint:'only if the profile needs a login (auth-user-pass)',
 cnAWGHint:'Like WireGuard, plus the server\'s disguise values in [Interface]: Jc, Jmin, Jmax (junk packets), S1–S4 (padding), H1–H4 (headers), I1–I5 (imitation packets), with AWG 3 HeaderProtectionKey. They must match the server – best take the provider\'s or the Amnezia app\'s file. All values 0 = plain WireGuard.',
 cnWGHint:'Paste the provider\'s wg-quick file ([Interface] with PrivateKey and Address, [Peer] with PublicKey, Endpoint, AllowedIPs). IPv4 only; keys are stored encrypted.',
 cnCreated:'Uplink created:',cnCreatedN:'uplinks created',upAddHint:'New uplinks are added under Connection – WireGuard, OpenVPN, IPsec/IKEv2, AmneziaWG, SOCKS5 proxy, Tailscale/Headscale or the provider\'s client, with the provider\'s files or by hand.',upAddGo:'+ Add uplink'});
ERR_DE.push([/^this is a (.+?) (configuration|file), not (.+?) – use the (.+) section$/,'Das ist eine $1-Konfiguration, kein $3 – bitte im Abschnitt $4 anlegen.']);
ERR_DE.push([/^AmneziaWG: Jmin \((\d+)\) is larger than Jmax \((\d+)\)$/,'AmneziaWG: Jmin ($1) ist größer als Jmax ($2).']);
ERR_DE.push([/^AmneziaWG: (\S+) must be (.*)$/,'AmneziaWG: $1 hat einen ungültigen Wert.']);
document.getElementById('nav-connection').textContent=t('cnTab');
const CN={type:'',open:true};
const CN_TYPES=['wireguard','openvpn','ipsec','amneziawg','socks5','tailscale','client'];
const CN_ACCEPT={wireguard:'.conf,text/plain',openvpn:'.ovpn,.conf,text/plain',ipsec:'.conf,.ikev2,.txt,.crt,.cer,.der,.pem,text/plain',amneziawg:'.conf,text/plain',socks5:'.conf,.txt,text/plain',tailscale:'.conf,.txt,text/plain',client:'.conf,.txt,text/plain'};
const CN_BADGE={wireguard:'wg',openvpn:'ovpn',ipsec:'ike',amneziawg:'awg',socks5:'socks',tailscale:'ts',client:'fc'};
let FLASH='';
async function renderConnection(el){
  try{CN.open=localStorage.getItem('mpvpn-cn-open')!=='0'}catch(e){}
  if(!CN_TYPES.includes(CN.type))CN.type='';
  let h='<h2>'+t('cnTitle')+'</h2><p class="hint">'+t('cnHint')+'</p>';
  h+='<div class="card upform'+(CN.open?'':' closed')+'" id="cn-add"><button type="button" class="sd-bar" aria-expanded="'+CN.open+'" onclick="cnToggleAdd()"><span class="chev">'+(CN.open?'▾':'▸')+'</span><b class="accent">'+t('cnAdd')+'</b></button><div class="nu-body">';
  for(const ty of CN_TYPES)h+='<details class="set-group cn-type" id="cn-'+ty+'"'+(CN.type===ty?' open':'')+' ontoggle="cnToggle(this,\''+ty+'\')"><summary><span class="cn-name cn-'+CN_BADGE[ty]+'">'+t('cnT_'+ty)+'</span>'+'<span class="cn-sub">'+t('cnS_'+ty)+'</span></summary><div class="sg-body" id="cn-body-'+ty+'"></div></details>';
  h+='</div></div>';
  el.innerHTML=h;if(CN.type)cnDraw()}
function cnToggleAdd(){const c=document.getElementById('cn-add');if(!c)return;CN.open=c.classList.toggle('closed')===false;try{localStorage.setItem('mpvpn-cn-open',CN.open?'1':'0')}catch(e){}
  const b=c.querySelector('.sd-bar');if(b){b.setAttribute('aria-expanded',CN.open);b.querySelector('.chev').textContent=CN.open?'▾':'▸'}}
function cnToggle(d,ty){if(d.open){document.querySelectorAll('details.cn-type').forEach(x=>{if(x!==d){x.open=false;const b=x.querySelector('.sg-body');if(b)b.innerHTML=''}});
    const body=document.getElementById('cn-body-'+ty);if(CN.type===ty&&body&&body.innerHTML)return;CN.type=ty;impClear();cnDraw()}
  else{if(CN.type===ty)CN.type='';const b=document.getElementById('cn-body-'+ty);if(b)b.innerHTML=''}}
function cnDraw(){const ty=CN.type,b=document.getElementById('cn-body-'+ty);if(!b)return;IMP.want=ty;
  let h='<div class="card"><h3 class="nomono cn-part">'+t('cnFiles')+' <span class="muted">('+t('cnOptional')+')</span></h3>'+impHTML(ty)+'</div>';
  h+='<div class="card"><h3 class="nomono cn-part">'+(ty==='ipsec'?t('cnByHand'):t('cnOr')+' '+t('cnByHand').toLowerCase())+'</h3>'+(ty==='ipsec'?ipsecFields():ty==='socks5'?cnSocks():ty==='tailscale'?cnTailscale():ty==='client'?cnClient():cnManual(ty))+'</div>';
  if(ty==='socks5')setTimeout(cnViaFill,0)
  b.innerHTML=h}
function cnManual(ty){const wg=ty!=='openvpn';
  let h=(ty==='amneziawg'?'<p class="hint">'+t('cnAWGHint')+'</p>':ty==='wireguard'?'<p class="hint">'+t('cnWGHint')+'</p>':'')+'<div class="form-grid three">';
  h+='<label>'+t('upName')+'<input id="nu-name" placeholder="'+(ty==='openvpn'?'nord-de-ovpn':ty==='amneziawg'?'awg-fra':'mullvad-fra')+'" autocomplete="off" spellcheck="false"></label>';
  h+='<label>'+t('wprompt')+'<input id="nu-w" type="number" min="1" max="100" value="100"></label>';
  if(wg)h+='<label><span>'+t('locIP')+' <span class="muted">('+t('optional')+')</span></span><input id="nu-ip" placeholder="'+t('locIPAuto')+'" autocomplete="off" spellcheck="false"></label>';
  else h+='<span></span>';
  const ph=ty==='openvpn'?'client&#10;dev tun&#10;proto udp&#10;remote vpn.example.net 1194&#10;auth-user-pass&#10;<ca>…</ca>':
    '[Interface]&#10;PrivateKey = …&#10;Address = 10.8.1.2/32'+(ty==='amneziawg'?'&#10;Jc = 4&#10;Jmin = 40&#10;Jmax = 70&#10;S1 = 15&#10;S2 = 20&#10;H1 = …&#10;H2 = …&#10;H3 = …&#10;H4 = …':'')+'&#10;&#10;[Peer]&#10;PublicKey = …&#10;AllowedIPs = 0.0.0.0/0&#10;Endpoint = 1.2.3.4:51820';
  h+='<label class="full">'+t('cnConf_'+ty)+'<textarea id="nu-conf" class="conf" rows="11" spellcheck="false" autocomplete="off" placeholder="'+ph+'"></textarea></label>';
  if(wg)h+='<details class="nu-manual full cn-tr"><summary>'+t('cnTr')+' <span class="muted">('+t('optional')+')</span>'+'</summary><p class="hint">'+t('cnTrHint')+'</p><div class="form-grid three">'+
    '<label class="full"><span>Shadowsocks</span><input id="tr-ss" placeholder="ss://chacha20-ietf-poly1305:passwort@203.0.113.7:8388" autocomplete="off" spellcheck="false"></label>'+
    '<label class="full"><span>SOCKS5</span><input id="tr-socks" placeholder="socks5://benutzer:passwort@198.51.100.2:1080" autocomplete="off" spellcheck="false"></label>'+
    '<label><span>'+t('cnTrOrder')+'</span><input id="tr-order" placeholder="udp, shadowsocks, socks5" autocomplete="off" spellcheck="false"></label>'+
    '<label><span>'+t('cnTrSwitch')+'</span><input id="tr-switch" placeholder="15s" autocomplete="off" spellcheck="false"></label></div></details>';
  if(!wg)h+='<label><span>'+t('impUser')+' <span class="muted">('+t('optional')+')</span></span><input id="nu-user" autocomplete="off" spellcheck="false" title="'+esc(t('cnUserHint'))+'"></label><label><span>'+t('impPass')+' <span class="muted">('+t('optional')+')</span></span><input id="nu-pass" type="password" autocomplete="new-password"></label>';
  h+='</div><div class="form-actions"><span id="nu-err" class="err" role="alert"></span><button class="btn" onclick="addUplink(\''+ty+'\')">'+t('cnAdd')+'</button></div>';
  return h}
// [Transport] from the optional fallback fields (WireGuard, AmneziaWG)
function cnTransport(conf){const g=id=>{const e=document.getElementById(id);return e?e.value.trim():''};const ss=g('tr-ss'),so=g('tr-socks'),or=g('tr-order'),sw=g('tr-switch');
  if(!ss&&!so)return conf;if(/^\s*\[transport\]/im.test(conf))return conf;
  let x='\n[Transport]\n';if(or)x+='Order = '+or+'\n';if(ss)x+='Shadowsocks = '+ss+'\n';if(so)x+='SOCKS5 = '+so+'\n';if(sw)x+='SwitchAfter = '+sw+'\n';
  return conf.replace(/\s+$/,'')+'\n'+x}
// SOCKS5 proxy uplink: fields, conf in the [SOCKS5] format
function cnSocks(){let h='<p class="hint">'+t('cnSocksHint')+'</p><div class="form-grid three">';
  h+='<label>'+t('upName')+'<input id="nu-name" placeholder="mullvad-socks-se-sto" autocomplete="off" spellcheck="false"></label>';
  h+='<label>'+t('wprompt')+'<input id="nu-w" type="number" min="1" max="100" value="100"></label>';
  h+='<label><span>'+t('cnVia')+'</span><select id="sk-via"><option value="">'+t('cnViaDirect')+'</option></select></label>';
  h+='<label class="full"><span>'+t('cnSkServer')+'</span><input id="sk-server" placeholder="10.64.0.1:1080 · se-sto-wg-socks5-001.relays.mullvad.net:1080" autocomplete="off" spellcheck="false"></label>';
  h+='<label><span>'+t('impUser')+' <span class="muted">('+t('optional')+')</span></span><input id="sk-user" autocomplete="off" spellcheck="false"></label><label><span>'+t('impPass')+' <span class="muted">('+t('optional')+')</span></span><input id="sk-pass" type="password" autocomplete="new-password"></label>';
  h+='<label><span>UDP</span><select id="sk-udp"><option value="auto">'+t('cnSkUDPauto')+'</option><option value="proxy">'+t('cnSkUDPproxy')+'</option><option value="via">'+t('cnSkUDPvia')+'</option><option value="off">'+t('cnSkUDPoff')+'</option></select></label>';
  h+='</div><div class="form-actions"><span id="nu-err" class="err" role="alert"></span><button class="btn" onclick="addSocks()">'+t('cnAdd')+'</button></div>';return h}
async function cnViaFill(){const s=document.getElementById('sk-via');if(!s)return;const ups=await api('/api/uplinks')||[];
  s.innerHTML='<option value="">'+t('cnViaDirect')+'</option>'+ups.filter(u=>u.type!=='socks5'&&u.type!=='tailscale'&&u.type!=='client').map(u=>'<option value="'+esc(u.name)+'">'+esc(u.name)+'</option>').join('')}
async function addSocks(){const g=id=>{const e=document.getElementById(id);return e?e.value.trim():''};const name=g('nu-name'),server=g('sk-server');
  if(!name||!server){msg('nu-err',t('upMissing'));return}
  let conf='[SOCKS5]\nServer = '+server+'\n';if(g('sk-via'))conf+='Via = '+g('sk-via')+'\n';if(g('sk-user'))conf+='User = '+g('sk-user')+'\nPassword = '+(document.getElementById('sk-pass')||{value:''}).value+'\n';
  if(g('sk-udp')&&g('sk-udp')!=='auto')conf+='UDP = '+g('sk-udp')+'\n';
  const r=await send('POST','/api/uplinks',{name,conf,weight:parseInt(g('nu-w'))||100,enabled:true,mtu:0,type:'socks5'});
  if(!r.ok){msg('nu-err',r.error);return}cnDone(t('cnCreated')+' '+name)}
// Tailscale uplink: fields, conf in the [Tailscale] format
function cnTailscale(){let h='<p class="hint">'+t('cnTsHint')+'</p><div class="form-grid three">';
  h+='<label>'+t('upName')+'<input id="nu-name" placeholder="ts-fra" autocomplete="off" spellcheck="false"></label>';
  h+='<label>'+t('wprompt')+'<input id="nu-w" type="number" min="1" max="100" value="100"></label>';
  h+='<label><span>'+t('cnTsExit')+'</span><input id="ts-exit" placeholder="exit-fra · 100.64.0.5" autocomplete="off" spellcheck="false"></label>';
  h+='<label class="full"><span>'+t('cnTsServer')+'</span><input id="ts-server" placeholder="https://hs.example.org" autocomplete="off" spellcheck="false"></label>';
  h+='<label><span>'+t('cnTsKey')+' <span class="muted">('+t('optional')+')</span></span><input id="ts-key" type="password" autocomplete="new-password" spellcheck="false"></label>';
  h+='<label><span>'+t('cnTsHost')+' <span class="muted">('+t('optional')+')</span></span><input id="ts-host" placeholder="mpvpn-ts-fra" autocomplete="off" spellcheck="false"></label>';
  h+='<label><span>'+t('cnTsEph')+'</span><select id="ts-eph"><option value="no">'+t('privOff')+'</option><option value="yes">'+t('privOn')+'</option></select></label>';
  h+='</div><div class="form-actions"><span id="nu-err" class="err" role="alert"></span><button class="btn" onclick="addTailscale()">'+t('cnAdd')+'</button></div>';return h}
async function addTailscale(){const g=id=>{const e=document.getElementById(id);return e?e.value.trim():''};const name=g('nu-name'),exit=g('ts-exit');
  if(!name||!exit){msg('nu-err',t('upMissing'));return}
  let conf='[Tailscale]\n';if(g('ts-server'))conf+='LoginServer = '+g('ts-server')+'\n';if(g('ts-key'))conf+='AuthKey = '+g('ts-key')+'\n';
  conf+='ExitNode = '+exit+'\n';if(g('ts-host'))conf+='Hostname = '+g('ts-host')+'\n';if(g('ts-eph')==='yes')conf+='Ephemeral = yes\n';
  const r=await send('POST','/api/uplinks',{name,conf,weight:parseInt(g('nu-w'))||100,enabled:true,mtu:0,type:'tailscale'});
  if(!r.ok){msg('nu-err',r.error);return}cnDone(t('cnCreated')+' '+name)}
// Provider client uplink: fields, conf in the [Client] format
const FC_PROTO={adguard:['auto','http2','quic'],nordvpn:['nordwhisper','nordlynx','openvpn_udp','openvpn_tcp']};
function cnClient(){let h='<p class="hint">'+t('cnFcHint')+'</p><div class="form-grid three">';
  h+='<label>'+t('upName')+'<input id="nu-name" placeholder="adguard-de" autocomplete="off" spellcheck="false"></label>';
  h+='<label>'+t('wprompt')+'<input id="nu-w" type="number" min="1" max="100" value="100"></label>';
  h+='<label><span>'+t('cnFcPreset')+'</span><select id="fc-preset" onchange="cnFcProto()"><option value="adguard">AdGuard VPN</option><option value="nordvpn">NordVPN</option></select></label>';
  h+='<label><span>'+t('cnFcLoc')+' <span class="muted">('+t('optional')+')</span></span><input id="fc-loc" placeholder="de · Frankfurt" autocomplete="off" spellcheck="false"></label>';
  h+='<label><span>'+t('cnFcProto')+'</span><select id="fc-proto"></select></label>';
  h+='<label id="fc-token-l"><span>'+t('cnFcToken')+'</span><input id="fc-token" type="password" autocomplete="new-password" spellcheck="false"></label>';
  h+='<label class="full"><span>'+t('cnFcBin')+' <span class="muted">('+t('optional')+')</span></span><input id="fc-bin" placeholder="'+t('cnFcDefault')+': /etc/mpvpn/fremd/bin/…" autocomplete="off" spellcheck="false"></label>';
  h+='</div><div class="form-actions"><span id="nu-err" class="err" role="alert"></span><button class="btn" onclick="addClient()">'+t('cnAdd')+'</button></div>';
  setTimeout(cnFcProto,0);return h}
function cnFcProto(){const p=(document.getElementById('fc-preset')||{}).value||'adguard',s=document.getElementById('fc-proto');if(!s)return;
  s.innerHTML=FC_PROTO[p].map(x=>'<option value="'+x+'">'+x+'</option>').join('');const tl=document.getElementById('fc-token-l');if(tl)tl.style.display=p==='nordvpn'?'':'none'}
async function addClient(){const g=id=>{const e=document.getElementById(id);return e?e.value.trim():''};const name=g('nu-name'),preset=g('fc-preset');
  if(!name||!preset){msg('nu-err',t('upMissing'));return}
  let conf='[Client]\nPreset = '+preset+'\n';if(g('fc-loc'))conf+='Location = '+g('fc-loc')+'\n';if(g('fc-proto'))conf+='Protocol = '+g('fc-proto')+'\n';
  if(preset==='nordvpn'&&g('fc-token'))conf+='Token = '+g('fc-token')+'\n';if(g('fc-bin'))conf+='Binary = '+g('fc-bin')+'\n';
  const r=await send('POST','/api/uplinks',{name,conf,weight:parseInt(g('nu-w'))||100,enabled:true,mtu:0,type:'client'});
  if(!r.ok){msg('nu-err',r.error);return}cnDone(t('cnCreated')+' '+name)}
// OpenVPN: put user name and password into the profile (inline <auth-user-pass>)
function ovpnCreds(conf,user,pass){if(!user)return conf;const lines=conf.replace(/\r\n/g,'\n').split('\n').map(l=>/^\s*auth-user-pass\b/i.test(l)?'auth-user-pass':l);
  return lines.join('\n').replace(/\n+$/,'')+'\n<auth-user-pass>\n'+user+'\n'+pass+'\n</auth-user-pass>\n'}
// after creating: to Uplinks, where the new ones are listed
function cnDone(text){FLASH=text;impClear();showTab('uplinks')}
`
