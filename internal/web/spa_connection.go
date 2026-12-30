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
 cnT_client:'Anbieter-Client',cnS_client:'Offizieller Linux-Client des Anbieters in eigenem Netz-Namespace – AdGuard VPN, NordVPN mit NordWhisper, Surfshark mit Dausos',cnF_client:'[Client]-Profile (Textdatei mit Preset = …, Location = …).',
 cnFcHint:'MPVPN startet den Linux-Client des Anbieters abgeschottet in einem eigenen Netz-Namespace und schickt die Verbindungen dieses Uplinks durch dessen Tunnel; der Kill-Switch im Namespace lässt nichts am Tunnel vorbei. Den Client lädt MPVPN beim Anlegen selbst von der Seite des Anbieters herunter und prüft ihn gegen eine fest hinterlegte Prüfsumme. AdGuard meldest du danach auf der Übersicht mit „Anmelden“ an.',cnFcPreset:'Client',cnFcLoc:'Ort (Land, Stadt oder Server)',cnFcLocSS:'Server (z. B. de-fra, us-lax)',cnFcProto:'Protokoll',cnFcToken:'Access-Token (NordVPN)',cnFcUser:'Benutzername (Dienst-Zugangsdaten)',cnFcPass:'Passwort (Dienst-Zugangsdaten)',cnFcTokenHelp:'my.nordaccount.com → NordVPN → Zugangstoken erstellen',cnFcSSHelp:'my.surfshark.com → VPN → Manuelle Einrichtung → Router → Reiter „Zugangsdaten“ (nicht E-Mail/Konto-Passwort)',cnFcBin:'Installationsort',cnFcDefault:'Standard',fcRunning:'Client läuft',fcConnected:'verbunden',fcNotConnected:'nicht verbunden',fcStopped:'gestoppt',fcLoginHint:'Shell:',fcPkg:'Client',fcInstalled:'installiert',fcNotInstalled:'nicht installiert – wird beim Anlegen heruntergeladen',fcInstall:'Jetzt installieren',fcInstalling:'wird installiert',fcStep_start:'startet',fcStep_apk:'Systempakete (gcompat)',fcStep_download:'Download und Prüfung',fcStep_install:'entpacken',fcStep_shim:'glibc-Shim bauen',fcInstallFail:'Installation fehlgeschlagen:',fcUnsupported:'für diese CPU gibt es keinen Client',fcByHand:'von Hand installiert',fcWaitInstall:'Client wird installiert, danach wird der Uplink angelegt …',fcLogin:'Anmelden',fcLoginNeeded:'Nicht angemeldet.',fcLoginOpen:'Link öffnen und beim Anbieter anmelden:',fcLoginWait:'Warte auf die Anmeldung im Browser …',fcLoginDone:'Angemeldet – der Client verbindet sich.',fcLoginFail:'Anmeldung fehlgeschlagen:',fcExit:'Ausgang',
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
 cnS_wireguard:'Schnell und schlank – eine .conf (wg-quick) des Anbieters',cnS_openvpn:'.ovpn-Profil, optional mit Zertifikatsdateien, Benutzername und Passwort',cnS_ipsec:'Router-Zugang per IKEv2 (EAP oder PSK), optional mit Zertifikat',cnS_amneziawg:'WireGuard mit Tarnung gegen DPI-Sperren (Junk-Pakete, eigene Header) – .conf aus der Amnezia-App',
 cnF_wireguard:'WireGuard-Dateien (.conf), auch mehrere: MPVPN zeigt eine Vorschau mit Namen, dann legst du sie an.',cnF_openvpn:'OpenVPN-Profile (.ovpn), auch mehrere. Liefert der Anbieter Zertifikate und Schlüssel als eigene Dateien (z. B. CyberGhost: ca.crt, client.crt, client.key), wähle sie einfach mit aus. Verlangen sie eine Anmeldung, fragt die Vorschau nach Benutzername und Passwort.',cnF_ipsec:'[IKEv2]-Profile (.conf, .ikev2) – das Zertifikat des Anbieters (.crt, .cer, .der, .pem) einfach mit auswählen.',cnF_amneziawg:'AmneziaWG-Dateien (.conf), z. B. aus der Amnezia-App (Teilen → AmneziaWG-Format) oder vom eigenen AmneziaWG-Server.',
 cnConf_wireguard:'WireGuard-Konfiguration',cnConf_openvpn:'OpenVPN-Profil (.ovpn)',cnConf_amneziawg:'AmneziaWG-Konfiguration',
 cnUserHint:'nur wenn das Profil eine Anmeldung verlangt (auth-user-pass)',
 cnAWGHint:'Wie WireGuard, dazu im [Interface] die Tarn-Werte des Servers: Jc, Jmin, Jmax (Junk-Pakete), S1–S4 (Auffüllung), H1–H4 (Header), I1–I5 (Imitationspakete), bei AWG 3 HeaderProtectionKey. Sie müssen zum Server passen – am besten die Datei des Anbieters bzw. der Amnezia-App übernehmen. Alle Werte 0 = normales WireGuard.',
 cnWGHint:'Die wg-quick-Datei des Anbieters einfügen ([Interface] mit PrivateKey und Address, [Peer] mit PublicKey, Endpoint, AllowedIPs). Nur IPv4; Schlüssel werden verschlüsselt gespeichert.',
 cnCreated:'Uplink angelegt:',cnCreatedN:'Uplinks angelegt',upAddHint:'Neue Uplinks legst du unter Verbindung an – WireGuard, OpenVPN, IPsec/IKEv2, AmneziaWG, SOCKS5-Proxy, Tailscale/Headscale oder den Client des Anbieters, mit Dateien des Anbieters oder von Hand.',upAddGo:'+ Uplink hinzufügen'});
Object.assign(I18N.en,{
 cnT_client:'Provider client',cnS_client:'The provider\'s official Linux client in a network namespace of its own – AdGuard VPN, NordVPN with NordWhisper, Surfshark with Dausos',cnF_client:'[Client] profiles (text file with Preset = …, Location = …).',
 cnFcHint:'MPVPN starts the provider\'s Linux client isolated in a network namespace of its own and sends this uplink\'s connections through its tunnel; the kill switch in the namespace lets nothing past the tunnel. MPVPN downloads the client from the provider when you add the uplink and checks it against a checksum built into MPVPN. Log in to AdGuard afterwards with “Log in” on the dashboard.',cnFcPreset:'Client',cnFcLoc:'Location (country, city or server)',cnFcLocSS:'Server (e.g. de-fra, us-lax)',cnFcProto:'Protocol',cnFcToken:'Access token (NordVPN)',cnFcUser:'User name (service credentials)',cnFcPass:'Password (service credentials)',cnFcTokenHelp:'my.nordaccount.com → NordVPN → create access token',cnFcSSHelp:'my.surfshark.com → VPN → Manual setup → Router → tab “Credentials” (not your e-mail/account password)',cnFcBin:'Installed at',cnFcDefault:'default',fcRunning:'client running',fcConnected:'connected',fcNotConnected:'not connected',fcStopped:'stopped',fcLoginHint:'Shell:',fcPkg:'Client',fcInstalled:'installed',fcNotInstalled:'not installed – downloaded when you add the uplink',fcInstall:'Install now',fcInstalling:'installing',fcStep_start:'starting',fcStep_apk:'system packages (gcompat)',fcStep_download:'download and check',fcStep_install:'unpacking',fcStep_shim:'building the glibc shim',fcInstallFail:'Installation failed:',fcUnsupported:'no client for this CPU',fcByHand:'installed by hand',fcWaitInstall:'Installing the client, then adding the uplink …',fcLogin:'Log in',fcLoginNeeded:'Not logged in.',fcLoginOpen:'Open the link and log in with the provider:',fcLoginWait:'Waiting for the login in the browser …',fcLoginDone:'Logged in – the client connects.',fcLoginFail:'Login failed:',fcExit:'Exit',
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
 cnS_wireguard:'Fast and lean – a .conf (wg-quick) from the provider',cnS_openvpn:'.ovpn profile, optionally with certificate files, user name and password',cnS_ipsec:'Router login via IKEv2 (EAP or PSK), optionally with a certificate',cnS_amneziawg:'WireGuard disguised against DPI blocking (junk packets, own headers) – .conf from the Amnezia app',
 cnF_wireguard:'WireGuard files (.conf), several at once: MPVPN shows a preview with names, then you create them.',cnF_openvpn:'OpenVPN profiles (.ovpn), several at once. If the provider ships certificates and keys as separate files (e.g. CyberGhost: ca.crt, client.crt, client.key), just select them too. If they need a login, the preview asks for user name and password.',cnF_ipsec:'[IKEv2] profiles (.conf, .ikev2) – just choose the provider\'s certificate (.crt, .cer, .der, .pem) with them.',cnF_amneziawg:'AmneziaWG files (.conf), e.g. from the Amnezia app (Share → AmneziaWG format) or your own AmneziaWG server.',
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
Object.assign(I18N.de,{pskGen:'Preshared Key erzeugen',pskGenHint:'Nur für deinen eigenen WireGuard-Server: Derselbe Schlüssel muss auch dort stehen. Bei einem Anbieter nimm den aus seiner Datei. Der Schlüssel entsteht im Browser aus 256 Bit des sicheren Zufallsgenerators und schützt zusätzlich gegen Quantenrechner.',pskGenPeer:'Füge zuerst die Konfiguration mit genau einem [Peer]-Abschnitt ein.',pskGenHas:'Die Konfiguration enthält schon einen Preshared Key. Entferne die Zeile, wenn du einen neuen willst.',pskGenDone:'Eingefügt. Trage diese Zeile auch auf dem Server beim [Peer] dieser Box ein, sonst kommt keine Verbindung zustande:'});
Object.assign(I18N.en,{pskGen:'Generate preshared key',pskGenHint:'Only for your own WireGuard server: the same key must be set there too. With a provider, use the one in its file. The key is made in the browser from 256 bits of the secure random generator and adds protection against quantum computers.',pskGenPeer:'First paste the configuration with exactly one [Peer] section.',pskGenHas:'The configuration already has a preshared key. Remove that line if you want a new one.',pskGenDone:'Inserted. Add this line on the server too, in the [Peer] section of this box, otherwise no connection comes up:'});
// newPSK: a WireGuard preshared key, 32 bytes of the browser's CSPRNG as base64
function newPSK(){return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))}
// cnPSK puts a new preshared key into the [Peer] section of the pasted conf
// and shows the line for the server; a key that is there is never replaced.
function cnPSK(){const ta=document.getElementById('nu-conf'),out=document.getElementById('nu-pskout');out.innerHTML='';msg('nu-pskmsg','',true);
  if(/^[ \t]*PresharedKey[ \t]*=[ \t]*[^\s#;]/im.test(ta.value)){msg('nu-pskmsg',t('pskGenHas'));return}
  const l=ta.value.split(/\r?\n/).filter(x=>!/^\s*PresharedKey\s*=/i.test(x)),peers=l.map((x,i)=>/^\s*\[peer\]/i.test(x)?i:-1).filter(i=>i>=0);
  if(peers.length!==1){msg('nu-pskmsg',t('pskGenPeer'));return}
  const line='PresharedKey = '+newPSK();l.splice(peers[0]+1,0,line);ta.value=l.join('\n');
  out.innerHTML='<p class="small">'+t('pskGenDone')+'</p><div class="cfgbox"><textarea class="conf short ctl" id="nu-pskline" rows="1" readonly spellcheck="false">'+esc(line)+'</textarea><div class="form-actions start"><button type="button" class="btn-sm btn-ghost" onclick="mgCopy(this)">'+t('mgCopy')+'</button></div></div>'}
Object.assign(I18N.de,{ovCerts:'Zertifikate und Schlüssel',ovCertsHint:'Separate Dateien des Anbieters, alle auf einmal wählen: ca.crt, client.crt, client.key, ggf. ta.key. MPVPN erkennt sie und setzt sie ins Profil.',ovCertsEdit:'Neue Dateien ersetzen beim Speichern die Zertifikate und Schlüssel im Profil. Ohne Auswahl bleibt alles, wie es ist.',ovCertsAdd:'Fehlende Dateien hinzufügen',ovCertsUsed:'übernommen',ovCertsNeedProfile:'Jetzt noch die .ovpn-Datei auswählen.'});
Object.assign(I18N.en,{ovCerts:'Certificates and keys',ovCertsHint:'The provider\'s separate files, select them all at once: ca.crt, client.crt, client.key, ta.key if there is one. MPVPN recognises them and puts them into the profile.',ovCertsEdit:'New files replace the certificates and keys in the profile when you save. Without a selection everything stays as it is.',ovCertsAdd:'Add the missing files',ovCertsUsed:'included',ovCertsNeedProfile:'Now select the .ovpn file as well.'});
ERR_DE.push([/^needs the files (.*)$/,'Es fehlen noch: $1']);
ERR_DE.push([/^needs user name and password$/,'Benutzername und Passwort fehlen noch.']);
ERR_DE.push([/^(?:OpenVPN profile: )?line \d+: (\S+) needs the file (.+?): add it, or .*$/,'Das Profil braucht noch die Datei $2 ($1) – füge sie unter „Zertifikate und Schlüssel“ hinzu.']);
ERR_DE.push([/^(.*): neither a certificate nor a key \(PEM or DER\)$/,'$1: weder Zertifikat noch Schlüssel (PEM oder DER).']);
ERR_DE.push([/^(.*): the private key is protected with a passphrase.*$/,'$1: Der private Schlüssel ist mit einer Passphrase geschützt – bitte zuerst entfernen (openssl pkey -in … -out …).']);
ERR_DE.push([/^(.*): the profile uses neither tls-auth nor tls-crypt$/,'$1: Das Profil verwendet weder tls-auth noch tls-crypt.']);
ERR_DE.push([/^two files fit (\S+): (.*) and (.*) – choose only one$/,'Zwei Dateien passen zu $1: $2 und $3 – bitte nur eine auswählen.']);
ERR_DE.push([/^client certificate and private key do not belong together$/,'Client-Zertifikat und privater Schlüssel gehören nicht zusammen.']);
ERR_DE.push([/^certificate files are for OpenVPN profiles only$/,'Zertifikatsdateien gehen nur bei OpenVPN-Profilen.']);
ERR_DE.push([/^(.*): empty or unreadable file$/,'$1: Datei ist leer oder nicht lesbar.']);
ERR_DE.push([/^(.*): line (\d+): damaged BEGIN\/END line.*$/,'$1, Zeile $2: Die BEGIN/END-Zeile ist beschädigt (je fünf Bindestriche davor und dahinter).']);
ERR_DE.push([/^(.*): line (\d+): BEGIN (.*) has no matching END line.*$/,'$1, Zeile $2: Zu „BEGIN $3“ fehlt die passende END-Zeile – die Datei ist unvollständig.']);
ERR_DE.push([/^(.*): line (\d+): END (.*) without a BEGIN line$/,'$1, Zeile $2: „END $3“ ohne BEGIN-Zeile davor.']);
ERR_DE.push([/^(.*): line (\d+): invalid character '(.*)' in the (.*) block$/,'$1, Zeile $2: ungültiges Zeichen „$3“ im Block $4.']);
ERR_DE.push([/^(.*): the (.*) block starting at line (\d+) is incomplete or damaged$/,'$1: Der Block $2 ab Zeile $3 ist unvollständig oder beschädigt.']);
ERR_DE.push([/^(.*): the certificate is damaged \(.*\)$/,'$1: Das Zertifikat ist beschädigt.']);
ERR_DE.push([/^(.*): the private key is damaged.*$/,'$1: Der private Schlüssel ist beschädigt oder hat einen nicht unterstützten Typ.']);
ERR_DE.push([/^(.*): contains no private key$/,'$1: enthält keinen privaten Schlüssel.']);
ERR_DE.push([/^(.*): contains no certificate$/,'$1: enthält kein Zertifikat.']);
ERR_DE.push([/^(.*): contains no OpenVPN static key$/,'$1: enthält keinen OpenVPN-Schlüssel (Static key V1).']);
ERR_DE.push([/^(.*): contains no tls-crypt-v2 client key$/,'$1: enthält keinen tls-crypt-v2-Schlüssel.']);
ERR_DE.push([/^(.*): the block is empty$/,'$1: Der Block ist leer.']);
ERR_DE.push([/^(.*): the certificate expired on (\d+)-(\d+)-(\d+)$/,'$1: Das Zertifikat ist am $4.$3.$2 abgelaufen.']);
ERR_DE.push([/^(.*): the certificate is not valid before (\d+)-(\d+)-(\d+)$/,'$1: Das Zertifikat gilt erst ab $4.$3.$2.']);
ERR_DE.push([/^(.*): one of several certificates is unreadable.*$/,'$1: Eines von mehreren Zertifikaten ist nicht lesbar und wird übersprungen.']);
function certWarn(ws){return (ws||[]).map(w=>' ⚠ '+trErr(w)).join('')}
// certificate and key files of OpenVPN profiles, sent as base64
const OV_ACCEPT='.crt,.cert,.cer,.der,.pem,.key';
function isOvpnFile(n){return /\.(crt|cert|cer|der|pem|key|p12|pfx)$/i.test(n||'')}
async function certFiles(list){return Promise.all(Array.from(list||[]).map(async f=>({name:f.name,data:await fileB64(f)})))}
async function certInput(id){const e=document.getElementById(id);return certFiles(e&&e.files)}
const CN_TYPES=['wireguard','openvpn','ipsec','amneziawg','socks5','tailscale','client'];
const CN_ACCEPT={wireguard:'.conf,text/plain',openvpn:'.ovpn,.conf,'+OV_ACCEPT+',text/plain',ipsec:'.conf,.ikev2,.txt,.crt,.cer,.der,.pem,text/plain',amneziawg:'.conf,text/plain',socks5:'.conf,.txt,text/plain',tailscale:'.conf,.txt,text/plain',client:'.conf,.txt,text/plain'};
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
  if(wg)h+='<div class="full"><div class="inline-add" style="margin-top:0"><button type="button" class="btn-sm btn-ghost" id="nu-psk" onclick="cnPSK()">'+t('pskGen')+'</button> <span id="nu-pskmsg" role="status"></span></div><p class="hint small" style="margin-top:.5rem">'+t('pskGenHint')+'</p><div id="nu-pskout"></div></div>';
  if(wg)h+='<details class="nu-manual full cn-tr"><summary>'+t('cnTr')+' <span class="muted">('+t('optional')+')</span>'+'</summary><p class="hint">'+t('cnTrHint')+'</p><div class="form-grid three">'+
    '<label class="full"><span>Shadowsocks</span><input id="tr-ss" placeholder="ss://chacha20-ietf-poly1305:passwort@203.0.113.7:8388" autocomplete="off" spellcheck="false"></label>'+
    '<label class="full"><span>SOCKS5</span><input id="tr-socks" placeholder="socks5://benutzer:passwort@198.51.100.2:1080" autocomplete="off" spellcheck="false"></label>'+
    '<label><span>'+t('cnTrOrder')+'</span><input id="tr-order" placeholder="udp, shadowsocks, socks5" autocomplete="off" spellcheck="false"></label>'+
    '<label><span>'+t('cnTrSwitch')+'</span><input id="tr-switch" placeholder="15s" autocomplete="off" spellcheck="false"></label></div></details>';
  if(!wg)h+='<label><span>'+t('impUser')+' <span class="muted">('+t('optional')+')</span></span><input id="nu-user" autocomplete="off" spellcheck="false" title="'+esc(t('cnUserHint'))+'"></label><label><span>'+t('impPass')+' <span class="muted">('+t('optional')+')</span></span><input id="nu-pass" type="password" autocomplete="new-password"></label>';
  if(!wg)h+='<label class="full"><span>'+t('ovCerts')+' <span class="muted">('+t('optional')+')</span></span><input id="nu-certs" type="file" multiple accept="'+OV_ACCEPT+'"><span class="hint small">'+t('ovCertsHint')+'</span></label>';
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
// Provider client uplink: fields, conf in the [Client] format; MPVPN installs
// the client itself (/api/clients/packages) before it adds the uplink.
const FC_PROTO={adguard:['auto','http2','quic'],nordvpn:['nordwhisper','nordlynx','openvpn_udp','openvpn_tcp'],surfshark:['dausos']};
let FC_PKG={};
function cnClient(){let h='<p class="hint">'+t('cnFcHint')+'</p><div class="form-grid three">';
  h+='<label>'+t('upName')+'<input id="nu-name" placeholder="adguard-de" autocomplete="off" spellcheck="false"></label>';
  h+='<label>'+t('wprompt')+'<input id="nu-w" type="number" min="1" max="100" value="100"></label>';
  h+='<label><span>'+t('cnFcPreset')+'</span><select id="fc-preset" onchange="cnFcProto()"><option value="adguard">AdGuard VPN</option><option value="nordvpn">NordVPN</option><option value="surfshark">Surfshark (Dausos)</option></select></label>';
  h+='<p id="fc-pkg" class="small full" aria-live="polite"></p>';
  h+='<label><span id="fc-loc-t">'+t('cnFcLoc')+'</span><input id="fc-loc" placeholder="de · Frankfurt" autocomplete="off" spellcheck="false"></label>';
  h+='<label><span>'+t('cnFcProto')+'</span><select id="fc-proto"></select></label>';
  h+='<label id="fc-token-l"><span>'+t('cnFcToken')+'</span><input id="fc-token" type="password" autocomplete="new-password" spellcheck="false"></label>';
  h+='<label id="fc-user-l"><span>'+t('cnFcUser')+'</span><input id="fc-user" autocomplete="off" spellcheck="false"></label>';
  h+='<label id="fc-pass-l"><span>'+t('cnFcPass')+'</span><input id="fc-pass" type="password" autocomplete="new-password" spellcheck="false"></label>';
  h+='<p id="fc-help" class="small muted full"></p>';
  h+='<label class="full"><span>'+t('cnFcBin')+' <span class="muted">('+t('optional')+')</span></span><input id="fc-bin" placeholder="'+t('cnFcDefault')+': /etc/mpvpn/fremd/bin/…" autocomplete="off" spellcheck="false"></label>';
  h+='</div><div class="form-actions"><span id="nu-err" class="err" role="alert"></span><button class="btn" id="fc-add" onclick="addClient()">'+t('cnAdd')+'</button></div>';
  setTimeout(()=>{cnFcProto();fcPkgLoad()},0);return h}
function cnFcProto(){const p=(document.getElementById('fc-preset')||{}).value||'adguard',s=document.getElementById('fc-proto');if(!s)return;
  s.innerHTML=FC_PROTO[p].map(x=>'<option value="'+x+'">'+x+'</option>').join('');
  const show=(id,on)=>{const e=document.getElementById(id);if(e)e.style.display=on?'':'none'};
  show('fc-token-l',p==='nordvpn');show('fc-user-l',p==='surfshark');show('fc-pass-l',p==='surfshark');
  const lt=document.getElementById('fc-loc-t');if(lt)lt.innerHTML=p==='surfshark'?t('cnFcLocSS'):t('cnFcLoc')+' <span class="muted">('+t('optional')+')</span>';
  const li=document.getElementById('fc-loc');if(li)li.placeholder=p==='surfshark'?'de-fra':'de · Frankfurt';
  const hp=document.getElementById('fc-help');if(hp)hp.textContent=p==='nordvpn'?t('cnFcTokenHelp'):p==='surfshark'?t('cnFcSSHelp'):'';
  fcPkgShow()}
async function fcPkgLoad(){const r=await api('/api/clients/packages');if(Array.isArray(r)){FC_PKG={};for(const p of r)FC_PKG[p.preset]=p}fcPkgShow();
  if(Object.values(FC_PKG).some(p=>p.busy)&&document.getElementById('fc-pkg'))setTimeout(fcPkgLoad,1500)}
function fcPkgText(p){if(!p)return '';const n=esc(p.name+' '+p.version);
  if(p.busy)return n+': '+t('fcInstalling')+' ('+esc(t('fcStep_'+p.step)||p.step)+') …';
  if(p.error)return '<span class="err">'+t('fcInstallFail')+' '+esc(p.error)+'</span> <button class="btn btn-sm" onclick="fcInstall()">'+t('fcInstall')+'</button>';
  if(p.installed)return esc(p.name)+' '+esc(p.installed==='unknown'?t('fcByHand'):p.installed)+': <span class="badge ok">'+t('fcInstalled')+'</span>';
  if(!p.supported)return n+': <span class="badge warn">'+t('fcUnsupported')+'</span>';
  return n+': '+t('fcNotInstalled')+' <button class="btn btn-sm" onclick="fcInstall()">'+t('fcInstall')+'</button>'}
function fcPkgShow(){const e=document.getElementById('fc-pkg');if(!e)return;const p=(document.getElementById('fc-preset')||{}).value||'adguard';e.innerHTML=t('fcPkg')+': '+fcPkgText(FC_PKG[p])}
async function fcInstall(){const p=(document.getElementById('fc-preset')||{}).value||'adguard';const r=await send('POST','/api/clients/packages',{preset:p});
  if(!r.ok){msg('nu-err',r.error);return false}FC_PKG[p]=r.data||FC_PKG[p];fcPkgShow();setTimeout(fcPkgLoad,1000);return true}
// waits until the client of preset p is installed (true) or failed (false)
async function fcWaitInstalled(p){for(let i=0;i<900;i++){await new Promise(r=>setTimeout(r,1500));await fcPkgLoad();const s=FC_PKG[p];if(!s)return false;if(s.installed&&!s.busy)return true;if(s.error&&!s.busy)return false}return false}
async function addClient(){const g=id=>{const e=document.getElementById(id);return e?e.value.trim():''};const name=g('nu-name'),preset=g('fc-preset');
  if(!name||!preset){msg('nu-err',t('upMissing'));return}
  if(preset==='surfshark'&&(!g('fc-loc')||!g('fc-user')||!document.getElementById('fc-pass').value)){msg('nu-err',t('upMissing'));return}
  let conf='[Client]\nPreset = '+preset+'\n';if(g('fc-loc'))conf+='Location = '+g('fc-loc')+'\n';if(g('fc-proto'))conf+='Protocol = '+g('fc-proto')+'\n';
  if(preset==='nordvpn'&&g('fc-token'))conf+='Token = '+g('fc-token')+'\n';
  if(preset==='surfshark')conf+='Username = '+g('fc-user')+'\nPassword = '+document.getElementById('fc-pass').value+'\n';
  if(g('fc-bin'))conf+='Binary = '+g('fc-bin')+'\n';
  const pk=FC_PKG[preset],btn=document.getElementById('fc-add');
  if(!g('fc-bin')&&pk&&pk.supported&&!pk.installed){
    if(btn)btn.disabled=true;msg('nu-err','');const hint=document.getElementById('fc-pkg');
    if(!pk.busy&&!(await fcInstall())){if(btn)btn.disabled=false;return}
    if(hint)hint.insertAdjacentHTML('beforeend',' · '+esc(t('fcWaitInstall')));
    const ok=await fcWaitInstalled(preset);if(btn)btn.disabled=false;
    if(!ok){msg('nu-err',t('fcInstallFail')+' '+((FC_PKG[preset]||{}).error||''));return}}
  const r=await send('POST','/api/uplinks',{name,conf,weight:parseInt(g('nu-w'))||100,enabled:true,mtu:0,type:'client'});
  if(!r.ok){msg('nu-err',r.error);return}cnDone(t('cnCreated')+' '+name)}
// Dashboard: log in to a provider client (link for the browser)
async function fcLogin(name){const r=await send('POST','/api/clients/login',{uplink:name});const e=document.getElementById('fcl-'+name);
  if(!r.ok){if(e)e.innerHTML='<span class="err">'+esc(r.error)+'</span>';return}FC_LOGIN[name]=r.data;if(e)e.innerHTML=fcLoginHTML(name,r.data)}
const FC_LOGIN={};
function fcLoginHTML(name,l){if(!l||!l.state)return '';
  if(l.state==='waiting'&&l.url&&/^https:\/\//.test(l.url))return t('fcLoginOpen')+' <a href="'+esc(l.url)+'" target="_blank" rel="noopener noreferrer">'+esc(l.url)+'</a><br><span class="muted">'+t('fcLoginWait')+'</span>';
  if(l.state==='starting')return t('fcLoginWait');
  if(l.state==='done')return '<span class="badge ok">'+t('fcLoginDone')+'</span>';
  if(l.state==='failed')return '<span class="err">'+t('fcLoginFail')+' '+esc(l.error||'')+'</span> <button class="btn btn-sm" onclick="fcLogin(\''+esc(name)+'\')">'+t('fcLogin')+'</button>';
  return ''}
// statH: a stat row whose value is HTML (stat escapes its value)
function statH(k,html){return '<div class="stat"><span>'+k+'</span><span>'+html+'</span></div>'}
function fcCard(u,dts){const fc=dts.client||{};let h=stat(t('cnFcPreset'),dts.preset+(dts.protocol?' · '+dts.protocol:'')+(dts.location?' · '+dts.location:''))+statH(t('fcRunning'),fc.running?(fc.connected?esc(t('fcConnected')):'<span class="badge warn">'+esc(t('fcNotConnected'))+'</span>'):'<span class="badge warn">'+esc(t('fcStopped'))+'</span>');
  const ex=dts.exit;if(ex&&ex.ip)h+=stat(t('fcExit'),ex.ip+(ex.city||ex.country?' · '+[ex.city,ex.country].filter(Boolean).join(', '):''));
  if(fc.error&&!u.healthy)h+='<p class="err small">'+esc(fc.error)+'</p>';
  const l=fc.login||FC_LOGIN[u.name];
  if(fc.can_login&&(l&&l.state&&l.state!=='done'||fc.needs_login||!u.healthy)){h+='<p class="small" id="fcl-'+esc(u.name)+'">';
    h+=(l&&l.state&&l.state!=='done')?fcLoginHTML(u.name,l):(fc.needs_login?t('fcLoginNeeded')+' ':'')+'<button class="btn btn-sm" onclick="fcLogin(\''+esc(u.name)+'\')">'+t('fcLogin')+'</button>';h+='</p>'}
  return h}
// OpenVPN: put user name and password into the profile (inline <auth-user-pass>)
function ovpnCreds(conf,user,pass){if(!user)return conf;const lines=conf.replace(/\r\n/g,'\n').split('\n').map(l=>/^\s*auth-user-pass\b/i.test(l)?'auth-user-pass':l);
  return lines.join('\n').replace(/\n+$/,'')+'\n<auth-user-pass>\n'+user+'\n'+pass+'\n</auth-user-pass>\n'}
// after creating: to Uplinks, where the new ones are listed
function cnDone(text){FLASH=text;impClear();showTab('uplinks')}
`
