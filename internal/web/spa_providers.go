package web

// Anbieter-Assistent (provider assistant) page: log in at a provider, pick
// country, city and servers, create uplinks; PIA renewal; Proton via its
// own WireGuard configurations. docs/anbieter-assistent.md.

const provCSS = `
.pv-acc>summary{display:flex;flex-wrap:wrap;align-items:center;gap:.35rem .5rem}.pv-acc>summary::before{width:1.1em}.pv-name{font-size:1.02rem}
.pv-sub{flex-basis:100%;font-weight:400;color:var(--muted);font-size:.83rem;padding-left:1.4rem}
.pv-acc .sg-body>.card{background:var(--bg)}
.pv-sec{margin:.6rem 0;background:var(--bg)}.pv-sec>summary .pv-name{font-size:.95rem}.pv-sec .sg-body>.card{background:var(--card)}
.pv-tabs{display:flex;flex-wrap:wrap;gap:.4rem;margin:.2rem 0 1rem}
.pv-tabs button{padding:.45rem .9rem;border-radius:999px;border:1px solid var(--border);background:var(--card);color:var(--text);cursor:pointer;font-size:.9rem}
.pv-tabs button.on{border-color:var(--accent);background:#0c2d3d;color:var(--accent)}
.pv-tabs .dot{display:inline-block;width:.5rem;height:.5rem;border-radius:50%;background:var(--green);margin-left:.4rem;vertical-align:middle}
.form-grid.pv-grid{max-width:none;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:.9rem 1.1rem;align-items:end}
.pv-load{display:inline-block;width:70px;height:.45rem;border-radius:999px;background:var(--border);vertical-align:middle;margin-right:.4rem;overflow:hidden}
.pv-load i{display:block;height:100%;background:var(--green)}
.pv-load.mid i{background:#f59e0b}.pv-load.hi i{background:var(--red)}
.pv-steps{margin:.4rem 0 .8rem 1.2rem}.pv-steps li{margin:.3rem 0}
.pv-res li{margin:.2rem 0}
.pv-chal img{display:block;margin:.35rem 0;max-width:100%;background:#fff;border-radius:6px}
.pv-wide{grid-column:1/-1}.pv-file{display:block;margin-top:.35rem;font-size:.85rem;color:var(--muted)}.pv-wide textarea{width:100%;font-family:var(--mono,monospace);font-size:.8rem}
.pv-num{width:4.5rem;padding:.3rem .5rem;border:1px solid var(--border);border-radius:6px;background:var(--bg);color:var(--text)}
td.nowrap{white-space:nowrap}
`

const provJS = `
Object.assign(I18N.de,{ mvEntry:'Multihop-Eingang',mvEntryNone:'– direkt zum Server –',mvEntryT:'Der Tunnel geht zu einem Mullvad-Server dieses Orts hinein und kommt am gewählten Server heraus (Mullvad-Multihop über den Multihop-Port, derselbe Schlüssel).',
 mvSocks:'SOCKS5-Ausgänge (Multihop ohne zweiten Schlüssel)',mvSocksHint:'Jeder Mullvad-Server betreibt einen SOCKS5-Proxy, erreichbar nur durch einen Mullvad-Tunnel. Ein SOCKS5-Uplink geht durch deinen Mullvad-Uplink zum Proxy des gewählten Servers – die Verbindungen kommen dort heraus. Kein weiteres Gerät im Konto. UDP läuft über UDP ASSOCIATE oder, wenn der Proxy das nicht kann, durch den Tunnel.',
 mvVia:'Durch Mullvad-Uplink',mvNoVia:'erst einen Mullvad-Uplink anlegen',mvRelay:'Server',mvSocksCreate:'SOCKS5-Uplinks anlegen', pvReady:'eingerichtet',pvF_wireguard:'WireGuard',pvF_openvpn:'OpenVPN',pvF_ipsec:'IPsec/IKEv2',
 pvSec_surfshark_wireguard:'Privatschlüssel aus „Manuelle Einrichtung“ → schnell, Standard',pvSec_surfshark_openvpn:'Dienst-Zugangsdaten → UDP oder TCP (TCP 443 kommt durch fast jede Firewall)',pvSec_surfshark_ipsec:'Dienst-Zugangsdaten, optional Zertifikat → IKEv2 mit EAP-MSCHAPv2',
 pvSecHelp_surfshark_wireguard:'my.surfshark.com → VPN → Manuelle Einrichtung → Router → WireGuard → „Ich habe kein Schlüsselpaar“ → Schlüsselpaar erzeugen, Namen vergeben, den <b>privaten</b> Schlüssel hier einfügen. Surfshark kennt den öffentlichen Schlüssel; ein Schlüssel gilt für alle Surfshark-WireGuard-Uplinks.',
 pvSecHelp_surfshark_openvpn:'my.surfshark.com → VPN → Manuelle Einrichtung → Router → OpenVPN → Reiter „Zugangsdaten“: Benutzername und Passwort (nicht E-Mail/Konto-Passwort). Dieselben Zugangsdaten gelten auch für IPsec/IKEv2. Die OpenVPN-Profile holt MPVPN selbst.',
 pvSecHelp_surfshark_ipsec:'Dieselben Dienst-Zugangsdaten wie bei OpenVPN (Manuelle Einrichtung → Zugangsdaten). Optional das Zertifikat: Manuelle Einrichtung → IKEv2 → Standorte → „IKEv2-Zertifikat“ (surfshark_ikev2.crt) als Datei laden oder den Text einfügen; leer = System-Zertifikate.',pvTab:'Anbieter',pvTitle:'Anbieter-Assistent',pvHint:'Melde dich bei deinem VPN-Anbieter an, wähle Land, Stadt und Server – MPVPN legt die WireGuard-Uplinks selbst an. Zugangsdaten liegen verschlüsselt in der Admin-Datenbank; die Anfragen an den Anbieter laufen durch die Tunnel (ohne Tunnel direkt über den WAN-Anschluss).',
 pvOTP:'Zwei-Faktor-Code',pvOTPAsk:'Das Konto hat Zwei-Faktor-Anmeldung: aktuellen Code eingeben und noch einmal speichern.',pvOTPBad:'Der Code stimmt nicht (mehr) – bitte den aktuellen eingeben.',pvCaptcha:'Zeichen aus dem Bild',pvCaptchaAsk:'Der Anbieter verlangt ein Captcha: Zeichen eingeben und noch einmal speichern.',pvCaptchaBad:'Das Captcha war falsch – bitte das neue eingeben.',
 pvLogin:'Zugang',pvSaved:'gespeichert',pvChange:'Ändern',pvRemove:'Zugang entfernen',pvRemoveQ:'Zugang entfernen? Die Uplinks bleiben, werden aber nicht mehr erneuert.',pvCheck:'Prüfen und speichern',pvChecking:'prüfe …',pvOK:'Zugang geprüft und gespeichert.',
 pv_token:'Access-Token',pv_api_key:'API-Schlüssel',pv_device:'Gerät (optional)',pv_username:'Benutzername',pv_password:'Passwort',
 pvHelp_nordvpn:'Access-Token: Nord Account → NordVPN → „NordVPN manuell einrichten“ → „Neuen Token generieren“ (Laufzeit wählbar). Damit holt MPVPN den NordLynx-Schlüssel (WireGuard). Die Schlüssel laufen nicht ab.',
 pvHelp_pia:'Benutzername (p…) und Passwort deines PIA-Kontos. PIA vergibt ein Token (24 h) und meldet den WireGuard-Schlüssel am Server an; diese Anmeldung erneuert MPVPN regelmäßig und sofort, wenn ein Uplink ausfällt.',
 pvServers:'Server wählen',pvCountry:'Land',pvCity:'Stadt / Region',pvAll:'alle',pvLoad:'Auslastung',pvCount:'Anzahl (beste zuerst, wenn keiner angehakt)',pvRefresh:'Erneuern alle (Stunden, 0 = nie)',pvRefShort:'Erneuern (h)',pvCreate:'Uplinks anlegen',pvCreating:'lege an …',pvCreated:'angelegt',pvNeedLogin:'Zuerst den Zugang speichern.',pvLoading:'lade …',pvNoServers:'Keine Server.',
 pvManaged:'Uplinks dieses Anbieters',pvNone:'Noch keine.',pvState:'Zustand',pvRenewed:'erneuert',pvRenew:'Jetzt erneuern',pvForget:'nicht mehr verwalten',pvForgetQ:'Diesen Uplink nicht mehr verwalten? Er bleibt bestehen, wird aber nicht mehr erneuert.',pvNever:'nie',pvRenewOK:'Erneuert.',pvChanged:'Profil geändert und angewendet.',pvUnchanged:'Profil unverändert.',
 pvProtonTitle:'Proton VPN',pvProtonWhy:'Proton lässt nur die eigenen Proton-Apps an die Server-API. MPVPN gibt sich nicht als Proton-App aus; dafür bietet Proton selbst WireGuard-Konfigurationen für Router an, die MPVPN direkt übernimmt:',
 pvProton1:'account.proton.me/vpn/WireGuard öffnen und anmelden.',pvProton2:'Gerätename (z. B. „MPVPN“), Plattform „Router“, Optionen (NetShield, VPN Accelerator, Moderate NAT) wählen.',pvProton3:'Land oder Server wählen und „Erstellen“ – die .conf herunterladen. Für mehrere Uplinks mehrere Server.',pvProton4:'Die Dateien hier ablegen. Die Schlüssel gelten so lange, wie du es bei Proton gewählt hast.',
 pvFiles:'.conf-Dateien von Proton',pvImport:'Importieren',pvImported:'Uplinks importiert:',pvIdeas:'Weitere Anbieter',pvNoLogin:'kein Zugang',pvImportOnly:'Import',pvSub_nordvpn:'Access-Token → WireGuard (NordLynx) oder OpenVPN UDP/TCP, Land, Stadt und Server nach Auslastung',pvSub_pia:'Benutzername und Passwort, Regionen, automatische Erneuerung der Schlüssel',pvSub_proton:'WireGuard-Konfigurationen aus dem Proton-Konto übernehmen',
 pv_account:'Kontonummer',pv_private_key:'WireGuard-Privatschlüssel',pv_ikev2_ca:'IKEv2-Zertifikat (optional)',pvCertFile:'oder Datei laden (.crt, .cer, .der, .pem):',pvKeep:'gespeichert – leer lassen behält ihn',pvOptional:'optional',pvProto:'Protokoll',pvParts:'Gespeichert:',
 pvP_wireguard:'WireGuard',pvP_openvpn_udp:'OpenVPN UDP',pvP_openvpn_tcp:'OpenVPN TCP',pvP_ipsec:'IPsec/IKEv2',
 pvHelp_mullvad:'Die 16-stellige Mullvad-Kontonummer. MPVPN meldet dafür einen WireGuard-Schlüssel an (ein Gerät von maximal fünf) und nutzt ihn für alle Mullvad-Uplinks. Die Schlüssel laufen nicht ab; Post-Quanten-Schutz (pq_auto) greift automatisch.',
 pvHelp_ivpn:'Die IVPN-Konto-ID (i-XXXX-XXXX-XXXX). MPVPN meldet sich wie die IVPN-App an und hinterlegt einen WireGuard-Schlüssel (ein Gerät) für alle IVPN-Uplinks, mit Post-Quantum-Zusatzschlüssel (ML-KEM-1024). „Erneuern“ tauscht den Schlüssel für alle IVPN-Uplinks auf einmal, sie verbinden sich dabei kurz neu. Zugänge aus älteren Versionen: einmal neu speichern, das belegt ein weiteres Gerät – das alte danach im IVPN-Konto entfernen. Mit Zwei-Faktor-Anmeldung fragt MPVPN beim Speichern einmal nach dem Code.',
 pvHelp_airvpn:'API-Schlüssel: AirVPN Client Area → API → Zugriff aktivieren und den Schlüssel kopieren. Gerät: der Name eines Geräts aus Client Area → Geräte (leer = „Default“); jedes Gerät hat einen eigenen WireGuard-Schlüssel. Für mehrere AirVPN-Uplinks gleichzeitig am besten je Uplink ein eigenes Gerät anlegen. OpenVPN braucht kein Passwort (Zertifikat im Profil). Die Schlüssel laufen nicht ab.',pvHelp_azirevpn:'Benutzername und Passwort deines AzireVPN-Kontos. MPVPN holt ein Token, meldet einen WireGuard-Schlüssel an (ein Gerät) und nutzt ihn für alle AzireVPN-Standorte.',
 pvHelp_surfshark:'Surfshark gibt Kontodaten nur über die Seite „Manuelle Einrichtung“ heraus (keine API für Drittprogramme). Richte ein, was du brauchst – jeder Abschnitt für sich; Server-Liste, Auslastung und OpenVPN-Profile holt MPVPN selbst.',
 pvDeclined_mullvad:'Mullvad ist im Anbieter-Assistenten ausgeschaltet (Einstellung mullvad_api, unter Einstellungen → Routing). Bestehende Mullvad-Uplinks laufen weiter; neue WireGuard-Konfigurationen erzeugst du dann bei Mullvad selbst und importierst sie unter Verbindung.',pvSub_mullvad:'Kontonummer → ein WireGuard-Schlüssel für alle Server, Land und Stadt',pvSub_ivpn:'Konto-ID → WireGuard, Server nach Auslastung',pvSub_airvpn:'API-Schlüssel → WireGuard, OpenVPN UDP/TCP, Server nach Auslastung',pvSub_azirevpn:'Benutzername und Passwort → WireGuard, ein Server je Standort',pvSub_surfshark:'WireGuard-Schlüssel und/oder Dienst-Zugangsdaten → WireGuard, OpenVPN UDP/TCP, IPsec/IKEv2',
 pvImpFiles:'Dateien',pvImpUser:'Benutzername (OpenVPN)',pvImpPass:'Passwort (OpenVPN)',
 pvWhy_windscribe:'Windscribe hat keine öffentliche API für Konfigurationen; der Konfigurationsgenerator im Konto erzeugt WireGuard- und OpenVPN-Dateien, die MPVPN übernimmt:',
 pvSteps_windscribe:['windscribe.com → Mein Konto → Konfigurationsgeneratoren öffnen (Pro-Konto).','WireGuard: Standort und Port wählen, „Schlüssel erzeugen“, Datei herunterladen. OpenVPN: Standort und Protokoll wählen, .ovpn herunterladen und unter „Zugangsdaten erhalten“ Benutzername und Passwort holen.','Die Dateien hier ablegen (bei OpenVPN die Zugangsdaten dazu).'],
 pvSub_windscribe:'Dateien aus dem Konfigurationsgenerator übernehmen (WireGuard, OpenVPN)',
 pvWhy_expressvpn:'ExpressVPN hat keine API und für Router nur OpenVPN (Lightway gibt es nur in der App). Die Dateien und Zugangsdaten stehen im Konto:',
 pvSteps_expressvpn:['expressvpn.com → Konto → Einrichtung auf weiteren Geräten → „Manuelle Konfiguration“ → OpenVPN.','Benutzername und Passwort (nicht die Anmeldedaten des Kontos) kopieren und die .ovpn-Dateien der gewünschten Standorte herunterladen.','Hier ablegen, Zugangsdaten eintragen.'],
 pvSub_expressvpn:'OpenVPN-Dateien und Zugangsdaten aus dem Konto übernehmen',
 pvWhy_purevpn:'PureVPN hat keine öffentliche API. WireGuard-Dateien gibt es im Mitgliederbereich (je Server erzeugt, mit begrenzter Laufzeit), OpenVPN-Dateien mit den VPN-Zugangsdaten:',
 pvSteps_purevpn:['my.purevpn.com → Abonnements → Manuelle Konfiguration: VPN-Benutzername und -Passwort ablesen.','WireGuard: Gerät/Router, Server und Protokoll WireGuard wählen, Datei erzeugen und herunterladen (Laufzeit beachten). OpenVPN: die .ovpn-Dateien der Server herunterladen.','Hier ablegen (bei OpenVPN die Zugangsdaten dazu).'],
 pvSub_purevpn:'WireGuard- oder OpenVPN-Dateien aus dem Mitgliederbereich übernehmen'});
Object.assign(I18N.en,{ mvEntry:'Multihop entry',mvEntryNone:'– straight to the server –',mvEntryT:'The tunnel enters at a Mullvad server of this place and exits at the chosen server (Mullvad multihop via the multihop port, the same key).',
 mvSocks:'SOCKS5 exits (multihop without a second key)',mvSocksHint:'Every Mullvad server runs a SOCKS5 proxy, reachable only through a Mullvad tunnel. A SOCKS5 uplink goes through your Mullvad uplink to the proxy of the chosen server – connections exit there. No additional device in the account. UDP uses UDP ASSOCIATE or, if the proxy cannot, the tunnel.',
 mvVia:'Through Mullvad uplink',mvNoVia:'add a Mullvad uplink first',mvRelay:'Server',mvSocksCreate:'Add SOCKS5 uplinks', pvReady:'set up',pvF_wireguard:'WireGuard',pvF_openvpn:'OpenVPN',pvF_ipsec:'IPsec/IKEv2',
 pvSec_surfshark_wireguard:'Private key from “Manual setup” → fast, the default',pvSec_surfshark_openvpn:'Service credentials → UDP or TCP (TCP 443 gets through almost any firewall)',pvSec_surfshark_ipsec:'Service credentials, optional certificate → IKEv2 with EAP-MSCHAPv2',
 pvSecHelp_surfshark_wireguard:'my.surfshark.com → VPN → Manual setup → Router → WireGuard → “I don’t have a key pair” → generate a key pair, name it, paste the <b>private</b> key here. Surfshark knows the public key; one key serves all Surfshark WireGuard uplinks.',
 pvSecHelp_surfshark_openvpn:'my.surfshark.com → VPN → Manual setup → Router → OpenVPN → tab “Credentials”: user name and password (not your e-mail/account password). The same credentials work for IPsec/IKEv2. MPVPN fetches the OpenVPN profiles itself.',
 pvSecHelp_surfshark_ipsec:'The same service credentials as for OpenVPN (Manual setup → Credentials). Optionally the certificate: Manual setup → IKEv2 → Locations → “IKEv2 certificate” (surfshark_ikev2.crt), load the file or paste the text; empty = system certificates.',pvTab:'Providers',pvTitle:'Provider assistant',pvHint:'Log in at your VPN provider, pick country, city and servers – MPVPN creates the WireGuard uplinks itself. Credentials are stored encrypted in the admin database; requests to the provider go through the tunnels (without a tunnel straight over the WAN).',
 pvOTP:'Two-factor code',pvOTPAsk:'The account uses two-factor login: enter the current code and save again.',pvOTPBad:'The code is not valid (any more) – enter the current one.',pvCaptcha:'Characters in the picture',pvCaptchaAsk:'The provider asks for a captcha: enter the characters and save again.',pvCaptchaBad:'Wrong captcha – enter the new one.',
 pvLogin:'Login',pvSaved:'stored',pvChange:'Change',pvRemove:'Remove login',pvRemoveQ:'Remove the login? The uplinks stay but are no longer renewed.',pvCheck:'Check and save',pvChecking:'checking …',pvOK:'Login checked and stored.',
 pv_token:'Access token',pv_api_key:'API key',pv_device:'Device (optional)',pv_username:'User name',pv_password:'Password',
 pvHelp_nordvpn:'Access token: Nord Account → NordVPN → “Set up NordVPN manually” → “Generate new token”. MPVPN uses it to fetch the NordLynx (WireGuard) key. The keys do not expire.',
 pvHelp_pia:'User name (p…) and password of your PIA account. PIA issues a token (24 h) and registers the WireGuard key on the server; MPVPN renews that regularly and right away when an uplink goes down.',
 pvServers:'Choose servers',pvCountry:'Country',pvCity:'City / region',pvAll:'all',pvLoad:'Load',pvCount:'Number (best first, when none is ticked)',pvRefresh:'Renew every (hours, 0 = never)',pvRefShort:'Renew (h)',pvCreate:'Create uplinks',pvCreating:'creating …',pvCreated:'created',pvNeedLogin:'Store the login first.',pvLoading:'loading …',pvNoServers:'No servers.',
 pvManaged:'Uplinks of this provider',pvNone:'None yet.',pvState:'State',pvRenewed:'renewed',pvRenew:'Renew now',pvForget:'stop managing',pvForgetQ:'Stop managing this uplink? It stays but is no longer renewed.',pvNever:'never',pvRenewOK:'Renewed.',pvChanged:'Profile changed and applied.',pvUnchanged:'Profile unchanged.',
 pvProtonTitle:'Proton VPN',pvProtonWhy:'Proton lets only its own Proton apps use the server API. MPVPN does not pose as a Proton app; instead Proton itself offers WireGuard configurations for routers, which MPVPN takes over directly:',
 pvProton1:'Open account.proton.me/vpn/WireGuard and log in.',pvProton2:'Device name (e.g. “MPVPN”), platform “Router”, options (NetShield, VPN Accelerator, Moderate NAT).',pvProton3:'Pick a country or server and “Create” – download the .conf. For several uplinks, several servers.',pvProton4:'Drop the files here. The keys last as long as you chose at Proton.',
 pvFiles:'.conf files from Proton',pvImport:'Import',pvImported:'Uplinks imported:',pvIdeas:'More providers',pvNoLogin:'no login',pvImportOnly:'import',pvSub_nordvpn:'Access token → WireGuard (NordLynx) or OpenVPN UDP/TCP, country, city and servers by load',pvSub_pia:'User name and password, regions, keys renewed automatically',pvSub_proton:'Take over WireGuard configurations from the Proton account',
 pv_account:'Account number',pv_private_key:'WireGuard private key',pv_ikev2_ca:'IKEv2 certificate (optional)',pvCertFile:'or load a file (.crt, .cer, .der, .pem):',pvKeep:'stored – leave empty to keep it',pvOptional:'optional',pvProto:'Protocol',pvParts:'Stored:',
 pvP_wireguard:'WireGuard',pvP_openvpn_udp:'OpenVPN UDP',pvP_openvpn_tcp:'OpenVPN TCP',pvP_ipsec:'IPsec/IKEv2',
 pvHelp_mullvad:'The 16-digit Mullvad account number. MPVPN registers one WireGuard key for it (one device of at most five) and uses it for all Mullvad uplinks. The keys do not expire; post-quantum protection (pq_auto) applies automatically.',
 pvHelp_ivpn:'The IVPN account ID (i-XXXX-XXXX-XXXX). MPVPN logs in like the IVPN app and registers one WireGuard key (one device) for all IVPN uplinks, with a post-quantum pre-shared key (ML-KEM-1024). “Renew” replaces the key for all IVPN uplinks at once; they reconnect briefly. Logins from older versions: store the login again once; that takes one more device – then remove the old one in the IVPN account. With two-factor login MPVPN asks for the code once when you save.',
 pvHelp_airvpn:'API key: AirVPN Client Area → API → enable access and copy the key. Device: the name of a device from Client Area → Devices (empty = “Default”); every device has its own WireGuard key. For several AirVPN uplinks at the same time, best create one device per uplink. OpenVPN needs no password (certificate in the profile). The keys do not expire.',pvHelp_azirevpn:'User name and password of your AzireVPN account. MPVPN gets a token, registers one WireGuard key (one device) and uses it for all AzireVPN locations.',
 pvHelp_surfshark:'Surfshark hands out account data only on its “Manual setup” page (no API for third-party programs). Set up what you need – each section on its own; MPVPN fetches the server list, load and OpenVPN profiles itself.',
 pvDeclined_mullvad:'Mullvad is switched off in the provider assistant (setting mullvad_api, under Settings → Routing). Existing Mullvad uplinks keep running; create new WireGuard configurations at Mullvad yourself and import them under Connection.',pvSub_mullvad:'Account number → one WireGuard key for all servers, country and city',pvSub_ivpn:'Account ID → WireGuard, servers by load',pvSub_airvpn:'API key → WireGuard, OpenVPN UDP/TCP, servers by load',pvSub_azirevpn:'User name and password → WireGuard, one server per location',pvSub_surfshark:'WireGuard key and/or service credentials → WireGuard, OpenVPN UDP/TCP, IPsec/IKEv2',
 pvImpFiles:'Files',pvImpUser:'User name (OpenVPN)',pvImpPass:'Password (OpenVPN)',
 pvWhy_windscribe:'Windscribe has no public API for configurations; the config generators in the account create WireGuard and OpenVPN files that MPVPN takes over:',
 pvSteps_windscribe:['windscribe.com → My account → Config generators (Pro account).','WireGuard: pick location and port, “Generate key”, download the file. OpenVPN: pick location and protocol, download the .ovpn and get user name and password under “Get credentials”.','Drop the files here (with the credentials for OpenVPN).'],
 pvSub_windscribe:'Take over files from the config generator (WireGuard, OpenVPN)',
 pvWhy_expressvpn:'ExpressVPN has no API and only OpenVPN for routers (Lightway is app-only). Files and credentials are in the account:',
 pvSteps_expressvpn:['expressvpn.com → Account → Set up on more devices → “Manual configuration” → OpenVPN.','Copy user name and password (not the account login) and download the .ovpn files of the locations you want.','Drop them here and enter the credentials.'],
 pvSub_expressvpn:'Take over OpenVPN files and credentials from the account',
 pvWhy_purevpn:'PureVPN has no public API. WireGuard files are in the member area (created per server, limited lifetime), OpenVPN files work with the VPN credentials:',
 pvSteps_purevpn:['my.purevpn.com → Subscriptions → Manual configuration: read the VPN user name and password.','WireGuard: pick device/router, server and protocol WireGuard, create and download the file (mind its lifetime). OpenVPN: download the .ovpn files of the servers.','Drop them here (with the credentials for OpenVPN).'],
 pvSub_purevpn:'Take over WireGuard or OpenVPN files from the member area'});
ERR_DE.push([/^the provider rejected the login.*$/,'Der Anbieter hat die Anmeldung abgelehnt – Zugangsdaten prüfen.']);
ERR_DE.push([/^(.*): store the login first$/,'$1: zuerst den Zugang speichern.']);
document.getElementById('nav-providers').textContent=t('pvTab');
const PV={id:null,data:null,locs:{},servers:[]};
const PV_IMPORT=[{id:'proton',name:'Proton VPN',accept:'.conf',url:'https://account.proton.me/vpn/WireGuard'},
 {id:'windscribe',name:'Windscribe',accept:'.conf,.ovpn',creds:1,url:'https://windscribe.com/features/config-generators'},
 {id:'expressvpn',name:'ExpressVPN',accept:'.ovpn',creds:1,url:'https://www.expressvpn.com/support/manage-account/find-manual-configuration-credentials/'},
 {id:'purevpn',name:'PureVPN',accept:'.conf,.ovpn',creds:1,url:'https://my.purevpn.com/'}];
function pvT(k){const v=(I18N[lang()]||I18N.en)[k];return v===undefined?t(k):v}
try{PV.id=localStorage.getItem('mpvpn.pv.id')}catch(e){}
function pvCountryName(l){try{return new Intl.DisplayNames([lang()],{type:'region'}).of(l.code)||l.name||l.code}catch(e){return l.name||l.code}}
async function renderProviders(el){
  const r=await send('GET','/api/providers');
  let h='<h2>'+t('pvTitle')+'</h2><p class="hint">'+t('pvHint')+'</p>';
  if(!r.ok){el.innerHTML=h+'<p class="err">'+esc(trErr(r.error))+'</p>';return}
  PV.data=r.data;const ps=PV.data.providers||[],ms=PV.data.managed||[];
  if(PV.id&&!PV_IMPORT.some(x=>x.id===PV.id)&&!ps.some(p=>p.id===PV.id))PV.id='';
  const row=(id,name,badges,sub)=>'<details class="set-group pv-acc" id="pv-'+esc(id)+'" name="pv-acc"'+(PV.id===id?' open':'')+' ontoggle="pvToggle(this,\''+esc(id)+'\')"><summary><span class="pv-name">'+esc(name)+'</span>'+badges+'<span class="pv-sub">'+sub+'</span></summary><div class="sg-body" id="pv-body-'+esc(id)+'"></div></details>';
  for(const p of ps){const n=ms.filter(m=>m.provider===p.id).length,down=ms.filter(m=>m.provider===p.id&&m.healthy===false).length;
    const b=(p.account?' <span class="badge ok">'+t('pvSaved')+'</span>':' <span class="badge">'+t('pvNoLogin')+'</span>')+(n?' <span class="badge">'+n+' Uplink'+(n>1?'s':'')+'</span>':'')+(down?' <span class="badge bad">'+down+' DOWN</span>':'');
    h+=row(p.id,p.name,b,t('pvSub_'+p.id))}
  for(const x of PV_IMPORT)h+=row(x.id,x.name,' <span class="badge">'+t('pvImportOnly')+'</span>',t('pvSub_'+x.id));
  el.innerHTML=h;if(PV.id)pvDraw()}
function pvToggle(d,id){if(d.open){document.querySelectorAll('details.pv-acc').forEach(x=>{if(x!==d){x.open=false;const xb=x.querySelector('.sg-body');if(xb)xb.innerHTML=''}});
    const body=document.getElementById('pv-body-'+id);if(PV.id===id&&body&&body.innerHTML)return;
    if(PV.id!==id){PV.id=id;PV.servers=[];PV.sec='';PV.secProtos=null;try{localStorage.setItem('mpvpn.pv.id',id)}catch(e){}}pvDraw()}
  else{if(PV.id===id){PV.id='';try{localStorage.setItem('mpvpn.pv.id','')}catch(e){}}const b=document.getElementById('pv-body-'+id);if(b)b.innerHTML=''}}
function pvSel(id){PV.id=id;try{localStorage.setItem('mpvpn.pv.id',id)}catch(e){}PV.servers=[];render()}
function pvDraw(){const b=document.getElementById('pv-body-'+PV.id);if(!b)return;const imp=PV_IMPORT.find(x=>x.id===PV.id);if(imp){b.innerHTML=imp.id==='proton'?pvProton():pvImportGuide(imp);return}
  const p=(PV.data.providers||[]).find(x=>x.id===PV.id);if(!p)return;
  if(p.unavailable){b.innerHTML='<div class="card pv-declined"><p>'+esc(t('pvDeclined_'+p.id)!=='pvDeclined_'+p.id?t('pvDeclined_'+p.id):p.unavailable)+'</p></div><div class="card"><h3 class="nomono">'+t('pvManaged')+'</h3><div id="pv-managed"></div></div>';pvManaged();return}
  if(p.fields.some(f=>f.protos&&f.protos.length)){pvDrawSections(p,b);return}
  PV.secProtos=null;
  let h=pvLoginCard(p,p.fields,t('pvHelp_'+p.id),!!PV.editLogin,'PV.editLogin');
  h+=pvPicker(p,p.protocols||[],p.account);
  h+='<div class="card"><h3 class="nomono">'+t('pvManaged')+'</h3><div id="pv-managed"></div></div>';
  if(p.id==='mullvad')h+=mvSocksCard();
  b.innerHTML=h;pvManaged();pvLocations().then(()=>{if(p.id==='mullvad'){mvEntryFill();mvSocksInit()}})}
// login card: fields, stored state, change/remove
function pvLoginCard(p,fields,help,editing,flag){
  const has=fields.filter(f=>!f.multiline).every(f=>(p.stored||[]).includes(f.key))||(!fields.some(f=>f.optional)&&p.account);
  let h='<div class="card"><h3 class="nomono">'+t('pvLogin')+'</h3><p class="hint">'+help+'</p>';
  if(has&&!editing){const extra=fields.filter(f=>f.multiline&&(p.stored||[]).includes(f.key));
    h+='<p><span class="badge ok">'+t('pvSaved')+'</span> '+(p.user&&fields.some(f=>f.key==='username')?'<code>'+esc(p.user)+'</code> ':'')+(extra.length?'<span class="muted small">+ '+extra.map(f=>esc(t('pv_'+f.key))).join(', ')+'</span> ':'')+'<button class="btn-sm btn-ghost" onclick="'+flag+'=1;pvDraw()">'+t('pvChange')+'</button> <button class="btn-sm btn-red" onclick="pvLogout()">'+t('pvRemove')+'</button></p>'}
  else{h+='<form class="form-grid pv-grid" onsubmit="return pvLogin(event)" autocomplete="off">'+fields.map(f=>pvField(p,f,PV.secProtos?true:false)).join('')+
    '<div class="form-actions start"><button class="btn" type="submit">'+t('pvCheck')+'</button>'+(has?'<button class="btn-sm btn-ghost" type="button" onclick="'+flag+'=0;pvDraw()">'+t('cancel')+'</button>':'')+'<span id="pv-lmsg" role="status"></span></div></form>'}
  return h+'</div>'}
// server picker for the given protocols (a choice when more than one)
function pvPicker(p,pr,ready){
  let h='<div class="card"><h3 class="nomono">'+t('pvServers')+'</h3>'+(ready?'':'<p class="warn">'+t('pvNeedLogin')+'</p>');
  h+='<div class="form-grid pv-grid"><label>'+t('pvCountry')+'<select id="pv-country" onchange="pvCities()"><option>'+t('pvLoading')+'</option></select></label><label>'+t('pvCity')+'<select id="pv-city" onchange="pvServers()"></select></label>';
  if(pr.length>1){let want='';try{want=localStorage.getItem('mpvpn.pv.p.'+p.id)||''}catch(e){}
    h+='<label>'+t('pvProto')+'<select id="pv-proto" onchange="pvProtoSet()">'+pr.map(x=>'<option value="'+esc(x)+'"'+(x===want?' selected':'')+'>'+esc(pvT('pvP_'+x))+'</option>').join('')+'</select></label>'}
  else if(pr.length===1)h+='<input type="hidden" id="pv-proto" value="'+esc(pr[0])+'">';
  if(p.id==='mullvad')h+='<label><span>'+t('mvEntry')+' <span class="muted">('+t('optional')+')</span></span><select id="pv-entry" title="'+esc(t('mvEntryT'))+'"><option value="">'+t('mvEntryNone')+'</option></select></label>';
  h+='<label>'+t('pvCount')+'<input id="pv-count" type="number" min="1" max="10" value="1"></label>';
  if(p.refresh_hours)h+='<label>'+t('pvRefresh')+'<input id="pv-refresh" type="number" min="0" max="720" value="'+num(p.refresh_hours)+'"></label>';
  h+='</div><div id="pv-servers" class="table-wrap" style="margin-top:.8rem"></div><div class="form-actions start"><button class="btn" id="pv-create" onclick="pvCreate(this)"'+(ready?'':' disabled')+'>'+t('pvCreate')+'</button><span id="pv-cmsg" role="status"></span></div><ul class="pv-res" id="pv-res"></ul></div>';
  return h}
// one section per protocol family (Surfshark: WireGuard, OpenVPN, IPsec)
const PV_FAM={wireguard:['wireguard'],openvpn:['openvpn_udp','openvpn_tcp'],ipsec:['ipsec']};
function pvFam(x){return x.startsWith('openvpn')?'openvpn':x}
function pvDrawSections(p,b){const fams=[...new Set((p.protocols||[]).map(pvFam))];PV.edit=PV.edit||{};
  if(!fams.includes(PV.sec))PV.sec='';
  let h='<p class="hint">'+t('pvHelp_'+p.id)+'</p>';
  for(const fm of fams){const prs=PV_FAM[fm].filter(x=>(p.protocols||[]).includes(x)),fs=p.fields.filter(f=>!f.protos||f.protos.some(x=>prs.includes(x)));
    const ok=fs.filter(f=>!f.multiline).every(f=>(p.stored||[]).includes(f.key)),n=(PV.data.managed||[]).filter(m=>m.provider===p.id&&pvFam(m.proto||'wireguard')===fm).length;
    h+='<details class="set-group pv-acc pv-sec" id="pv-sec-'+fm+'"'+(PV.sec===fm?' open':'')+' ontoggle="pvSecToggle(this,\''+fm+'\')"><summary><span class="pv-name">'+esc(pvT('pvF_'+fm))+'</span>'+(ok?' <span class="badge ok">'+t('pvReady')+'</span>':' <span class="badge">'+t('pvNoLogin')+'</span>')+(n?' <span class="badge">'+n+' Uplink'+(n>1?'s':'')+'</span>':'')+'<span class="pv-sub">'+t('pvSec_'+p.id+'_'+fm)+'</span></summary><div class="sg-body" id="pv-secbody-'+fm+'"></div></details>'}
  b.innerHTML=h;if(PV.sec)pvSecDraw(p)}
function pvSecToggle(d,fm){if(d.open){document.querySelectorAll('details.pv-sec').forEach(x=>{if(x!==d){x.open=false;const xb=x.querySelector('.sg-body');if(xb)xb.innerHTML=''}});
    const body=document.getElementById('pv-secbody-'+fm);if(PV.sec===fm&&body&&body.innerHTML)return;PV.sec=fm;PV.servers=[];
    const p=(PV.data.providers||[]).find(x=>x.id===PV.id);if(p)pvSecDraw(p)}
  else{if(PV.sec===fm)PV.sec='';const b=document.getElementById('pv-secbody-'+fm);if(b)b.innerHTML=''}}
function pvSecDraw(p){const fm=PV.sec,b=document.getElementById('pv-secbody-'+fm);if(!b)return;
  const prs=PV_FAM[fm].filter(x=>(p.protocols||[]).includes(x)),fs=p.fields.filter(f=>!f.protos||f.protos.some(x=>prs.includes(x)));PV.secProtos=prs;
  const ok=fs.filter(f=>!f.multiline).every(f=>(p.stored||[]).includes(f.key));
  let h=pvLoginCard(p,fs,t('pvSecHelp_'+p.id+'_'+fm),!!PV.edit[fm],'PV.edit[\''+fm+'\']');
  h+=pvPicker(p,prs,ok);
  h+='<div class="card"><h3 class="nomono">'+t('pvManaged')+'</h3><div id="pv-managed"></div></div>';
  b.innerHTML=h;pvManaged();pvLocations()}
function pvField(p,f,inSec){const kept=p.account&&(f.secret||f.multiline)&&(p.stored||[]).includes(f.key),opt=f.optional&&!(inSec&&!f.multiline),ph=kept?t('pvKeep'):opt?t('pvOptional'):'',req=opt||kept?'':' required';
  if(f.multiline)return '<label class="pv-wide">'+t('pv_'+f.key)+'<textarea name="'+esc(f.key)+'" rows="3" spellcheck="false" placeholder="'+esc(kept?t('pvKeep'):'-----BEGIN CERTIFICATE-----')+'"'+req+'></textarea><span class="pv-file">'+t('pvCertFile')+' <input type="file" accept=".crt,.cer,.der,.pem" onchange="pvCertPick(this)"></span></label>';
  return '<label>'+t('pv_'+f.key)+'<input name="'+esc(f.key)+'" type="'+(f.secret?'password':'text')+'" autocomplete="'+(f.secret?'new-password':'off')+'" spellcheck="false" placeholder="'+esc(ph)+'"'+req+'></label>'}
async function pvCertPick(inp){const f=inp.files&&inp.files[0];if(!f)return;const ta=inp.closest('label').querySelector('textarea');ta.value=await certPEM(f);inp.value=''}
async function pvLogin(e){e.preventDefault();const f=e.target,body={provider:PV.id};f.querySelectorAll('input,textarea').forEach(i=>body[i.name]=i.value);
  msg('pv-lmsg',t('pvChecking'),true);const r=await send('PUT','/api/providers/account',body);
  // 2FA code or captcha asked: keep the entries, add the field, send again
  const c=!r.ok&&r.data&&r.data.challenge;if(c){pvChallenge(f,c);return false}
  f.querySelectorAll('input[type=password]').forEach(i=>i.value='');const old=f.querySelector('.pv-chal');if(old)old.remove();
  if(!r.ok){msg('pv-lmsg',r.error);return false}PV.editLogin=0;if(PV.edit&&PV.sec)PV.edit[PV.sec]=0;await render();msg('pv-lmsg',t('pvOK'),true);return false}
function pvChallenge(f,c){const old=f.querySelector('.pv-chal');if(old)old.remove();const d=document.createElement('div');d.className='pv-chal pv-wide';
  if(c.kind==='captcha')d.innerHTML='<label>'+t('pvCaptcha')+'<img src="'+esc(c.image)+'" alt="Captcha"><input type="hidden" name="captcha_id" value="'+esc(c.id)+'"><input name="captcha" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" required></label>';
  else d.innerHTML='<label>'+t('pvOTP')+'<input name="otp" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" required></label>';
  f.insertBefore(d,f.querySelector('.form-actions'));msg('pv-lmsg',t(c.kind==='captcha'?(c.invalid?'pvCaptchaBad':'pvCaptchaAsk'):(c.invalid?'pvOTPBad':'pvOTPAsk')),!c.invalid);
  const i=d.querySelector('input:not([type=hidden])');if(i)i.focus()}
async function pvLogout(){if(!(await ask(t('pvRemoveQ'),t('askDel'))))return;await send('DELETE','/api/providers/account?provider='+encodeURIComponent(PV.id));render()}
async function pvLocations(){let sel=document.getElementById('pv-country');if(!sel)return;
  if(!PV.locs[PV.id]){const id=PV.id,r=await send('GET','/api/providers/locations?provider='+encodeURIComponent(id));if(!r.ok){sel.innerHTML='<option>'+esc(trErr(r.error))+'</option>';return}PV.locs[id]=r.data||[];if(id!==PV.id)return;sel=document.getElementById('pv-country');if(!sel)return}
  const ls=PV.locs[PV.id].map(l=>({l,n:pvCountryName(l)})).sort((a,b)=>a.n.localeCompare(b.n));let want='';try{want=localStorage.getItem('mpvpn.pv.c.'+PV.id)||''}catch(e){}if(!want)want=(navigator.language||'de-DE').split('-')[1]||'DE';
  sel.innerHTML=ls.map(x=>'<option value="'+esc(x.l.code)+'"'+(x.l.code===want?' selected':'')+'>'+esc(x.n)+'</option>').join('');pvCities()}
function pvCities(){const c=document.getElementById('pv-country').value;try{localStorage.setItem('mpvpn.pv.c.'+PV.id,c)}catch(e){}const l=(PV.locs[PV.id]||[]).find(x=>x.code===c)||{cities:[]};
  document.getElementById('pv-city').innerHTML='<option value="">'+t('pvAll')+'</option>'+(l.cities||[]).map(x=>'<option value="'+esc(x.id)+'">'+esc(x.name)+(x.servers?' ('+num(x.servers)+')':'')+'</option>').join('');pvServers()}
function pvProto(){const s=document.getElementById('pv-proto');return s?s.value:''}
function pvProtoSet(){try{localStorage.setItem('mpvpn.pv.p.'+PV.id,pvProto())}catch(e){}pvServers()}
async function pvServers(){let box=document.getElementById('pv-servers');if(!box)return;box.innerHTML='<p class="muted">'+t('pvLoading')+'</p>';
  const c=document.getElementById('pv-country').value,ci=document.getElementById('pv-city').value;
  const r=await send('GET','/api/providers/servers?provider='+encodeURIComponent(PV.id)+'&country='+encodeURIComponent(c)+'&city='+encodeURIComponent(ci)+'&proto='+encodeURIComponent(pvProto()));
  box=document.getElementById('pv-servers');if(!box)return;
  if(!r.ok){box.innerHTML='<p class="err">'+esc(trErr(r.error))+'</p>';return}PV.servers=r.data||[];
  if(!PV.servers.length){box.innerHTML='<p class="muted">'+t('pvNoServers')+'</p>';return}
  let h='<table><thead><tr><th></th><th>Server</th><th>'+t('pvCity')+'</th><th>IP</th>'+(PV.servers.some(s=>s.load>=0)?'<th>'+t('pvLoad')+'</th>':'')+'</tr></thead><tbody>';
  for(const s of PV.servers){const ld=s.load>=0?'<td><span class="pv-load'+(s.load>=70?' hi':s.load>=40?' mid':'')+'"><i style="width:'+Math.min(100,num(s.load))+'%"></i></span>'+num(s.load)+' %</td>':'';
    h+='<tr><td><input type="checkbox" class="pv-pick" value="'+esc(s.host)+'"></td><td><code>'+esc(s.host)+'</code></td><td>'+esc(s.city)+'</td><td>'+(s.ip&&s.ip!==s.host?'<code>'+esc(s.ip)+'</code>':'–')+'</td>'+ld+'</tr>'}
  box.innerHTML=h+'</tbody></table>'}
async function pvCreate(btn){const picks=[...document.querySelectorAll('.pv-pick:checked')].map(i=>i.value);const rf=document.getElementById('pv-refresh');
  const body={provider:PV.id,country:document.getElementById('pv-country').value,city:document.getElementById('pv-city').value,servers:picks,count:parseInt(document.getElementById('pv-count').value)||1,proto:pvProto()};
  const en=document.getElementById('pv-entry');if(en&&en.value)body.entry=en.value;
  if(rf)body.refresh_hours=parseInt(rf.value);if(isNaN(body.refresh_hours))delete body.refresh_hours;
  btn.disabled=true;msg('pv-cmsg',t('pvCreating'),true);const r=await send('POST','/api/providers/uplinks',body);btn.disabled=false;
  if(!r.ok){msg('pv-cmsg',r.error);return}msg('pv-cmsg','',true);
  document.getElementById('pv-res').innerHTML=(r.data.results||[]).map(x=>'<li>'+(x.error?'<span class="err">'+esc(x.server)+': '+esc(trErr(x.error))+'</span>':'<span class="badge ok">'+t('pvCreated')+'</span> <code>'+esc(x.uplink)+'</code> · '+esc(x.server)+' · '+esc(x.city||''))+'</li>').join('');
  setTimeout(pvManaged,1500)}
async function pvManaged(){const box=document.getElementById('pv-managed');if(!box)return;const r=await send('GET','/api/providers');if(!r.ok)return;PV.data=r.data;
  const ms=(r.data.managed||[]).filter(m=>m.provider===PV.id&&(!PV.secProtos||PV.secProtos.includes(m.proto||'wireguard')));if(!ms.length){box.innerHTML='<p class="muted">'+t('pvNone')+'</p>';return}
  const renew=(PV.data.providers||[]).find(p=>p.id===PV.id)||{};
  let h='<div class="table-wrap"><table><thead><tr><th>Uplink</th><th>Server</th><th>'+t('pvCity')+'</th><th>'+t('pvState')+'</th>'+(renew.refresh_hours?'<th>'+t('pvRefShort')+'</th><th>'+t('pvRenewed')+'</th>':'')+'<th></th></tr></thead><tbody>';
  for(const m of ms){const st=m.healthy===true?'<span class="badge ok">UP</span>':m.healthy===false?'<span class="badge bad">DOWN</span>':'–';
    h+='<tr><td class="nowrap"><code>'+esc(m.uplink)+'</code>'+(m.proto&&m.proto!=='wireguard'?' <span class="badge">'+esc(pvT('pvP_'+m.proto))+'</span>':'')+'</td><td class="nowrap">'+esc(m.server)+'</td><td>'+esc(m.country)+' '+esc(m.city||'')+'</td><td>'+st+(m.last_error?' <span class="err small" title="'+esc(m.last_error)+'">⚠ '+esc(trErr(m.last_error)).slice(0,60)+'</span>':'')+'</td>';
    if(renew.refresh_hours)h+='<td><input type="number" min="0" max="720" value="'+num(m.refresh_hours)+'" class="pv-num" onchange="pvSetRefresh(\''+esc(m.uplink)+'\',this.value)"></td><td>'+(m.last_refresh&&new Date(m.last_refresh).getFullYear()>2000?esc(nwAgo(m.last_refresh)):'–')+'</td>';
    h+='<td>'+(renew.refresh_hours?'<button class="btn-sm" onclick="pvRenew(this,\''+esc(m.uplink)+'\')">'+t('pvRenew')+'</button> ':'')+'<button class="btn-sm btn-ghost" onclick="pvForget(\''+esc(m.uplink)+'\')">'+t('pvForget')+'</button></td></tr>'}
  box.innerHTML=h+'</tbody></table></div><span id="pv-mmsg" role="status"></span>'}
async function pvRenew(b,u){b.disabled=true;const r=await send('POST','/api/providers/refresh',{uplink:u});b.disabled=false;msg('pv-mmsg',r.ok?t('pvRenewOK')+' '+(r.data.changed?t('pvChanged'):t('pvUnchanged')):r.error,r.ok);pvManaged()}
async function pvSetRefresh(u,v){const r=await send('PUT','/api/providers/managed',{uplink:u,refresh_hours:parseInt(v)||0});msg('pv-mmsg',r.ok?t('saved'):r.error,r.ok)}
async function pvForget(u){if(!(await ask(t('pvForgetQ'),t('askYes'))))return;await send('DELETE','/api/providers/managed?uplink='+encodeURIComponent(u));pvManaged()}
function pvProton(){let h='<div class="card"><h3 class="nomono">'+t('pvProtonTitle')+'</h3><p class="hint">'+t('pvProtonWhy')+'</p><ol class="pv-steps">';
  for(const k of ['pvProton1','pvProton2','pvProton3','pvProton4'])h+='<li>'+t(k)+'</li>';
  h+='</ol><p><a href="https://account.proton.me/vpn/WireGuard" target="_blank" rel="noopener noreferrer">account.proton.me/vpn/WireGuard ↗</a></p>';
  h+='<div class="form-grid pv-grid"><label>'+t('pvFiles')+'<input type="file" id="pv-pfiles" accept=".conf" multiple></label><div class="form-actions start"><button class="btn" onclick="pvProtonImport(this)">'+t('pvImport')+'</button><span id="pv-pmsg" role="status"></span></div></div></div>';
  return h}
async function pvProtonImport(btn){const fs=[...(document.getElementById('pv-pfiles').files||[])];if(!fs.length)return;btn.disabled=true;
  const files=await Promise.all(fs.map(async f=>({name:'proton-'+f.name.replace(/^proton-/i,''),content:await f.text()})));
  const r=await send('POST','/api/uplinks/import',{files,commit:true,weight:100});btn.disabled=false;
  if(!r.ok){msg('pv-pmsg',r.error);return}const res=r.data.results||[];
  msg('pv-pmsg',t('pvImported')+' '+res.filter(x=>x.created).map(x=>x.uplink).join(', ')+(res.some(x=>x.error)?' · '+res.filter(x=>x.error).map(x=>x.file+': '+trErr(x.error)).join('; '):''),!res.some(x=>x.error))}
function pvImportGuide(x){let h='<div class="card"><h3 class="nomono">'+esc(x.name)+'</h3><p class="hint">'+t('pvWhy_'+x.id)+'</p><ol class="pv-steps">';
  for(const st of (pvT('pvSteps_'+x.id)||[]))h+='<li>'+esc(st)+'</li>';
  h+='</ol><p><a href="'+esc(x.url)+'" target="_blank" rel="noopener noreferrer">'+esc(x.url.replace(/^https:\/\//,''))+' ↗</a></p>';
  h+='<div class="form-grid pv-grid"><label>'+t('pvImpFiles')+' ('+esc(x.accept)+')<input type="file" id="pv-ifiles" accept="'+esc(x.accept)+'" multiple></label>';
  if(x.creds)h+='<label>'+t('pvImpUser')+'<input id="pv-iuser" autocomplete="off" spellcheck="false"></label><label>'+t('pvImpPass')+'<input id="pv-ipass" type="password" autocomplete="new-password"></label>';
  h+='<div class="form-actions start"><button class="btn" onclick="pvFileImport(this,\''+esc(x.id)+'\')">'+t('pvImport')+'</button><span id="pv-imsg" role="status"></span></div></div></div>';
  return h}
async function pvFileImport(btn,id){let fs=[...(document.getElementById('pv-ifiles').files||[])];if(!fs.length)return;btn.disabled=true;
  const cs=fs.filter(f=>isCertFile(f.name));fs=fs.filter(f=>!isCertFile(f.name));const ca=cs.length?await fileB64(cs[0]):'';
  const files=await Promise.all(fs.map(async f=>({name:id+'-'+f.name.replace(new RegExp('^'+id+'-','i'),''),content:await f.text()})));
  const u=document.getElementById('pv-iuser'),p=document.getElementById('pv-ipass');
  const r=await send('POST','/api/uplinks/import',{files,commit:true,weight:100,username:u?u.value:'',password:p?p.value:'',ca,ca_name:cs.length?cs[0].name:''});btn.disabled=false;if(p)p.value='';
  if(!r.ok){msg('pv-imsg',r.error);return}const res=r.data.results||[];
  msg('pv-imsg',t('pvImported')+' '+res.filter(x=>x.created).map(x=>x.uplink).join(', ')+(res.some(x=>x.error)?' · '+res.filter(x=>x.error).map(x=>x.file+': '+trErr(x.error)).join('; '):''),!res.some(x=>x.error))}
// --- Mullvad: multihop entry and SOCKS5 exits
function mvPlaces(){const out=[];for(const l of (PV.locs.mullvad||[]).map(l=>({l,n:pvCountryName(l)})).sort((a,b)=>a.n.localeCompare(b.n))){out.push([l.l.code.toLowerCase(),l.n]);for(const c of (l.l.cities||[]))out.push([l.l.code.toLowerCase()+'-'+c.id,'  '+c.name])}return out}
function mvEntryFill(){const e=document.getElementById('pv-entry');if(!e)return;e.innerHTML='<option value="">'+t('mvEntryNone')+'</option>'+mvPlaces().map(x=>'<option value="'+esc(x[0])+'">'+esc(x[1])+'</option>').join('')}
function mvSocksCard(){return '<div class="card" id="mv-socks"><h3 class="nomono">'+t('mvSocks')+'</h3><p class="hint">'+t('mvSocksHint')+'</p><div class="form-grid pv-grid">'+
  '<label>'+t('mvVia')+'<select id="mv-via"></select></label><label>'+t('pvCountry')+'<select id="mv-country" onchange="mvSocksCities()"></select></label><label>'+t('pvCity')+'<select id="mv-city" onchange="mvSocksList()"></select></label>'+
  '<label>'+t('pvCount')+'<input id="mv-count" type="number" min="1" max="10" value="1"></label></div><div id="mv-list" class="table-wrap" style="margin-top:.8rem"></div>'+
  '<div class="form-actions start"><button class="btn" id="mv-create" onclick="mvSocksCreate(this)">'+t('mvSocksCreate')+'</button><span id="mv-msg" role="status"></span></div><ul class="pv-res" id="mv-res"></ul></div>'}
async function mvSocksInit(){const v=document.getElementById('mv-via');if(!v)return;const ups=await api('/api/uplinks')||[];const wg=ups.filter(u=>(u.type||'wireguard')==='wireguard'||u.type==='amneziawg');
  const mine=new Set(((PV.data&&PV.data.managed)||[]).filter(m=>m.provider==='mullvad').map(m=>m.uplink));wg.sort((a,b)=>(mine.has(b.name)?1:0)-(mine.has(a.name)?1:0));
  v.innerHTML=wg.length?wg.map(u=>'<option value="'+esc(u.name)+'">'+esc(u.name)+'</option>').join(''):'<option value="">'+t('mvNoVia')+'</option>';
  const btn=document.getElementById('mv-create');if(btn)btn.disabled=!wg.length;
  const c=document.getElementById('mv-country');c.innerHTML=(PV.locs.mullvad||[]).map(l=>({l,n:pvCountryName(l)})).sort((a,b)=>a.n.localeCompare(b.n)).map(x=>'<option value="'+esc(x.l.code)+'"'+(x.l.code==='SE'?' selected':'')+'>'+esc(x.n)+'</option>').join('');mvSocksCities()}
function mvSocksCities(){const c=document.getElementById('mv-country').value,l=(PV.locs.mullvad||[]).find(x=>x.code===c)||{cities:[]};
  document.getElementById('mv-city').innerHTML='<option value="">'+t('pvAll')+'</option>'+(l.cities||[]).map(x=>'<option value="'+esc(x.id)+'">'+esc(x.name)+'</option>').join('');mvSocksList()}
async function mvSocksList(){let box=document.getElementById('mv-list');if(!box)return;box.innerHTML='<p class="muted">'+t('pvLoading')+'</p>';
  const r=await send('GET','/api/providers/mullvad/socks?country='+encodeURIComponent(document.getElementById('mv-country').value)+'&city='+encodeURIComponent(document.getElementById('mv-city').value));
  box=document.getElementById('mv-list');if(!box)return;if(!r.ok){box.innerHTML='<p class="err">'+esc(trErr(r.error))+'</p>';return}
  box.innerHTML='<table><thead><tr><th></th><th>'+t('mvRelay')+'</th><th>'+t('pvCity')+'</th><th>SOCKS5</th></tr></thead><tbody>'+(r.data||[]).map(s=>'<tr><td><input type="checkbox" class="mv-pick" value="'+esc(s.id)+'"></td><td><code>'+esc(s.id)+'</code></td><td>'+esc(s.city)+'</td><td><code>'+esc(s.host)+'</code></td></tr>').join('')+'</tbody></table>'}
async function mvSocksCreate(btn){const picks=[...document.querySelectorAll('.mv-pick:checked')].map(i=>i.value);
  const body={via:document.getElementById('mv-via').value,country:document.getElementById('mv-country').value,city:document.getElementById('mv-city').value,servers:picks,count:parseInt(document.getElementById('mv-count').value)||1};
  btn.disabled=true;const r=await send('POST','/api/providers/mullvad/socks',body);btn.disabled=false;if(!r.ok){msg('mv-msg',r.error);return}msg('mv-msg','',true);
  document.getElementById('mv-res').innerHTML=(r.data.results||[]).map(x=>'<li>'+(x.error?'<span class="err">'+esc(x.server)+': '+esc(trErr(x.error))+'</span>':'<span class="badge ok">'+t('pvCreated')+'</span> <code>'+esc(x.uplink)+'</code> · '+esc(x.server))+'</li>').join('')}
`
