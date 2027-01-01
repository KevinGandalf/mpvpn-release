# Sicherheits-Features (Stand 2026-11-08)

## Leak-Schutz: DNS-over-HTTPS / DNS-over-TLS
Clients im LAN sollen ihre DNS-Anfragen nicht am MPVPN-Resolver vorbei schicken.

- **DoT** (Port 853) wird an der Firewall abgewiesen, außer `dns.allow_dot: true`.
- **DoH** (neu, abschaltbar mit `dns.allow_doh: true`):
  - Der MPVPN-Resolver beantwortet die Kanarien-Domains (`use-application-dns.net`, Apple-`mask.icloud.com`) und rund 50 bekannte DoH-Hostnamen (dns.google, cloudflare-dns.com, …) für **LAN-Clients** mit NXDOMAIN. Firefox und Chrome fallen dann auf den System-Resolver zurück. Der Host selbst ist ausgenommen.
  - Die nft-Menge `doh4` (bekannte DoH-Anycast-IPs wie 1.1.1.1, 8.8.8.8, 9.9.9.9) wird im Forward-Pfad auf TCP/UDP 443 abgewiesen (TCP-Reset, schnelles Fallback statt Timeout).
- Geblockte Namen erscheinen in der DNS-Statistik als `blocked`.
- Getestet auf der Test-Box: `dns.google`/Kanarien → NXDOMAIN, `heise.de` → NOERROR, `curl https://1.1.1.1/dns-query` → abgewiesen, normales Surfen unverändert.

## OpenVPN
- **CBC-Datenkanal** (AES-128/192/256-CBC + HMAC, Encrypt-then-MAC) für ältere Server; AEAD-Cipher werden bevorzugt. `cipher`/`data-ciphers-fallback` werden ausgewertet.
- **tls-crypt-v2** (Client-Key mit WKc, Opcode `HARD_RESET_CLIENT_V3`).
- **Proxys für TCP-Profile:** `http-proxy` (CONNECT, optional Basic-Auth über `<http-proxy-user-pass>`) und `socks-proxy` (SOCKS5).
- Interop-Tests gegen OpenVPN 2.6.19: CBC+SHA512+tls-auth inkl. Renegotiation alle 6 s, tls-crypt-v2, TCP über HTTP-Proxy mit Auth, TCP über SOCKS5.
- Server-Zertifikat: Das Zertifikat eines anderen Kunden desselben Anbieters (nur „Client“) wird immer abgelehnt. Mit `remote-cert-tls server` oder `remote-cert-eku` muss ausdrücklich „Server“ darin stehen.

### Kompatibilitätstest gegen eigenen Server (2026-11-08)
Test-VM mit Alpine 3.24, **OpenVPN 2.7.7**, OpenSSL 3.5 auf einem KVM-Host; Client: MPVPN auf einer zweiten VM.

| Profil | Ergebnis |
|---|---|
| UDP, AES-256-GCM, tls-crypt, `tls-groups X25519MLKEM768:X25519` | verbunden, EKM, **post-quantum = true** |
| UDP, AES-256-CBC + SHA512, tls-auth | verbunden |
| UDP, tls-crypt-v2 | verbunden |
| TCP über HTTP-Proxy (tinyproxy, Basic-Auth) | verbunden |
| TCP über SOCKS5 (dante) | verbunden |

- Neue Uplinks werden live übernommen (kein Neustart nötig).
- Schlüsselwechsel (`reneg-sec 120`): je Server mehrere Rekeys ohne Abbruch, Health-Probe durchgehend grün.
- Server-Neustart: TCP-Profile sofort wieder da; UDP nach ~25 s (Stille-Erkennung), mit `explicit-exit-notify 1` am Server nach 4–8 s (der Client wertet `RESTART` aus).
- **Gefundener Fehler, behoben:** Beendet der Server eine Sitzung direkt nach dem Aufbau (z. B. zwei Clients mit gleichem Zertifikat ohne `duplicate-cn`), reconnectete der Client ohne Pause, mehrmals pro Sekunde. Jetzt wächst die Pause (1 s → 15 s), bis eine Sitzung mindestens 30 s hält (36 → 5 Abbrüche in 75 s im Nachtest).
- Hinweis zum Aufsetzen: Die Alpine-Standard-Firewall (`/etc/nftables.nft`) lässt eingehend nichts außer ICMP/DHCPv6 zu; cloud-init hängt beim zweiten Boot dieser Images – auf der Test-VM deshalb nach dem ersten Boot deaktiviert.

## Obfuscation (WireGuard über HTTPS/WebSocket)
Build mit `make build TAGS=obfs`. Ein Uplink bekommt einen `[Obfuscation]`-Abschnitt in seiner WireGuard-Konfiguration.

- `Mode = always`: immer über den TLS/WebSocket-Wrapper.
- `Mode = auto`: zuerst normales UDP. Bleibt ein Handshake 15 s ohne Antwort (oder schlägt das Senden fehl), wechselt der Uplink auf HTTPS; alle 30 s wird UDP erneut probiert, die erste UDP-Antwort schaltet zurück. Der aktuelle Transport steht im Status (`transport: udp|https`).
- Der Server erzeugt ein dauerhaftes selbstsigniertes Zertifikat (`/var/lib/mpvpn/obfs/`) und loggt dessen **Pin**, der im Client als `Pin =` eingetragen wird.
- Test über zwei Maschinen (Server :443, Client): UDP lokal gesperrt → sofortiger Wechsel; UDP still verworfen → Wechsel nach 15 s, Seite nach 16 s geladen. Testskript: `go test -tags obfs -run TestObfuscationRemote ./internal/uplink` mit `OBFS_SERVE`/`OBFS_SERVER`/`OBFS_PIN`.
- Wer den Server ohne Token abfragt, bekommt auf jedem Pfad dieselben Seiten wie von einem nginx, auch Fehlerseiten; Ordner werden nicht aufgelistet. Im Modus `tls` schließt der Server die Verbindung ohne Antwort, das fällt bei gezielter Prüfung eher auf: im Zweifel `websocket` nehmen.

## Webinterface
- **2FA:** TOTP (QR-Code) und WebAuthn/Passkeys (WebAuthn braucht HTTPS und einen Hostnamen).
  - Ein TOTP-Code gilt nur einmal (Replay wird abgewiesen).
  - Nach 5 falschen Codes ist die Adresse wie bei falschen Passwörtern 15 Minuten gesperrt. Das richtige Passwort setzt den Zähler nicht zurück, erst die vollständige Anmeldung.
  - Ein neues TOTP-Setup ersetzt das alte erst nach erfolgreicher Bestätigung.
  - Einrichten und Entfernen von TOTP oder eines Sicherheitsschlüssels verlangt das Admin-Passwort erneut.
- **Sitzung allein reicht nicht:** Backup und Tresor-Export, Wiederherstellen und Import, das Anzeigen privater Schlüssel und neue Schlüssel für automatische Backups verlangen das Admin-Passwort erneut. Die API erwartet es Base64-kodiert im Header `X-Admin-Password`; fehlt es, antwortet sie mit 403 und `X-Need-Password: 1`.
- **Root-Rechte:** Auch alles, was Programme als root startet oder Dateien der Box veröffentlicht, verlangt das Admin-Passwort: eigene Clients (`Start`, `Binary`), DNS-Skripte für Zertifikate, SSH-Einstellungen, Webseite und Fehlerseite aus einem Verzeichnis.
- **Sitzungen** enden nach 24 Stunden und nach 2 Stunden ohne Anfrage. Eine offene Seite fragt laufend den Status ab und bleibt angemeldet.
- **HSTS** gibt es nur unter einem Namen mit Let's-Encrypt-Zertifikat. Mit dem selbstsignierten Zertifikat könnte der Browser die Seite sonst gar nicht mehr öffnen.
- **Vault-Passwort:** Der Dienst löscht es nach dem Einlesen aus seiner Umgebung, damit Tailscale, Paketverwaltung und Skripte es nicht erben.
- **Einrichtungsassistent:** 5 falsche PINs sperren die Adresse 15 Minuten.
- **Import:** Admin-Passwort und 2FA bleiben immer die der Box. Auf einer neuen Box muss 2FA nach dem Wiederherstellen neu eingerichtet werden.
- **Audit-Log nur im RAM:** Ringpuffer mit den letzten 500 Einträgen, nichts davon landet auf der Platte (alte Einträge in der Datenbank werden beim Start gelöscht). Nach einem Neustart ist das Log leer – gewollt.
- **Live-Apply mit Rollback:** Änderungen mit `?confirm=SEKUNDEN` (15 s – 10 min) werden sofort angewendet und automatisch zurückgenommen, wenn sie nicht rechtzeitig über `/api/apply/confirm` bestätigt werden (z. B. weil man sich ausgesperrt hat).
- Tests: `internal/web/twofa_test.go` (Login-Ablauf, Replay, Versuchslimit, Passwort beim Entfernen, Rollback/Bestätigen).

## RAM-Disk
Liegt unter `ramdisk/` in diesem Repo. CI: `.github/workflows/ramdisk.yml` baut das Image und testet alle Boot-Wege unter QEMU/KVM (BIOS, UEFI, USB, qcow2, PXE, Image-Prüfung, Persistenz, Notfall).
