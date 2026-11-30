# IPsec/IKEv2-Uplinks

> Stand 09.11.2026. Für Anbieter, die kein WireGuard herausgeben, aber IPsec/IKEv2-Zugänge – typisch für Router: AdGuard VPN, NordVPN, Proton, Surfshark, IPVanish …

## Wie es läuft

```
Client ─▶ Ingress (gVisor) ─▶ Uplink-Netstack (gVisor) ─▶ go-ipsec: IKEv2 + ESP im Prozess ─▶ UDP 500/4500 mit fwmark ─▶ Anbieter
```

- IKEv2 (Schlüsselaustausch) und ESP (Datenpakete) laufen **in MPVPN selbst** (Bibliothek [go-ipsec](https://github.com/n0madic/go-ipsec), MIT, reines Go). Kein strongSwan, kein Kernel-IPsec (XFRM), kein TUN-Gerät, kein Kernel-Modul.
- Die entschlüsselten Pakete gehen in den **eigenen gVisor-Netzwerkstack** des Uplinks – wie bei WireGuard und OpenVPN. Verbindungen zum Anbieter baut damit immer gVisor auf: gleicher TCP-Fingerprint für alle Uplink-Arten, Health-Checks, Ping, DNS über den Tunnel und die Verteilung funktionieren wie gewohnt.
- Nach außen geht **nur UDP** (Port 500 für den Start, danach 4500, ESP immer in UDP gekapselt) mit MPVPNs fwmark: Policy-Routing und Kill-Switch bleiben unverändert, rohes ESP (IP-Protokoll 50) kommt nie vor.
- Wiederverbinden: Bricht die Sitzung ab (Server sendet DELETE, DPD, NAT-Zuordnung abgelaufen), verbindet go-ipsec sofort neu und MPVPN hängt einen frischen Netzwerkstack an. Bleibt der Tunnel trotzdem stumm (Health-Checks schlagen fehl und 45 s nichts vom Server), baut MPVPN die Verbindung komplett neu auf. Falsche Zugangsdaten werden höchstens alle 5 Minuten wiederholt.

## Was unterstützt wird

| | |
|---|---|
| Anmeldung | **EAP-MSCHAPv2** (Benutzername + Passwort) mit Prüfung der Zertifikatskette und der Server-ID, oder **PSK** |
| Verfahren | AES-256-GCM, ChaCha20-Poly1305, AES-256-CBC + HMAC-SHA2-256; PRF HMAC-SHA2-256; Diffie-Hellman X25519 oder MODP-2048 |
| Server-Signatur | RSA (Methode 1) und RFC 7427 (RSA, RSA-PSS, ECDSA). **Nicht:** ECDSA nach RFC 4754 (Methoden 9–11) – Anbieter nutzen in der Regel RSA-Zertifikate |
| Betrieb | DPD, Rekey (IKE- und Child-SA), Wiederverbinden an Ort und Stelle |
| Grenzen | nur IPv4 (IPv6 bleibt auf MPVPN-Hosts aus), kein OCSP/CRL (CA im Profil festpinnen), noch kein Post-Quantum |

## Einrichten im Webinterface

**Uplinks → + Uplink → „IPsec/IKEv2-Uplink einrichten“**

| Feld | AdGuard VPN (Konto → Router konfigurieren → Protokoll IPsec/IKEv2) |
|---|---|
| Server (IP-Adresse oder Name) | „IP-Adresse“ |
| ID des Servers (Remote-ID) | „ID des externen Servers“ (z. B. `…-de-fra-….adguard.io`) – wird mit dem Zertifikat abgeglichen |
| Anmeldung | Benutzername + Passwort (EAP-MSCHAPv2) |
| Benutzername / Passwort | „Benutzername“ / „Passwort“ |
| CA-Zertifikat des Anbieters | die Datei „Zertifikat“ (`comodo.crt`; PEM oder DER). Leer = System-Zertifikate |

**Verbindung testen** verbindet einmal (IKE_SA_INIT, IKE_AUTH, erste Child-SA), zeigt die zugewiesene Tunnel-Adresse und den DNS-Server und trennt wieder – es wird nichts gespeichert. Danach **Uplink hinzufügen**; der Uplink startet sofort. In der Uplink-Liste trägt er das Kennzeichen **IPsec/IKEv2**, das Dashboard zeigt Adresse und Fehler. Beim Bearbeiten ist das Passwort maskiert; ein unverändertes Formular behält das gespeicherte Passwort.

## Einrichten per Shell oder Datei

Profil (`adguard-fra.ikev2`):

```ini
[IKEv2]
Server   = 169.150.209.168
RemoteID = dtpt-de-fra-16-xxxx.adguard.io
Username = …
Password = …
# CA = system            # statt eines eingebetteten Zertifikats
# MTU = 1400
# Ciphers = aes256gcm, chacha20poly1305, aes256cbc-sha256
-----BEGIN CERTIFICATE-----
…                         # optional: CA des Anbieters, eingebettet
-----END CERTIFICATE-----
```

```sh
mpvpn-pro -ipsec-add adguard-fra -ipsec-ca comodo.crt < adguard-fra.ikev2   # anlegen oder ersetzen, gilt sofort
```

`-ipsec-ca` nimmt PEM oder DER und ersetzt ein eingebettetes Zertifikat und eine Zeile `CA = system`.

**Zertifikate beim Import:** Überall, wo IKEv2 eingerichtet wird, lässt sich das Zertifikat des Anbieters als Datei übernehmen (`.crt`, `.cer`, `.der`, `.pem`; PEM und DER):

| Wo | Wie |
|---|---|
| Uplinks → Import | das Zertifikat einfach mit den `[IKEv2]`-Profilen auswählen oder hineinziehen – es wird in jedes IKEv2-Profil des Imports übernommen (ersetzt ein eingebettetes bzw. `CA = system`); die Vorschau zeigt je Profil „Zertifikat: aus der Datei / im Profil / System-Zertifikate“ |
| IPsec/IKEv2-Formular | Feld „CA-Zertifikat des Anbieters“ |
| Anbieter-Assistent (Surfshark → IPsec/IKEv2) | Text einfügen oder „Datei laden“ (DER wird im Browser nach PEM gewandelt) |
| Anbieter-Import (Windscribe, ExpressVPN, PureVPN …) | Zertifikatsdateien zwischen den Profilen werden wie beim Import übernommen |
| Shell | `-ipsec-add NAME -ipsec-ca datei` |

Beispiele: Surfshark `surfshark_ikev2.crt` (Manuelle Einrichtung → IKEv2), NordVPN `root.der`, AdGuard `comodo.crt`. API: `POST /api/uplinks/import` mit `ca` (Base64 der Datei) und `ca_name`; Code `ikev2conf.WithCA`. Mit PSK statt EAP: `PSK = …` und `LocalID = …` (die eigene Identität, die der Server erwartet).

Direkt in der Konfiguration (`uplinks:` in YAML bzw. Vault) geht dasselbe Profil als `conf: |`-Block; `local_ip` braucht es nicht, die Adresse vergibt der Server.

## Tests

- `internal/ikev2conf`: Parser (AdGuard-Felder, Fehlerfälle, IPv6 abgelehnt, keine privaten Schlüssel im Profil), Profil aus Formularfeldern inkl. DER→PEM, Maskierung.
- `internal/web`: Formular-API (Pflichtfelder, keine Zeilenumbruch-Injektion, Typ `ipsec` in der Liste, Passwort maskiert/erhalten). `internal/config`: Profil ohne `local_ip` gültig.
- UI-Test: Formular, Umschalten EAP/PSK, Verbindungstest mit Erfolg und Fehler, Anlegen.
- **Interop gegen strongSwan** (`sudo tests/ipsec-interop.sh`): strongSwan 5.9 als Server in einem eigenen Netz-Namespace (Userspace-ESP über `kernel-libipsec`), Zieldienst nur durch den Tunnel erreichbar. Geprüft: EAP-MSCHAPv2 mit CA als PEM und als DER, PSK, Ping und 2 MiB HTTP durch den Tunnel, Verbindungstest, Ablehnung mit dem richtigen Grund bei falschem Passwort („MSCHAPv2 failure“), falscher Server-ID („certificate is valid for vpn.test, not other.test“) und unbekannter CA („signed by unknown authority“), Wiederverbinden nach DELETE des Servers (ca. 1 s). Stand 09.11.2026: alle grün.
- **Live gegen AdGuard VPN** (09.11.2026, Router-Zugang IPsec/IKEv2, Frankfurt, CA `comodo.crt`, auf der Alpine-Box): Verbindungstest und Uplink erfolgreich – EAP-MSCHAPv2, ESP AES-256-CBC + HMAC-SHA2-256, Tunnel-Adresse aus 10.40.0.0/16, DNS 1.1.1.1 vom Server, RTT ~16 ms, Uplink „up“ und im Multipath-Betrieb neben WireGuard/OpenVPN.
