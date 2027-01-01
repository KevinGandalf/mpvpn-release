# IPsec/IKEv2-Uplinks

> Stand 20.12.2026 (Post-Quantum: hybrider ML-KEM-Schlüsseltausch). Für Anbieter, die kein WireGuard herausgeben, aber IPsec/IKEv2-Zugänge – typisch für Router: AdGuard VPN, NordVPN, Proton, Surfshark, IPVanish …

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
| Verfahren | AES-256-GCM, ChaCha20-Poly1305, AES-256-CBC + HMAC-SHA2-256; PRF HMAC-SHA2-256; Diffie-Hellman X25519 oder MODP-2048, dazu **ML-KEM-768/1024** als zusätzlicher Schlüsseltausch (hybrid, Post-Quantum) |
| Server-Signatur | RSA (Methode 1) und RFC 7427 (RSA, RSA-PSS, ECDSA). **Nicht:** ECDSA nach RFC 4754 (Methoden 9–11) – Anbieter nutzen in der Regel RSA-Zertifikate |
| Betrieb | DPD, Rekey (IKE- und Child-SA), Wiederverbinden an Ort und Stelle |
| Grenzen | nur IPv4 (IPv6 bleibt auf MPVPN-Hosts aus), kein OCSP/CRL (CA im Profil festpinnen), keine IKE-Fragmentierung (RFC 7383) |

## Post-Quantum (hybrider Schlüsseltausch)

Die IKE-SA kann zusätzlich zu X25519 (bzw. MODP-2048) einen **ML-KEM**-Schlüsseltausch enthalten (FIPS 203, aus der Go-Standardbibliothek). Die Schlüssel bleiben geheim, solange *eines* der beiden Verfahren hält – auch gegen „jetzt mitschneiden, später mit einem Quantencomputer entschlüsseln“.

```
IKE_SA_INIT       SA (… X25519, ADDKE1 ML-KEM-768), KE X25519, N(INTERMEDIATE_EXCHANGE_SUPPORTED)
IKE_INTERMEDIATE  KE ML-KEM-768 (Schlüssel) → KE (Chiffrat)      Schlüssel werden neu abgeleitet
IKE_AUTH          AUTH deckt beide IKE_INTERMEDIATE-Nachrichten ab
```

- Standards: RFC 9370 (mehrere Schlüsseltausche, ADDKE), RFC 9242 (IKE_INTERMEDIATE), draft-ietf-ipsecme-ikev2-mlkem (ML-KEM in IKEv2, Transform-IDs 36/37).
- Die ESP-Schlüssel (Child-SAs) werden aus der hybriden IKE-SA abgeleitet und sind damit ebenfalls geschützt. Ein **Rekey der IKE-SA** läuft mit CREATE_CHILD_SA + IKE_FOLLOWUP_KE wieder mit ML-KEM – egal, ob MPVPN oder der Server ihn anstößt.
- Gegenstelle: **strongSwan ab 6.0** (`ke1_mlkem768` in den IKE-Proposals; ML-KEM über das `openssl`-Plugin mit OpenSSL ≥ 3.5 oder das `ml`-Plugin). Kommerzielle Anbieter (AdGuard, NordVPN, Surfshark, Proton …) bieten es derzeit nicht an – dort verbindet `auto` klassisch.

| Profil | Wirkung |
|---|---|
| `PQ = auto` (Standard) | ML-KEM wird angeboten, die klassischen Vorschläge stehen dahinter. Server ohne RFC 9370 verbinden klassisch. |
| `PQ = require` | nur hybride Vorschläge. Ohne ML-KEM beim Server keine Verbindung; Fehler „… did not accept the post-quantum key exchange“, Wiederholung höchstens alle 5 Minuten. Der Schalter **„PQ erzwingen“** am Uplink hat dieselbe Wirkung. |
| `PQ = off` | nur klassisch (wie vor Dezember 2026). |
| `KEM = mlkem768` (Standard) / `mlkem1024` | Parametersatz. ML-KEM-768 hält die IKE_INTERMEDIATE-Nachricht bei ~1250 Byte; mit ML-KEM-1024 sind es ~1640 Byte, die als IP-Fragmente laufen (IKE-Fragmentierung gibt es nicht). |

**Anzeige:** Dashboard-Abzeichen **PQ** / **kein PQ** wie bei OpenVPN, im Tooltip der Schlüsseltausch (`x25519+mlkem768`). `GET /api/status` liefert je IPsec-Uplink `group`, `pq`, `pq_mode`, `pq_required`; der Verbindungstest im Formular zeigt dasselbe. Log: `ipsec: connected … key_exchange=x25519+mlkem768 post_quantum=true`.

**Gegenstelle mit strongSwan 6** (Auszug `swanctl.conf`, eigener VPS):

```
connections {
	mpvpn {
		version = 2
		proposals = aes256gcm16-prfsha256-x25519-ke1_mlkem768   # ke1_mlkem768-ke1_none: ML-KEM optional
		pools = pool4
		local  { auth = psk  id = vpn.example.net }
		remote { auth = psk  id = box@example.net }
		children { net { local_ts = 0.0.0.0/0  esp_proposals = aes256gcm16 } }   # ohne ke1: Child-SAs kommen aus der hybriden IKE-SA
	}
}
```

Additional Key Exchanges für Child-SAs (PFS mit `ke1_…` in `esp_proposals`) unterstützt MPVPN nicht – dort `esp_proposals` ohne `ke1` lassen.

## Einrichten im Webinterface

**Uplinks → + Uplink → „IPsec/IKEv2-Uplink einrichten“**

| Feld | AdGuard VPN (Konto → Router konfigurieren → Protokoll IPsec/IKEv2) |
|---|---|
| Server (IP-Adresse oder Name) | „IP-Adresse“ |
| ID des Servers (Remote-ID) | „ID des externen Servers“ (z. B. `…-de-fra-….adguard.io`) – wird mit dem Zertifikat abgeglichen. Fehlen ID und CA-Zertifikat, muss das Zertifikat auf die Server-Adresse ausgestellt sein (sonst könnte sich jeder mit irgendeinem öffentlichen Zertifikat als Server ausgeben) |
| Anmeldung | Benutzername + Passwort (EAP-MSCHAPv2) |
| Benutzername / Passwort | „Benutzername“ / „Passwort“ |
| CA-Zertifikat des Anbieters | die Datei „Zertifikat“ (`comodo.crt`; PEM oder DER). Leer = System-Zertifikate |
| Post-Quantum / ML-KEM | automatisch (Standard), erzwingen oder aus; ML-KEM-768 oder -1024 – siehe oben |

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
# PQ = auto              # Post-Quantum: auto | require | off
# KEM = mlkem768         # oder mlkem1024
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
- **Post-Quantum-Interop** (`tests/ipsec-pq-interop.sh`, Docker): strongSwan 6.0.4 (Ubuntu 26.04, ML-KEM über OpenSSL 3.5.5, Userspace-ESP per kernel-libipsec) als Server. Geprüft: ML-KEM-768 mit `require` und `auto`, ML-KEM-1024, jeweils Ping und 2 MiB HTTP durch den Tunnel und das Abzeichen; `auto` gegen einen Server ohne ML-KEM verbindet klassisch, `require` und der Schalter „PQ erzwingen“ lehnen mit Grund ab; IKE-Rekey vom Server (alle 10 s, CREATE_CHILD_SA + IKE_FOLLOWUP_KE) und von MPVPN aus, ohne Wiederverbindung. Dazu `tests/ipsec-interop.sh` gegen strongSwan 5.9 (kennt RFC 9370 nicht): alle Fälle mit `PQ = auto` grün, also klassischer Rückfall. Stand 20.12.2026: alle grün. Auf einem Kernel ohne IPv6 lädt das Skript `tests/ipsec-pq/no6.c` vor (libipsec braucht sonst einen IPv6-Socket).
- **Live gegen AdGuard VPN** (09.11.2026, Router-Zugang IPsec/IKEv2, Frankfurt, CA `comodo.crt`, auf der Alpine-Box): Verbindungstest und Uplink erfolgreich – EAP-MSCHAPv2, ESP AES-256-CBC + HMAC-SHA2-256, Tunnel-Adresse aus 10.40.0.0/16, DNS 1.1.1.1 vom Server, RTT ~16 ms, Uplink „up“ und im Multipath-Betrieb neben WireGuard/OpenVPN.
