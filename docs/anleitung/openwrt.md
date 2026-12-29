# MPVPN auf dem OpenWrt-Router einrichten

> Für alle, die MPVPN direkt auf ihrem Router nutzen wollen. English: [openwrt-en.md](openwrt-en.md). Stand: 29. Dezember 2026.
>
> Getestet in Containern und auf einem virtuellen ARM-Router, **noch nicht auf echter Hardware**. Mach vorher ein Backup in LuCI (System → Backup / Firmware-Update) und plane Zeit ein, in der das Internet kurz ausfallen darf.

## 1. Passt mein Router?

- **OpenWrt 25.12** (empfohlen) oder 24.10. Für 24.10 gibt es keine Sicherheitsupdates mehr.
- Prozessor aarch64 (64-Bit-ARM) oder x86-64.
- 512 MB RAM für bis zu 5 Tunnel, 1 GB für bis zu 10. Rund 30 MB freier Speicherplatz.
- **GL.iNet:** nur mit einer Firmware auf Basis von OpenWrt 24.10 oder neuer. Die Standard-Firmware von Flint 2 und Beryl AX geht nicht.
- Kein mwan3, pbr oder GL.iNet-VPN-Dashboard daneben betreiben.

Halte die WireGuard-Dateien deines VPN-Anbieters bereit. OpenVPN und IPsec sind auf OpenWrt noch nicht getestet.

### Empfohlene Modelle

**Auf keinem dieser Geräte haben wir MPVPN schon getestet.** Die Auswahl beruht auf Prozessor, Arbeitsspeicher und darauf, dass es für das Gerät ein offizielles OpenWrt 25.12 gibt (geprüft mit 25.12.7).

| Modell | RAM | Tunnel | Gut für |
|---|---|---|---|
| **GL.iNet Beryl 7** (GL-MT3600BE) | 512 MB | bis 5 | klein, mit WLAN, auch unterwegs. **Erste Wahl bis 5 Tunnel** |
| **Keenetic Titan** (KN-1812) | 1 GB | bis 10 | zuhause, mit WLAN. **Erste Wahl bis 10 Tunnel** |
| **NanoPi R76S** mit 4 GB | 4 GB | 20 und mehr | WLAN nur über ein Zusatzmodul. **Erste Wahl für viele Tunnel** |
| **ASUS ZenWiFi BT8** | 1 GB | bis 10 | zuhause, mit WLAN, Umstieg auf OpenWrt aufwendiger |
| **Cudy WR3000P** | 512 MB | bis 5 | günstig, zuhause, mit WLAN, vorher Zwischenfirmware von Cudy einspielen |
| **Cudy TR3000** | 512 MB | bis 5 | günstigstes Gerät, unterwegs, vorher Zwischenfirmware von Cudy einspielen |
| **OpenWrt One** | 1 GB | bis 10 | zuhause, mit WLAN, OpenWrt ab Werk |
| **Banana Pi BPI-R4 Lite** | 2 GB | 20 und mehr | Platine für Bastler |
| **Mini-PC** mit x86-64 und zwei Netzwerkanschlüssen | ab 2 GB | 20 und mehr | viele Tunnel bei hohem Tempo |

Preise, Leistungsdaten und kommende Modelle zeigt der Vergleich auf [openwrt.mpvpn.dev](https://openwrt.mpvpn.dev). Ältere Modelle mit offiziellem OpenWrt 25.12 kommen weiterhin infrage, zum Beispiel GL.iNet Flint 2 (bis 10 Tunnel) und Beryl AX (bis 5).

Die Tunnelzahl richtet sich nach dem Arbeitsspeicher. Wie schnell ein Gerät damit ist, wissen wir erst nach Tests.

**Nicht geeignet:** Geräte mit 256 MB RAM oder weniger (auch Cudy WR3000H), mit MIPS- oder 32-Bit-ARM-Prozessor, und Geräte ohne offizielles OpenWrt 25.12, zum Beispiel GL.iNet Brume 3 (GL-MT5000), Cudy TR3600, GL.iNet Flint 3 (GL-BE9300) und Slate 7 (GL-BE3600).

**GL.iNet auf offizielles OpenWrt umstellen:** Lade beim [Firmware Selector](https://firmware-selector.openwrt.org) das Image „Sysupgrade“ für genau dein Modell und spiele es in der GL.iNet-Oberfläche unter System → Upgrade ein. Schalte dabei **„Einstellungen behalten“ aus**, sonst ist der Router danach womöglich nicht wie erwartet erreichbar. Danach findest du ihn unter `192.168.1.1`, das WLAN ist zunächst aus. Lade dir vorher auch die Original-Firmware für den Rückweg herunter.

## 2. Installieren

1. Verbinde dich per SSH mit dem Router: `ssh root@192.168.1.1` (Adresse anpassen).
2. Prüfe die Version: `cat /etc/openwrt_release`
3. Füge die Befehle für deine Version ein.

**OpenWrt 25.12**

```sh
B=https://openwrt.mpvpn.dev
wget -O /etc/apk/keys/mpvpn.pem $B/mpvpn.pem
echo "$B/25.12/$(cat /etc/apk/arch)/packages.adb" >> /etc/apk/repositories.d/customfeeds.list
apk update && apk add mpvpn
```

**OpenWrt 24.10**

```sh
B=https://openwrt.mpvpn.dev
wget -O /tmp/mpvpn.pub $B/mpvpn.pub && opkg-key add /tmp/mpvpn.pub
. /etc/openwrt_release
echo "src/gz mpvpn $B/24.10/$DISTRIB_ARCH" >> /etc/opkg/customfeeds.conf
opkg update && opkg install mpvpn
```

Bis hier ändert sich am Router nichts.

## 3. Starten und einrichten

```sh
uci set mpvpn.main.enabled=1 && uci commit mpvpn
service mpvpn start
service mpvpn setup_info
```

1. Der letzte Befehl zeigt Adresse und PIN des Assistenten. Kommt nichts, warte ein paar Sekunden und gib ihn noch einmal ein.
2. Öffne die Adresse im Browser eines Geräts im LAN. Der Browser warnt einmal vor dem selbst ausgestellten Zertifikat; der Fingerabdruck steht neben der PIN.
3. Vergib die Passwörter, speichere sie im Passwortmanager und füge mindestens einen Uplink ein.
4. Schalte die **Default-Route über MPVPN** ein, sonst laufen deine Geräte am VPN vorbei.
5. **Verschlüsseln & speichern.** MPVPN startet von selbst im VPN-Betrieb.

Firewall, DNS und IPv6 stellt MPVPN auf dem Router selbst ein. Geräte im LAN brauchen keine Änderung.

## 4. Prüfen

- Webinterface: `https://<Adresse des Routers>:8443`. War 8443 belegt, nimmt MPVPN den nächsten freien Port.
- Auf dem Router: `mpvpn-openwrt status`
- Auf einem Gerät im LAN: Eine Seite, die deine IP-Adresse anzeigt, muss die des VPN-Anbieters nennen.

Die Bedienung erklärt das [Benutzerhandbuch](benutzerhandbuch.md).

## 5. Aktualisieren

| | OpenWrt 25.12 | OpenWrt 24.10 |
|---|---|---|
| MPVPN | `apk update && apk upgrade mpvpn` | `opkg update && opkg upgrade mpvpn` |

**Firmware des Routers:** Wähle „Einstellungen behalten“. MPVPN startet danach mit den alten Einstellungen. Bis die Tunnel stehen, sind die Geräte im LAN offline. Damit die Paketverwaltung MPVPN wieder kennt, gib danach einmal `apk update && apk add mpvpn` ein (24.10: `opkg update && opkg install mpvpn`).

## 6. Wenn etwas nicht geht

| Problem | Abhilfe |
|---|---|
| Kein Internet, Router erreichbar | So arbeitet der Kill-Switch, wenn kein Tunnel steht. Uplinks im Webinterface prüfen, Protokoll: `logread -e mpvpn` |
| Nach langem Stromausfall steht kein Tunnel | Uhrzeit prüfen: LuCI → System → System → „Mit Browser synchronisieren“ |
| „Signature check failed“ oder „UNTRUSTED signature“ | Schlüssel fehlt: Befehle aus Schritt 2 wiederholen |
| Langsam mit vielen Tunneln | Der Arbeitsspeicher reicht nicht, weniger Uplinks verwenden |
| Sofort zurück ins normale Internet | `uci set mpvpn.main.enabled=0; uci commit mpvpn; service mpvpn stop; sleep 15; mpvpn-openwrt revert`. **Der Verkehr läuft danach ohne VPN.** |

## 7. Entfernen

`apk del mpvpn` (24.10: `opkg remove mpvpn`). Firewall, DNS und IPv6 des Routers stehen danach wieder wie vorher, der Verkehr läuft ohne VPN. Deine MPVPN-Daten bleiben in `/etc/mpvpn`.

Technische Einzelheiten, VLANs und alle Optionen: [docs/openwrt.md](../openwrt.md).
