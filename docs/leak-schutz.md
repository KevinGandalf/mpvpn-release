# Leaks an der Box vorbei: IPv6, DNS, WebRTC

Was durch MPVPN läuft, ist dicht, auch wenn der VPN-Anbieter selbst es nicht ist: DNS geht in den Tunnel, STUN/WebRTC auch, IPv6 wird verworfen, und bei einem Ausfall sperrt der Kill-Switch. Übrig bleiben Wege, die **gar nicht erst über die Box führen**. Dafür gibt es eine Warnung und einen Test pro Gerät.

| Leck | Ursache | MPVPN | Abhilfe |
|---|---|---|---|
| IPv6 | Der Router im selben Netz verteilt IPv6; Geräte gehen damit direkt hinaus | warnt | IPv6 im Router ausschalten, oder Geräte in ein VLAN hinter MPVPN |
| DNS | Im Gerät steht der Router als DNS-Server; im selben Netz fragt es ihn ohne die Box. Oder der Browser benutzt eigenes DNS (DoH) | Test pro Gerät | DNS-Server = IP der Box (MPVPNs DHCP macht das), „sicheres DNS“ im Browser aus |
| WebRTC, echte IP | Das Gerät benutzt MPVPN nicht als Gateway, oder eine Regel mit Ziel `direct` trifft den STUN-Server (`**.google.com` gilt auch für `stun.l.google.com`) | Test pro Gerät | Gateway = IP der Box, Regel enger fassen |
| WebRTC, lokale IP | Der Browser verrät z. B. `192.168.1.20` | Test zeigt es an | nur im Browser zu verhindern; verrät den Anschluss nicht |

## Warnung: Router verteilt IPv6

Im Gateway-Betrieb (`tun.capture_default_route`) hört MPVPN in LAN und VLANs auf Router-Advertisements (ICMPv6 Typ 134). Es warnt, wenn ein Router eine Standardroute mit öffentlichen Adressen verteilt (**Internet über IPv6**) oder einen DNS-Server (**DNS-Server**, auch ohne IPv6-Internet: Geräte fragen dann diesen statt MPVPN).

- **Wo:** Dashboard, Menüpunkt **Leak-Test**, Log, `mpvpn-pro -ipv6-check` (Rückgabewert 2 bei Fund).
- **Wann:** Router melden sich von selbst alle paar Minuten und immer, wenn ein Gerät ins Netz kommt. Sofort: **Jetzt prüfen**.
- **IPv6 bleibt auf der Box aus.** Gelauscht wird auf einem Paket-Socket, dafür braucht die Box keine IPv6-Adresse. Nur „Jetzt prüfen“ und `-ipv6-check` senden ein Paket: eine Router-Anfrage ins lokale Netz.
- **Ausblenden:** je Router, z. B. wenn in dem Netz keine Geräte sind. Ein anderer Router wird wieder gemeldet.
- Schaltest du IPv6 im Router aus, verschwindet die Warnung, sobald er sich abmeldet, sonst nach spätestens drei Stunden.

MPVPN kann den Router nicht hindern, IPv6 zu verteilen, und sendet auch keine Gegen-Advertisements.

## Leak-Test pro Gerät

`https://IP-DER-BOX:8443/leaktest` auf dem Gerät öffnen, **Test starten**.

- **IPv6:** Der Browser versucht, je eine IPv6-Adresse von Cloudflare und Google zu erreichen.
- **DNS:** Der Browser schlägt vier Zufallsnamen unter `leaktest.mpvpn.internal` nach. MPVPN sieht, wie viele ankommen: alle = dicht, keiner = das Gerät fragt woanders, einige = wahrscheinlich ein zweiter DNS-Server. Was bei MPVPN ankommt, verlässt die Box nicht.
- **WebRTC:** Der Browser fragt die STUN-Server von Google und Cloudflare nach seiner öffentlichen Adresse. MPVPN vergleicht sie mit der Adresse deines Anschlusses.

Grenzen: Der Test gilt für **diesen Browser**, nicht für andere Apps. Vergibt dein Anbieter pro Verbindung wechselnde Adressen (CGNAT), kann der Vergleich bei WebRTC eine echte Adresse verfehlen – die angezeigte Adresse dann selbst prüfen.

**Zugriff:** Die Seite braucht keine Anmeldung, damit sie auf jedem Gerät geht. Sie zeigt einem Gerät nur etwas über sich selbst und nie die Internet-Adresse des Anschlusses. Sie liegt auf dem Port des Webinterfaces: Ist das auf Admin-VLANs oder den Management-Tunnel beschränkt, erreichen andere Geräte auch den Test nicht. Die Ergebnisse (IP, Zeit, Befund, höchstens 256 Geräte) stehen nur im Arbeitsspeicher; mit `logging.no_log` werden sie nicht aufgehoben.

## RAM-Disk

Auf dem RAM-Disk-Image sind Warnung und Geräte-Test vorerst abgeschaltet.

## Technik

`internal/ipv6ra` (Router-Advertisements), `internal/dns/probe.go` (DNS-Test), `internal/web/leakdevapi.go` und `spa_leak.go`, `cmd/mpvpn/ipv6watch.go`.
