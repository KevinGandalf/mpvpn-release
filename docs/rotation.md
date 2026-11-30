# Rotation – VPN-Verbindungen wechseln

> Stand 08.11.2026. Teil des Arbeitspakets Netz-Fingerprint.

## Idee

Wer den Verkehr einer Box länger beobachtet, sieht sonst immer dieselben VPN-Server – ein stabiler Fingerabdruck. Die Rotation wechselt regelmäßig, **über welche VPN-Verbindungen** die Box nach außen geht:

- **Pool:** eine Auswahl von Uplinks (leer = alle). Davon sind immer nur **N gleichzeitig** aktiv, die anderen *ruhen* bis zum nächsten Wechsel. Uplinks außerhalb des Pools werden nie angefasst.
- **Wechseln nach einzelnen Uplinks oder ganzen Anbietern:** Uplinks werden nach Anbieter gruppiert (Namensanfang bis zum ersten `-`: `mullvad-fra` → `mullvad`; je Uplink änderbar). Mit „ganzen Anbietern“ gehen alle Uplinks einer Gruppe gemeinsam an und aus, N zählt dann Anbieter.
- **N = 0:** alle Uplinks im Pool bleiben aktiv (volles Multipath), gewechselt werden nur die Server.
- **Server-Wechsel:** Bei WireGuard-Uplinks kann zusätzlich der Server desselben Anbieters gewechselt werden (alternative Server, siehe unten).
- **Von Hand** („Jetzt rotieren“, `mpvpn-pro -rotate`) oder **automatisch** im festen Abstand mit ±10 % Zufall, damit der Takt selbst kein Muster bildet.
- **Reihenfolge:** zufällig (nie zweimal dieselbe Auswahl hintereinander) oder der Reihe nach.

Jeder Wechsel wird sofort angewendet (wie Speichern eines Uplinks): neue Tunnel hoch, alte runter, Kill-Switch bleibt durchgehend zu. Verlauf der letzten Wechsel steht im Webinterface (nur im RAM).


## Webinterface

Menüpunkt **Rotation**:

1. **Status:** „Aktiv: … (k von n im Pool). Die übrigen ruhen bis zum nächsten Wechsel.“
2. **Einstellungen:** Rotation einschalten, Wechseln nach (einzelnen Uplinks / ganzen Anbietern), wie viele gleichzeitig aktiv (0 = alle), Wechsel auslösen (von Hand / automatisch nach Zeit, dann Abstand `30m`, `6h`, `1d`, mindestens 5 Minuten), Reihenfolge, Server mitwechseln. Darunter der **Pool nach Anbietern gruppiert**: Häkchen je Uplink oder für die ganze Gruppe, Status je Uplink (aktiv / ruht / nicht im Pool), Gruppe änderbar. Speichern gilt sofort.
3. **Alternative Server:** pro WireGuard-Uplink eine Zeile je Server: `ÖFFENTLICHER-SCHLÜSSEL, adresse:port`. Der private Schlüssel und die Adresse des Uplinks bleiben gleich – das passt bei Anbietern, deren Konto auf allen Servern gilt (Mullvad, IVPN, Proton, Surfshark …).
4. **Jetzt rotieren** wechselt sofort.

Beispiele: *vier Uplinks, immer zwei aktiv* → N = 2, einzelne Uplinks. *Anbieter tageweise wechseln* → ganze Anbieter, N = 1, automatisch `1d`. *Multipath behalten, nur Server tauschen* → N = 0 und alternative Server eintragen.

OpenVPN-Uplinks wechseln ihren Server selbst: mehrere `remote`-Zeilen mit `remote-random` im Profil.

## Shell und Konfiguration

```sh
mpvpn-pro -set rotation=yes -set rotation_mode=auto -set rotation_interval=6h
mpvpn-pro -set rotation_pool=mullvad-fra,ivpn-ams,proton-ch -set rotation_active=1
mpvpn-pro -set rotation_order=random -set rotation_endpoints=yes
mpvpn-pro -set rotation_unit=provider -set rotation_groups=vps-1=eigene,vps-2=eigene
mpvpn-pro -rotate          # jetzt wechseln (Signal an den laufenden Dienst)
mpvpn-pro -rotation-servers mullvad-fra               # alternative Server anzeigen (* = aktuell)
mpvpn-pro -rotation-servers mullvad-fra < server.txt  # setzen (Zeile: PUBKEY, host:port; leere Eingabe entfernt sie)
mpvpn-pro -get | grep rotation
```

```yaml
rotation:
  enabled: true
  mode: auto            # manual (Standard) | auto
  interval: 6h          # auto: Abstand, ±10 % Zufall, mindestens 5m
  pool: [mullvad-fra, ivpn-ams, proton-ch]   # leer = alle Uplinks
  active: 1             # gleichzeitig aktiv (0 = alle, nur Server wechseln)
  unit: uplink          # uplink | provider (ganze Anbieter-Gruppen)
  groups: {}            # z. B. {vps-1: eigene} – sonst Namensanfang
  order: random         # random | sequential
  endpoints: true       # WireGuard-Server mitwechseln
```

Alternative Server direkt im WireGuard-Profil (Abschnitt wird von wg-quick-Tools ignoriert):

```ini
[Rotation]
Peer = PUBKEY1=, 185.0.0.1:51820
Peer = PUBKEY2=, 185.0.0.2:51820
Current = 0
```

API: `GET /api/rotation` (Status, Uplinks mit Servern), `POST /api/rotation/now`, `PUT /api/rotation/peers` (`{"id":1,"peers":"PUBKEY, host:port\n…"}`); Einstellungen über `PUT /api/settings` (`rotation`, `rotation_mode`, `rotation_interval`, `rotation_pool`, `rotation_active`, `rotation_order`, `rotation_endpoints`, `rotation_unit`, `rotation_groups`).

## Grenzen

- Mindestens einer der rotierten Uplinks muss funktionieren; sonst greift wie immer der Kill-Switch (kein Verkehr am VPN vorbei).
- Laufende Verbindungen (z. B. Downloads) über einen abgeschalteten Uplink brechen beim Wechsel ab. Für Dauerverbindungen den Abstand groß wählen oder Regeln auf Uplinks außerhalb des Pools legen.
- Eigene VPS-Server mehrerer Anbieter rotieren: kommt mit dem VPS-Server-Modus.

## Tests

- `internal/rotation`: der Reihe nach / zufällig (Auswahl wechselt immer, Uplinks außerhalb des Pools unberührt), ausgeschaltet kein Wechsel, Server-Wechsel im `[Rotation]`-Abschnitt inkl. Umlauf, automatischer Wechsel.
- `internal/web`: API (Server speichern, falsche Zeile abgewiesen, Jetzt rotieren schaltet Uplinks).
- UI-Test: Menüpunkt, Status, Pool/Einstellungen live, leerer Pool abgewiesen, Jetzt rotieren, Server-Editor.
