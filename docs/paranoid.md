# Paranoid-Modus

> Stand 08.11.2026. Ein Totmannschalter mit kurzer Frist, am Leben gehalten durch unauffälliges „Anklopfen“ von außen.

## Idee

Der normale Totmannschalter (Einstellungen → Totmannschalter) rechnet in Tagen und wird im Webinterface bestätigt. Der Paranoid-Modus ist für Leute, die die Box **aus der Ferne** am Leben halten wollen – im Takt von Minuten, Stunden oder Tagen:

- Ein Cronjob auf deinem Server, Handy (Termux) oder Laptop schickt regelmäßig ein Lebenszeichen: `mpvpn-pro -knock imaps://box.example`.
- Kommt innerhalb der Frist **kein gültiges** Lebenszeichen, löst die Box den Notfall aus: Kill-Switch hart zu, alle Uplinks getrennt; auf der RAM-Disk zusätzlich Schlüssel löschen und ausschalten.
- Kannst du den Cronjob nicht mehr ausführen lassen (Server weg, Zugang weg, festgehalten), stirbt die Box von selbst.

## Unauffällig

Das Lebenszeichen sieht für Beobachter wie normaler Verkehr aus:

| Protokoll | Port | Was auf der Leitung passiert |
|---|---|---|
| IMAPS | 993/tcp | TLS, Dovecot-Begrüßung, `LOGIN` schlägt fehl |
| IMAP | 143/tcp | wie oben ohne TLS |
| Submission | 587/tcp | Postfix-Begrüßung, `AUTH PLAIN` schlägt fehl |
| SMTP | 25/tcp | wie Submission |
| DNS | 53/udp | Anfrage nach einem Namen, Antwort NXDOMAIN |

Die Antwort ist mit und ohne gültigen Schlüssel **identisch** (inklusive der Verzögerung nach dem fehlgeschlagenen Login). Ob ein Lebenszeichen angekommen ist, sieht nur der Besitzer im Webinterface oder im Log.

Das Passwort bzw. der erste DNS-Namensteil ist ein Token: Zeit (8 Byte) + Zufall (8 Byte) + HMAC-SHA256 (16 Byte) mit dem gemeinsamen Schlüssel, Base32. Gültig ist es nur ±5 Minuten und nur einmal (Wiederholungen werden abgewiesen). Wer den Verkehr mitschneidet, kann es also nicht später erneut einspielen.

## Einrichten

1. Webinterface → Einstellungen → **Paranoid-Modus** → **Neuen Schlüssel erzeugen**. Der Schlüssel liegt verschlüsselt in der Admin-Datenbank (wie die Uplink-Schlüssel); alternativ `emergency.paranoid.key` in der Konfiguration.
2. Frist wählen (`15m`, `6h`, `2d`; 2 Minuten bis 3650 Tage), Anlaufzeit nach Neustart (Standard `10m`), Protokolle (Standard IMAPS + Submission), optional die Adresse, auf der gelauscht wird.
3. Hinter einem Router den Port an die Box weiterleiten (z. B. 993/tcp).
4. Auf dem Gerät, das klopfen soll (gleiches `mpvpn-pro`-Programm, Linux amd64/arm64):

   ```sh
   # einmal testen
   mpvpn-pro -knock imaps://box.example -knock-key '<SCHLÜSSEL>'
   # crontab -e: alle 5 Minuten (deutlich kürzer als die Frist)
   */5 * * * * MPVPN_KNOCK_KEY='<SCHLÜSSEL>' /usr/local/bin/mpvpn-pro -knock imaps://box.example >/dev/null 2>&1
   ```

   Andere Ports: `imaps://box:9993`, `submission://box`, `dns://box:53`. Schlüssel auch per Datei: `-knock-key-file`.
5. **Paranoid-Modus: An** → Übernehmen. Gilt sofort; die Frist beginnt in diesem Moment.

Das Dashboard zeigt in der Notfall-Karte „Paranoid-Modus: Lebenszeichen fällig in …“ mit dem letzten Absender.

## Was passiert, wenn das Lebenszeichen ausbleibt

Einstellbar unter „Wenn das Lebenszeichen ausbleibt“ (`emergency.paranoid.action`, Einstellung `paranoid_action`):

| Aktion | Wirkung |
|---|---|
| `lockdown` (Standard) – Totmannschalter auslösen | wie der Panik-Knopf: Kill-Switch zu, Uplinks getrennt; RAM-Disk: Schlüssel aus dem RAM löschen, ausschalten. Ein Neustart stellt alles wieder her. |
| `wipe` – **kompletter Wipe** | erst Lockdown, dann werden Konfiguration (auch `config.vault` und `vault.env`), Schlüssel, Admin-Datenbank, Backups, Zeitstempel und Log überschrieben und gelöscht (`/etc/mpvpn`, `/var/lib/mpvpn`, `/var/log/mpvpn.log`), danach schaltet die Box ab. Auf der RAM-Disk zusätzlich: der USB-Schlüssel wird zerstört (LUKS-Header gelöscht, Anfang überschrieben – nur ein Gerät mit MPVPN-Schlüssel-Label). **Unwiderruflich**, danach ist eine Neueinrichtung samt Lizenz-Aktivierung nötig. Das Programm selbst bleibt. |

Grenze beim Wipe auf normalen Installationen: Auf SSDs und USB-Sticks kann Überschreiben nicht jede alte Kopie eines Blocks erreichen. Wer das ausschließen will, betreibt die RAM-Disk (nichts liegt unverschlüsselt auf einem Datenträger) oder eine Vollverschlüsselung des Systems.

## Verhalten

- **Neustart:** Die Frist läuft weiter (Zeitstempel `paranoid.lastbeat` im Status-Verzeichnis). Nach einem Neustart gibt es höchstens die Anlaufzeit zusätzlich – wer die Box neu startet, gewinnt keine Zeit.
- **Ausschalten** löscht den Zeitstempel; späteres Einschalten beginnt eine neue Frist.
- **Neuer Schlüssel:** Der alte gilt sofort nicht mehr – Cronjobs vorher umstellen.
- **Ohne Schlüssel** bleibt der Modus aus (Fehlermeldung in der Karte).
- Ausgelöst wird **einmal**; danach hilft nur Dienst-Neustart bzw. Neustart der Box (wie beim Panik-Knopf). Steht die Frist dann schon ab, löst er nach der Anlaufzeit erneut aus, bis wieder geklopft wird.
- Port belegt (z. B. 53, wenn ein anderer DNS-Dienst läuft): steht als Fehler in der Karte, die anderen Protokolle laufen weiter.

## Grenzen

- Wer die Box vom Netz nimmt **und** sie weiterlaufen lässt, wird nach Ablauf der Frist trotzdem gestoppt – das ist gewollt. Wer sie stromlos macht, stoppt sie ohnehin; der Paranoid-Modus schützt dann über den RAM-Disk-Betrieb (nichts auf Platte).
- Netzausfall auf deiner Seite oder bei der Box löst ebenfalls aus. Frist und Klopf-Takt so wählen, dass ein paar verpasste Versuche nichts ausmachen.
- Die Uhr der Box muss stimmen (±5 Minuten).

## Von der Shell

```sh
mpvpn-pro -paranoid-new-key                       # neuen Klopf-Schlüssel erzeugen und ausgeben
mpvpn-pro -set paranoid_interval=6h -set paranoid_protocols=imaps,submission
mpvpn-pro -set paranoid_action=wipe               # oder lockdown
mpvpn-pro -set paranoid=yes                       # einschalten (sofort aktiv)
mpvpn-pro -get | grep paranoid
```

Der laufende Dienst übernimmt die Werte sofort (SIGHUP).

## Konfiguration

```yaml
emergency:
  paranoid:
    enabled: true
    interval: 6h          # 2m … 3650d
    start_grace: 10m
    protocols: [imaps, submission]   # imap, smtp, dns
    ports: { imaps: 993 }            # optional andere Ports
    bind: ""                          # IPv4-Adresse, leer = alle
    key: ""                           # leer = Schlüssel aus dem Webinterface / -paranoid-new-key
    action: lockdown                  # oder wipe (kompletter Wipe)
```

Im Webinterface heißen die Einstellungen `paranoid`, `paranoid_interval`, `paranoid_grace`, `paranoid_protocols`, `paranoid_bind` (`PUT /api/settings`, live). API: `GET /api/paranoid` (Status), `GET`/`POST /api/paranoid/key` (anzeigen/neu, im Audit-Log).

## Tests

- `internal/paranoid`: Token (falscher Schlüssel, Wiederholung, Zeitfenster, Müll), Anklopfen über alle fünf Protokolle gegen echte Listener, falscher Schlüssel zählt nicht, IMAP-Dialog sieht aus wie Dovecot und antwortet immer „Authentication failed“, Frist läuft ab → genau einmal ausgelöst, Neustart gibt nur die Anlaufzeit, Ausschalten löscht den Zeitstempel, ohne Schlüssel aus.
- UI-Test: Karte, Speichern live, Schlüssel zweistufig, Klopf-Befehl und Cron-Zeile, Dashboard-Frist.
