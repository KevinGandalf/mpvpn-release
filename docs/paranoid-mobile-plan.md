# Paranoid-Modus: Lebenszeichen vom Handy (Umsetzungsplan)

> Stand 08.11.2026. Planungsdokument, **keine Implementierung**. Es baut auf dem
> bereits vorhandenen, serverseitig vollständigen Paranoid-Modus auf
> (`internal/paranoid/`, `docs/paranoid.md`) und beschreibt, wie ein
> Lebenszeichen zuverlässig und unauffällig aus der Ferne gesendet werden kann
> – vom Handy, von einem Relay oder direkt gegen die Box.

## 0. Worum es geht

Der Paranoid-Modus ist ein Totmannschalter mit kurzer Frist. Kommt innerhalb
der Frist kein gültiges „Anklopfen" (Knock), löst die Box den Notfall aus
(Kill-Switch zu, Uplinks runter; auf der RAM-Disk zusätzlich Schlüssel löschen
und ausschalten). **Ein Fehlalarm bedeutet Selbstzerstörung.** Jede hier
bewertete Option wird deshalb nicht nur nach „sendet sie ein Lebenszeichen?",
sondern nach „wie oft versagt sie unbeabsichtigt?" beurteilt.

Der Knock-Weg existiert bereits als `mpvpn-pro -knock` (Linux amd64/arm64) im
Cronjob. Was fehlt, ist eine robuste Anbindung für Geräte, die **kein** Linux
mit Cron sind – allen voran das Handy.

Die zentrale Erkenntnis dieses Plans (siehe §3): Das „Handy-Problem" lässt sich
weitgehend umgehen, indem der **Takt vom Gerät entkoppelt** wird. Das Gerät
muss nur einen simplen Auslöser bedienen; die Zuverlässigkeit holen wir uns aus
mehreren unabhängigen Quellen und aus einem Takt, der deutlich kürzer ist als
die Frist.

---

## 1. IST-Stand aus dem Code (verbindliche Grundlage für einen App-Client)

Damit ein Handy-Client das Lebenszeichen **ohne** das Go-Binary nachbauen kann,
ist hier das Draht-Format exakt so dokumentiert, wie es
`internal/paranoid/token.go` erzeugt und `check()` prüft.

### 1.1 Das Knock-Token (Byte-für-Byte)

Erzeugt in `Token(key []byte, now time.Time)`:

```
Rohdaten = 32 Byte, Aufbau:
  Byte  0.. 7  (8)  Unix-Zeit in Sekunden, big-endian uint64  (now.Unix())
  Byte  8..15  (8)  Zufall (crypto/rand)                       (nonce)
  Byte 16..31 (16)  HMAC-SHA256(key, Rohdaten[0..15])[0..15]   (erste 16 Byte)
```

- **HMAC:** `HMAC-SHA256` über **genau die ersten 16 Byte** (Zeit ‖ Nonce) mit
  dem gemeinsamen Schlüssel. Es werden nur die **ersten 16 Byte** des 32-Byte-
  HMAC-Ergebnisses übernommen.
- **Kodierung:** Die vollen 32 Byte werden mit **Base32 (RFC 4648, Standard-
  Alphabet, ohne Padding)** kodiert und anschließend **klein geschrieben**
  (`strings.ToLower`). Ergebnis: **52 Zeichen** `[a-z2-7]`.
- Das ist gleichzeitig ein gültiges Passwort, eine SASL-Credential und ein
  DNS-Label.

Der Schlüssel (`KeySize = 32` Byte) wird als **Base64** gespeichert/eingegeben
(`NewKey`, `ParseKey`); `ParseKey` akzeptiert mindestens 16 Byte. Ein App-Client
bekommt also denselben Base64-Schlüssel wie der Cronjob und dekodiert ihn zu
Rohbytes, bevor er HMAC rechnet.

**Pseudocode für den Client (plattformunabhängig):**

```
raw = bytes(32)
putUint64BE(raw[0:8], floor(currentUnixSeconds()))
raw[8:16]  = secureRandom(8)
mac        = HMAC_SHA256(key=base64decode(SCHLUESSEL), msg=raw[0:16])
raw[16:32] = mac[0:16]
token      = lowercase(base32_std_nopad(raw))     // 52 Zeichen
```

### 1.2 Prüfung und Gültigkeit (Server, `verifier.check`)

- **Dekodierung:** Token in Großbuchstaben wandeln, Base32 dekodieren, muss
  **genau 32 Byte** ergeben, Schlüssel darf nicht leer sein.
- **HMAC-Prüfung:** `HMAC-SHA256(key, raw[0:16])[0:16]` muss konstanter Zeit
  (`hmac.Equal`) gleich `raw[16:32]` sein.
- **Zeitfenster:** `MaxSkew = 5 Minuten`. Gültig ist das Token nur, wenn
  `|now − ts| ≤ 5min` (sowohl zu alt als auch zu weit in der Zukunft wird
  abgelehnt). **Konsequenz für das Handy: die Geräteuhr muss auf ±5 min stimmen
  (NTP/automatische Zeit).**
- **Replay-Schutz:** Die 8-Byte-Nonce wird gemerkt; ein zweites Token mit
  gleicher Nonce innerhalb von `2·MaxSkew` (10 min) wird abgelehnt. Alte
  Einträge werden nach `2·MaxSkew` vergessen. **Konsequenz: jeder Knock braucht
  eine frische Nonce; dasselbe Token zweimal zu senden zählt nur einmal.** Zwei
  unabhängige Knock-Quellen stören sich nicht, weil jede ihr eigenes Token mit
  eigener Nonce erzeugt.

### 1.3 Die fünf Tarn-Protokolle (`internal/paranoid/listen.go`)

| Protokoll | Port | Verhalten auf der Leitung | Wo steht das Token |
|---|---|---|---|
| IMAPS | 993/tcp | TLS, Dovecot-Begrüßung, `LOGIN` schlägt **immer** fehl | Passwort im `LOGIN`, oder SASL-PLAIN bei `AUTHENTICATE` |
| IMAP | 143/tcp | wie IMAPS, ohne TLS | dito |
| Submission | 587/tcp | Postfix-Begrüßung, `AUTH PLAIN` schlägt **immer** fehl | SASL-PLAIN-Passwortfeld |
| SMTP | 25/tcp | wie Submission | dito |
| DNS | 53/udp | Anfrage, Antwort **immer** NXDOMAIN | erstes Label des Namens |

Die Antwort ist **mit und ohne** gültiges Token identisch (inklusive der
~1 Sekunde Verzögerung nach dem fehlgeschlagenen Login). Ein Mitlauscher sieht
nur einen gescheiterten Mail-Login bzw. einen nicht existierenden Namen. Ob ein
Lebenszeichen ankam, sieht ausschließlich der Besitzer (`GET /api/paranoid`
oder Log).

### 1.4 Ein Protokoll-Knock genau nachgebaut: IMAPS (993)

So spricht `internal/paranoid/knock.go` IMAP/IMAPS; so muss ein App-Client es
nachbilden. `box.example` und Port sind Beispiele, `user` ist frei (Standard
`info`; der Server ignoriert den Benutzernamen und prüft nur das Passwort).

```
# TLS-Verbindung zu box.example:993 öffnen (self-signed akzeptiert;
# Authentizität kommt vom HMAC-Token, nicht vom Zertifikat)
S: * OK [CAPABILITY ...] Dovecot ready.
C: a1 LOGIN info <52-Zeichen-Token>\r\n
S: a1 NO [AUTHENTICATIONFAILED] Authentication failed.   (nach ~1 s)
C: a2 LOGOUT\r\n
```

- Der Client **wartet auf die Begrüßungszeile**, schickt dann die `LOGIN`-Zeile
  mit `<tag> LOGIN <user> <token>`, wartet auf eine Zeile, die mit dem Tag
  (`a1 `) beginnt, und schickt `a2 LOGOUT`. Ein `AUTHENTICATIONFAILED` ist der
  **Normalfall** und bedeutet **nicht**, dass der Knock scheiterte – der Server
  antwortet immer so.
- Für IMAP (143) identisch, nur ohne TLS.
- Variante SASL-PLAIN (`AUTHENTICATE`/`AUTH PLAIN`): Base64 von
  `"\0" + user + "\0" + token` als Credential; serverseitig geprüft in
  `checkPlain` (Aufteilung an `\x00`, drittes Feld ist das Token).

**SMTP/Submission (25/587), kompakt:** Begrüßung lesen → `EHLO mail` → auf
`250 ` warten → `AUTH PLAIN <base64("\0user\0token")>` → auf eine `5xx`-Zeile
warten → `QUIT`.

**DNS (53/udp), kompakt:** A-Query nach `<token>.mail.example.org.` senden; der
Server wertet nur das **erste Label** als Token und antwortet NXDOMAIN. Für
Mobil-Automatisierung ist DNS oft am einfachsten, weil keine TLS-/SMTP-
Bibliothek nötig ist – aber mobile Netze/Resolver können DNS umschreiben, was es
unzuverlässiger macht (siehe §3).

### 1.5 Frist-, Grace- und Auslöse-Logik (`internal/paranoid/guard.go`)

- **Frist (`deadline`)** = der **spätere** von `lastBeat + interval` und
  `started + start_grace`. Ein gültiger Knock setzt `lastBeat = now` und
  schreibt den Zeitstempel `paranoid.lastbeat` ins Status-Verzeichnis.
- **Neustart:** `lastBeat` wird aus dem Stempel gelesen (`resumed`); die Frist
  läuft weiter, es kommt höchstens `start_grace` dazu. Ein Reboot kauft also
  keine Zeit.
- **Einschalten** (frisch) startet eine neue Frist (`lastBeat = now`,
  `last_from = "switched on"`). **Ausschalten** löscht den Stempel.
- **Auslösung** passiert **genau einmal** (`fired`), wenn
  `enabled && !fired && lastBeat gesetzt && now > deadline`. Der Timer prüft
  alle 5 s (`tick`) bzw. sofort bei jedem Knock (`wake`).
- **Grenzen laut `docs/paranoid.md`:** Netzausfall auf beiden Seiten löst aus
  (gewollt); Uhr muss ±5 min stimmen; Frist/Takt so wählen, dass ein paar
  verpasste Versuche nichts ausmachen.

**Wichtig fürs Design:** Der Server kennt heute **keinen** „Soft-Miss"-Zähler
und **keine** Frühwarnung. Er hat nur die harte Frist und `GET /api/paranoid`
mit `deadline`. Alle Robustheit muss also heute aus **Takt ≪ Frist** und
**mehreren Quellen** kommen (siehe §3); ein optionaler Soft-Miss-Zähler wäre
eine Server-Ergänzung (§4).

---

## 2. Der Lösungsraum: wer sendet das Lebenszeichen?

Grundsätzlich gibt es drei Orte, an denen der Takt entstehen kann. Die zweite
Variante ist der Kern der Rückfrage des Nutzers und verdient besondere Beachtung.

1. **Gerät sendet aktiv an die Box** (klassischer Knock vom Handy/Laptop/Server).
2. **Box erreicht sich selbst / wird lokal getriggert** – eine erreichbare Seite
   bzw. ein lokaler Scheduler auf oder bei der Box, sodass gar kein entferntes
   Gerät zuverlässig laufen muss.
3. **Relay sendet stellvertretend** (ein VPS klopft per Cron; das Handy pflegt
   nur noch den Relay).

Die folgenden Optionen füllen diesen Raum.

---

## 3. Optionen fürs Handy und Umfeld (Bewertung)

Bewertet nach **Zuverlässigkeit × Aufwand × Unauffälligkeit** und – wegen des
Totmannschalters – nach **Fehlalarm-Risiko**.

### Option A - Termux auf Android mit `termux-job-scheduler`

- **Wie:** Termux + `mpvpn-pro` (arm64-Binary läuft unter Android/Linux) oder
  ein kleines Knock-Skript. Takt nicht per `cron` (unter Doze unzuverlässig),
  sondern per `termux-job-scheduler` (nutzt Androids `JobScheduler`, Doze-
  tauglich). Reboot-Persistenz über Termux:Boot.
- **Zuverlässigkeit:** mittel–hoch, aber abhängig von aggressivem Akku-
  Management einzelner Hersteller (einige killen Termux). Mindestintervall des
  JobSchedulers ~15 min.
- **Aufwand:** S–M (keine eigene App; Einrichtung am Gerät manuell, nichts für
  Laien).
- **Unauffälligkeit:** hoch auf der Leitung (echter Knock). Auf dem Gerät ist
  Termux sichtbar installiert.
- **Fehlalarm-Risiko:** mittel (Hersteller-Akku-Killer, App vom Nutzer beendet).
- **Eignung:** Gut als **eine** von mehreren Quellen, nicht als alleinige.

### Option B - Eigenständige native Mini-App

- **Android:** `WorkManager` mit `PeriodicWorkRequest` (Minimum 15 min),
  reboot-persistent über einen `BOOT_COMPLETED`-Receiver, plus Bitte um
  Ausnahme von der Akku-Optimierung (`REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`).
  Der Worker baut das Token nach §1.1 und spricht ein Protokoll nach §1.4.
  - Zuverlässigkeit: hoch (WorkManager ist der robusteste Android-Weg), bei
    Akku-Optimierungs-Ausnahme sehr hoch. Fehlalarm-Risiko: niedrig–mittel.
    Aufwand: M (echte App, Store/Sideload, Pflege).
- **iOS:** `BGAppRefreshTask` / `BGProcessingTask`. **Harte Grenze:** iOS
  entscheidet selbst, **ob und wann** eine Background-Task läuft (abhängig von
  Nutzungsmuster, Laden, WLAN); **garantierte** Intervalle gibt es nicht. Als
  **alleiniger** Trigger für einen Totmannschalter ist das **ungeeignet** –
  siehe Option D. Reine Shortcuts-Automationen „zu Uhrzeit" können je nach
  iOS-Version eine Nutzerbestätigung verlangen und sind damit nicht unbeaufsichtigt.
  - Zuverlässigkeit als alleiniger Takt: niedrig. Aufwand: M–L. Fehlalarm-Risiko
    als alleiniger Takt: **hoch**.
- **Eignung:** Android-App gut als Hauptquelle; iOS-App nur als **Komfort-
  Zusatz**, nie als einzige Quelle.

### Option C - Indirektes Triggern über ein Relay/VPS (empfohlene Basis)

- **Wie:** Ein kleiner, immer laufender VPS (oder der ohnehin geplante VPS-
  Server-Modus) führt `mpvpn-pro -knock …` per Cron im kurzen Takt aus. Das
  Handy muss dann gar nicht mehr im Minutentakt zuverlässig funken; es pflegt
  nur noch den Relay (z. B. „verlängere die Erlaubnis um 24 h"). Passt zum
  bestehenden Linux/Alpine/OpenRC-Cron-Weg.
- **Zuverlässigkeit:** hoch (Server läuft rund um die Uhr, echter Cron ohne Doze).
- **Aufwand:** S–M (ein VPS, eine Cron-Zeile; optional ein „Erlaubnis-Fenster").
- **Unauffälligkeit:** hoch auf der Leitung.
- **Fehlalarm-Risiko:** niedrig für den Takt selbst; verlagert das Risiko auf
  „Handy pflegt den Relay rechtzeitig", was aber mit großzügigem Fenster
  (Stunden/Tage) unkritisch ist.
- **Achtung Bedrohungsmodell:** Der Relay ist eine zusätzliche Fernsteuerung.
  Wer den Relay kontrolliert, hält die Box am Leben. Der Schlüssel liegt dann
  auf dem VPS – das ist eine bewusste Abwägung (Komfort vs. Angriffsfläche).
- **Eignung:** Sehr gute **Basis-/Hauptquelle**, Handy als bequemer „Dead-Man
  über dem Dead-Man".

### Option D - Warum reiner iOS-`BGAppRefreshTask` als alleiniger Trigger untauglich ist

iOS gibt **keine** Zusage über Ausführungszeitpunkte von Background-Refresh.
Faktoren: Nutzungsmuster, Ladezustand, Low-Power-Mode, WLAN-Verfügbarkeit, und
das System drosselt selten genutzte Apps bis auf „quasi nie". Für einen
Totmannschalter, dessen Fehlalarm Selbstzerstörung ist, heißt „vielleicht in den
nächsten Stunden" = **inakzeptabel**. iOS darf nur eine **ergänzende**,
nicht die **tragende** Quelle sein (oder man verlässt sich auf eine Nutzer-
getriggerte Shortcut plus eine der robusten Quellen A/C/F).

### Option E - Auf der Box erreichbare Seite + lokaler/entfernter Scheduler (Rückfrage des Nutzers)

> Direkte Antwort auf „Was wäre, wenn wir auf MPVPN eine solche Seite ablegen
> und der User sie per Router erreichbar macht – umgeht das nicht das
> Handy-Problem? Dann bräuchten wir nur einen Scheduler."

**Teils ja – mit einer wichtigen Unterscheidung.** Es gibt zwei Lesarten:

**E1 – Scheduler läuft auf der Box selbst, Box klopft bei sich:**
Das würde den Totmannschalter **aushebeln**. Der Sinn ist gerade, dass das
Lebenszeichen von **außerhalb** kommt: Wer die Box festhält/vom Netz nimmt,
soll sie **nicht** am Leben halten können. Ein Self-Knock liefe auch dann
weiter, wenn der Besitzer längst keinen Zugriff mehr hat. **Nicht empfehlen**
als Ersatz; allenfalls als lokaler Test.

**E2 – erreichbare Knock-Seite auf der Box, getriggert von außen durch einen
simplen Scheduler:** Das ist sinnvoll und löst tatsächlich das „Handy-Problem",
**weil** es die kryptografische Komplexität von der Mobil-Seite wegnimmt. Statt
IMAP/SMTP/DNS und HMAC auf dem Handy nachzubauen, ruft der Scheduler nur eine
URL auf. Zwei Geschmacksrichtungen:

- **E2a – Token wird weiterhin auf dem Gerät erzeugt** (korrekt und sicher):
  Der Server bekommt einen getarnten HTTPS-Knock-Endpunkt (siehe §4, Vorschlag
  1), der genau wie heute ein §1.1-Token erwartet. Vorteil gegenüber IMAP:
  jeder Scheduler/Automatismus kann „eine HTTPS-URL aufrufen" (iOS-Shortcuts,
  Tasker, `curl` im Cron, Browser-Lesezeichen, Uptime-Monitore). Nachteil: das
  Gerät muss trotzdem das HMAC-Token rechnen können – also braucht es doch ein
  kleines Skript/eine App, oder der Server erlaubt (E2b).
- **E2b – „Erlaubnis-Fenster per Klick" ohne clientseitiges Token** (bequem,
  aber sicherheitskritisch): Eine mit Admin-Session/Geheim-Pfad geschützte
  Seite, auf der ein einziger Klick „nochmal X Zeit" gewährt. Das verlagert das
  Geheimnis vom HMAC-Schlüssel auf „Zugang zur Seite". **Risiko:** Wer die Seite
  erreicht (offener Router-Port!), hält die Box am Leben; außerdem bricht es das
  Unauffälligkeits-Prinzip (ein offener HTTPS-Admin-Port ist sichtbar). Nur mit
  starker Auth und bewusst gewählt.

**Wichtige Einschränkung für E2 insgesamt (Router-Erreichbarkeit):** Eine per
Router nach außen geöffnete Seite auf der Box ist nur sinnvoll, wenn der
Auslöser **von außerhalb** der Box kommt (sonst siehe E1). Und sie muss das
bestehende Unauffälligkeits-Prinzip respektieren: Ein zusätzlicher HTTPS-Knock
sollte sich wie ein beliebiger HTTPS-Dienst verhalten und mit/ohne gültiges
Token **dieselbe** Antwort geben (§4, Vorschlag 1). Ein weit offener Admin-Web-
Port widerspräche dem Tarn-Gedanken und wäre eine neue Angriffsfläche.

- Zuverlässigkeit (E2a mit robustem Scheduler): hoch. Aufwand: M (kleiner
  Server-Endpunkt + simpler Client-Aufruf). Unauffälligkeit: hoch, **wenn**
  wie §4/Vorschlag 1 umgesetzt. Fehlalarm-Risiko: niedrig, sofern der Scheduler
  robust ist.
- **Eignung:** Sehr attraktiv als **Vereinfachung der Client-Seite**; macht
  Option B/iOS leichter und ersetzt teils die IMAP-Komplexität. Umgeht das
  Handy-Problem aber **nur** dann vollständig, wenn der Scheduler selbst robust
  ist (also faktisch wieder Option A/B/C/F) – „nur ein Scheduler" bleibt nötig,
  er wird nur **einfacher** (URL statt IMAP+HMAC).

### Option F - Echter SMS-Modus (Rückfrage des Nutzers)

> Direkte Antwort auf „auch ein SMS-Modus (echte SMS) wäre denkbar".

**Denkbar und für das Bedrohungsmodell sogar reizvoll**, weil SMS über das
Mobilfunknetz läuft und nicht von WLAN/Doze/Hintergrund-Policies abhängt.
Entscheidend ist die **Richtung**:

- **F1 – Box empfängt SMS (empfohlene Richtung):** An der Box (oder am Relay)
  hängt ein GSM-Modem/LTE-Stick mit eigener SIM. Ein eingehendes SMS, das ein
  §1.1-Token (oder einen vereinbarten Code) enthält, zählt als Knock. Der
  Besitzer schickt vom beliebigen Handy eine SMS – **keine App, kein
  Datenverbindung, keine Hintergrund-Grenzen**. Das ist unter Alpine/OpenRC mit
  `gammu-smsd`/`mmcli` o. ä. realisierbar.
  - Vorteile: extrem gerätunabhängig, funktioniert auch bei Datenausfall,
    unauffällig (SMS ist Alltag). Reboot-/Doze-Themen entfallen auf der
    Sende-Seite.
  - Nachteile/Risiken: zusätzliche Hardware (Modem/SIM) an oder bei der Box;
    SMS kann verzögert/verloren gehen (Netzlast) – für eine **kurze** Frist
    riskant, für Stunden/Tage gut; SMS ist **nicht Ende-zu-Ende authentisch**,
    deshalb **muss** auch hier ein §1.1-Token im Text stehen (Absendernummer
    allein ist fälschbar/zu schwach). Betrifft das Unauffälligkeits-Prinzip
    kaum, weil es ein separater Kanal ist.
  - **Server-seitig** wäre das eine neue, klar abgegrenzte Knock-Quelle
    (Daemon liest SMS, prüft Token über denselben `verifier`, ruft `beat` auf).
    Als Vorschlag in §4 markiert, **nicht** Teil dieses Plans zum Umsetzen.
- **F2 – Box sendet SMS (Frühwarnung), Gerät antwortet:** Ergänzend denkbar als
  Frühwarnung („Lebenszeichen fällig in 1 h"). Das ist Komfort, kein Takt.

- Zuverlässigkeit (F1, Frist in Stunden/Tagen): hoch und sehr gerätunabhängig.
  Aufwand: M–L (Modem/SIM + Empfangs-Daemon). Unauffälligkeit: hoch (separater
  Kanal). Fehlalarm-Risiko: niedrig bei großzügiger Frist, mittel bei
  Minuten-Frist (SMS-Latenz).
- **Eignung:** Sehr gute **unabhängige Zweitquelle** neben einem Daten-Knock –
  gerade weil sie einen völlig anderen Transportweg nutzt.

### Übersicht

| Option | Zuverlässigkeit | Aufwand | Unauffälligkeit | Fehlalarm-Risiko | Rolle |
|---|---|---|---|---|---|
| A Termux + JobScheduler | mittel–hoch | S–M | hoch (Leitung) | mittel | Nebenquelle |
| B Native App Android | hoch | M | hoch | niedrig–mittel | Hauptquelle (Android) |
| B Native App iOS (BGTask) | niedrig (allein) | M–L | hoch | hoch (allein) | nur Zusatz |
| C Relay/VPS-Cron | hoch | S–M | hoch | niedrig | **Basis/Hauptquelle** |
| D iOS-BGTask allein | sehr niedrig | – | – | sehr hoch | **nicht als einzige** |
| E2 On-Box-HTTPS-Knock + Scheduler | hoch* | M | hoch* | niedrig* | **Client-Vereinfachung** |
| F1 SMS-Empfang an der Box | hoch (Std/Tage) | M–L | hoch | niedrig–mittel | **unabhängige Zweitquelle** |

\* sofern Endpunkt nach §4/Vorschlag 1 getarnt und der Scheduler robust ist.

---

## 4. Optionale Server-seitige Ergänzungen (Vorschläge, NICHT umsetzen)

Diese Vorschläge würden die Handy-Anbindung erleichtern. Sie sind **bewusst als
optional markiert** und respektieren das Unauffälligkeits-Prinzip (gleiche
Antwort mit/ohne Schlüssel) und das bestehende Token-Modell (§1.1). **Keiner
davon wird in diesem Plan umgesetzt.**

**Vorschlag 1 - Getarnter HTTPS-Knock-Endpunkt (empfohlen, wenn Mobil-Komfort
zählt).** Ein zusätzlicher „Protokoll"-Listener analog zu `listen.go`, der ein
§1.1-Token entgegennimmt (z. B. als Pfad-Segment, Header oder POST-Feld) und
denselben `verifier`/`beat`-Weg nutzt. Entscheidend für die Tarnung: Die Antwort
**muss mit und ohne gültiges Token identisch** sein (z. B. immer `404` wie ein
beliebiger Webserver, inkl. gleicher Timing-Verzögerung). Dann kann jeder
Scheduler/Automatismus (iOS-Shortcuts, Tasker, `curl`-Cron, Uptime-Monitor) per
einfachem HTTPS-Aufruf klopfen – ohne IMAP-/SMTP-/DNS-Client. Abwägung: öffnet
einen weiteren Port; nur sinnvoll, wenn er sich nicht vom normalen Web-Rauschen
unterscheidet. Würde als sechstes Element in `Protocols`/`ProtocolOrder`
eingereiht und über `paranoid_protocols` schaltbar.

**Vorschlag 2 - „Soft-Miss"-Zähler / `missed_beats_allowed` (empfohlen für
Robustheit).** Heute ist die Frist hart. Ein konfigurierbarer Toleranzzähler
(„erst nach N verpassten Fenstern in Folge auslösen") würde kurze Takte gegen
einzelne verpasste Knocks absichern, ohne die effektive Frist zu verlängern.
Technisch in `guard.go` an der `due`-Berechnung. Abwägung: verwässert die harte
Garantie minimal; muss klar dokumentiert werden, damit niemand sich fälschlich
in Sicherheit wiegt. **Alternative ohne Code:** denselben Effekt durch
**Takt ≪ Frist** erreichen (§3/§5) – das ist der Grund, warum dieser Vorschlag
optional bleibt.

**Vorschlag 3 - Frühwarnung / Health-Feedback (klein, risikoarm).** `GET
/api/paranoid` liefert bereits `deadline`. Eine Frühwarnung (z. B. Flag „fällig
in < X", optional Push/Mail/SMS über einen bestehenden Kanal) würde dem Besitzer
helfen, einen drohenden Fehlalarm abzuwenden. Abwägung: Benachrichtigungswege
dürfen das Tarn-Prinzip nicht unterlaufen (kein Klartext-Hinweis „Box X löst
gleich aus" über unsichere Kanäle).

**Vorschlag 4 - SMS-Empfangs-Daemon als Knock-Quelle (zu Option F1).** Ein
Alpine/OpenRC-Dienst (ash, `gammu-smsd`/`mmcli`), der eingehende SMS liest, das
enthaltene §1.1-Token über denselben `verifier` prüft und `beat` aufruft.
Abwägung: Hardware/SIM nötig; Token muss im SMS-Text stehen (Absendernummer ist
keine Authentisierung). Völlig separater Transportweg = gute Unabhängigkeit.

> Alle Vorschläge beachten: Alpine/OpenRC/BusyBox-ash, IPv6 bleibt aus,
> keine Secrets ins Log/Doku.

---

## 5. Architektur-Empfehlung

**Leitgedanke: Takt entkoppeln und Quellen multiplizieren.** Ein einzelnes
Mobilgerät ist für einen Totmannschalter zu unzuverlässig. Statt ein Gerät
perfekt zu machen, machen wir das System tolerant.

1. **Takt ≪ Frist.** Den Knock-Takt deutlich kürzer als die Frist wählen (z. B.
   Takt 15 min bei Frist 6 h; Takt 1 h bei Frist 2 d). Dann überbrücken einzelne
   verpasste Knocks (Doze, Netzwechsel, kurze Ausfälle) die Frist, ohne dass ein
   Server-Soft-Miss-Zähler nötig ist. Das ist **ohne jede Code-Änderung** sofort
   nutzbar und die wichtigste Einzelmaßnahme gegen Fehlalarme.
2. **Mehrere unabhängige Quellen.** Mindestens zwei Quellen mit **verschiedenen
   Transportwegen**, die sich wegen eigener Nonce (§1.2) nicht stören, z. B.:
   - **Hauptquelle:** Relay/VPS-Cron (Option C) – rund um die Uhr, robust.
   - **Zweitquelle:** Android-App (Option B) **oder** SMS-Empfang (Option F1) –
     anderer Transportweg, fängt den Ausfall der Hauptquelle auf.
   - iOS nur als **Komfort-Dritter**, nie tragend (Option D).
3. **Client-Seite vereinfachen (optional).** Wenn Mobil-Komfort wichtig ist, den
   getarnten HTTPS-Knock (§4/Vorschlag 1) einführen; dann genügt „eine URL
   aufrufen" aus iOS-Shortcuts/Tasker/Cron, und das IMAP-Nachbauen entfällt.
4. **Health-Feedback an den Nutzer.** `GET /api/paranoid` zeigt schon
   „Lebenszeichen fällig in …" (Dashboard-Karte). Für Mobil eine optionale
   Frühwarnung (§4/Vorschlag 3), damit ein drohender Fehlalarm aktiv abgewendet
   werden kann.

**Konkrete Gegenmaßnahmen gegen die bekannten Totmannschalter-Risiken:**

| Risiko | Gegenmaßnahme |
|---|---|
| iOS-Hintergrund unzuverlässig | iOS nie als einzige Quelle; Relay/Android/SMS tragen |
| Android-Doze / Hersteller-Akku-Killer | WorkManager + Akku-Optimierungs-Ausnahme; zusätzlich Relay |
| Reboot des Handys | `BOOT_COMPLETED`-Receiver (Android) / Termux:Boot; Relay unberührt |
| WLAN↔Mobilfunk-Wechsel | Knock über mehrere Wege; SMS-Quelle ist WLAN-unabhängig |
| Zeitdrift ±5 min (MaxSkew) | automatische Zeit/NTP am Sendegerät zur Pflicht machen |
| Einzelner verpasster Knock | Takt ≪ Frist (sofort) bzw. optional Soft-Miss-Zähler |
| Netzausfall (gewollt auslösend) | Frist großzügig; Frühwarnung; zweite Quelle über anderen Pfad |
| DNS-Umschreibung in Mobilnetzen | nicht DNS als einzigen Mobil-Knock nutzen; IMAPS/HTTPS bevorzugen |

---

## 6. Phasierter Umsetzungsfahrplan (Milestones)

Aufwand: **S** (klein), **M** (mittel), **L** (groß). Alles **nach** diesem
Planungsdokument; dieses Dokument ändert keinen Code.

- **M0 – Sofort nutzbar, kein Code (S).** Doku/Empfehlung „Takt ≪ Frist + zwei
  Quellen" in `docs/paranoid.md` verlinken; Relay/VPS-Cron (Option C) als
  empfohlene Basis beschreiben. Abhängigkeit: keine. Risiko: gering.
- **M1 – Relay/VPS als Hauptquelle (S–M).** Cron-Rezept für Alpine/OpenRC,
  optional „Erlaubnis-Fenster" am Relay. Abhängigkeit: ein VPS. Risiko:
  Schlüssel liegt am Relay (Abwägung dokumentieren).
- **M2 – Android-App bzw. Termux (M).** Native App (WorkManager, BOOT_COMPLETED,
  Akku-Ausnahme) **oder** Termux+JobScheduler als Zweitquelle. Baut das Token
  nach §1.1 und spricht IMAPS nach §1.4. Abhängigkeit: Entscheidung App vs.
  Termux (Nutzerfrage). Risiko: Hersteller-Akku-Policies.
- **M3 (optional) – Getarnter HTTPS-Knock-Endpunkt (M).** Server-Vorschlag 1,
  wenn iOS-Shortcuts/Tasker ohne IMAP-Client gewünscht sind. Abhängigkeit:
  Entscheidung aus Nutzerfrage „HTTPS-Knock ja/nein". Risiko: zusätzlicher Port,
  Tarnung streng einhalten.
- **M4 (optional) – SMS-Empfang als unabhängige Zweitquelle (M–L).** Server-
  Vorschlag 4 / Option F1. Abhängigkeit: Modem/SIM-Hardware. Risiko: SMS-Latenz
  bei kurzer Frist; Token-im-Text ist Pflicht.
- **M5 (optional) – Robustheit/Komfort (S–M).** Soft-Miss-Zähler (Vorschlag 2)
  und/oder Frühwarnung (Vorschlag 3), falls Takt ≪ Frist allein nicht genügt.
  Abhängigkeit: Betriebserfahrung aus M1–M2. Risiko: harte Garantie nicht
  verwässern.

Alle Milestones ab M2 brauchen zum echten Verifizieren reale Geräte bzw. die
Alpine-Test-VM (in CI/Sandbox nicht erprobbar).

---

## 7. Offene Entscheidungen für den Nutzer

1. **Plattform-Priorität:** Zuerst **Android** (robuster Hintergrund) oder
   **iOS** (nur als Zusatz tragbar)?
2. **Architektur:** **native App** (B), **Termux** (A) oder **Relay/VPS** (C) als
   Hauptquelle? Empfehlung dieses Plans: **Relay/VPS als Basis + Android als
   Zweitquelle**, iOS nur Komfort.
3. **Getarnter HTTPS-Knock-Endpunkt (Vorschlag 1):** gewünscht? Er vereinfacht
   die Mobil-Seite erheblich (eine URL statt IMAP+HMAC), öffnet aber einen
   weiteren Port und muss streng getarnt bleiben.
4. **SMS-Modus (Option F1 / Vorschlag 4):** gewünscht? Er ist die
   gerätunabhängigste Zweitquelle, braucht aber Modem/SIM und ein Token im
   SMS-Text.
5. **„Erlaubnis-Fenster per Klick" (E2b):** nur Komfort und sicherheitskritisch
   (Zugang-zur-Seite ersetzt den HMAC-Schlüssel) – bewusst gewünscht oder nicht?
6. **Soft-Miss-Zähler (Vorschlag 2):** nötig, oder reicht **Takt ≪ Frist**?
7. **Frist/Takt-Zielwerte:** konkrete Zahlen festlegen (z. B. Frist 6 h, Takt
   15 min), abhängig vom Bedrohungsmodell.

---

## 8. Grenzen dieses Plans

- Reine Planung; **kein** Produktionscode, keine CI-Änderungen, keine Secrets
  ausgelesen oder notiert (nur das Token-**Format** ist beschrieben).
- Die Nachbaubarkeit des Tokens (§1.1) und des IMAPS-Knocks (§1.4) ist aus dem
  Quellcode abgeleitet; eine reale Geräte-Erprobung (Android/iOS, Alpine-VM,
  SMS-Modem) war in dieser Umgebung nicht möglich und steht aus.
- Alle Server-Vorschläge (§4) sind **optional** und respektieren
  Alpine/OpenRC/ash, IPv6-aus und das Unauffälligkeits-Prinzip.
