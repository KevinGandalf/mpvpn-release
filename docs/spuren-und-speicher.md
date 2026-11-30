# Spuren & Speicher (traces & memory hardening)

MPVPN kann die Spuren minimieren, die der Betrieb auf Platte und im Speicher
hinterlaesst. Vier Mechanismen greifen ineinander: ein **No-Log-Modus**, ein
**RAM-Ringpuffer** statt Logdateien, **gesperrter Speicher + abgeschaltete
Core-Dumps** fuer Schluesselmaterial und ein **Heap-Profil, das nur im
Dev-Build** existiert. Alle Schalter wirken aus der Config-Datei, der Shell und
dem Webinterface. IPv6 wird nirgends beruehrt oder reaktiviert.

| Baustein | Wo |
|----------|----|
| No-Log-Modus + Top-Domains aus | Config (`logging.no_log`, `dns.top_domains`), UI-Toggle |
| RAM-Log-Ringpuffer | `internal/logging/ring.go`, `GET /api/logs` |
| mlock + Core-Dumps aus | `cmd/mpvpn/harden_linux.go` (Start, immer an) |
| Heap-Profil (SIGUSR1) nur im Dev-Build | Build-Tag `devprofile` |

## 1. No-Log-Modus und Top-Domains abschaltbar

Der No-Log-Modus ist ein Datenschutz-Hauptschalter im `logging:`-Block. Ist er
an, werden (a) die per-Query identifizierenden Log-Zeilen (z. B.
`dns: cache hit`) unterdrueckt und (b) die DNS-Top-Domains-Statistik gar nicht
mehr gefuehrt. Fehler- und Warn-Logs bleiben unberuehrt.

Die Top-Domains lassen sich auch unabhaengig abschalten. `logging.no_log: true`
erzwingt Top-Domains **immer** aus, egal was `dns.top_domains` sagt.

```yaml
logging:
  no_log: false                  # Datenschutz-Hauptschalter, Standard aus. true erzwingt
                                 # dns.top_domains = aus und unterdrueckt per-Query-Logzeilen
dns:
  top_domains: true              # Top-Domains-Statistik fuehren (meistgefragte Seiten).
                                 # false stoppt das Zaehlen; logging.no_log erzwingt es ebenso aus
```

- **Kern:** `DNSConfig.TopDomainsOn(noLog)` liefert `false`, sobald
  `no_log` gesetzt ist oder `top_domains` explizit `false` ist. Bei aus wird in
  `internal/dns/handler.go` ueber `SetTopEnabled(false)` der `*Top` auf `nil`
  gesetzt, sodass `Add()` dank des vorhandenen Nil-Guards ein No-Op ist und
  `GET /api/dns/top` einen leeren `TopReport` liefert. `SetNoLog(true)` schaltet
  die per-Query-Debug-Zeilen stumm.
- **UI-Toggle:** die Settings `no_log` und `dns_top_domains`
  (yes/no) liegen in `internal/config/settings.go` und erscheinen im
  Admin-SPA-Abschnitt "Spuren & Speicher" (`internal/web/spa.go`). Der
  DB-Override wird ueber `applyStoredSettings` automatisch verdrahtet und per
  Live-Apply/SIGHUP neu angewendet. Der Kern-Schalter wirkt auch rein aus der
  YAML-Config.

## 2. Ringpuffer statt Logdateien

MPVPN haelt die letzten Logzeilen in einem **RAM-Ringpuffer**
(`internal/logging/ring.go`), zusaetzlich zur Standardausgabe (Fan-out in
`SetupWithRing`). Wohin die Standardausgabe geht, entscheidet der Dienst:

| Installation | Logdatei |
|---|---|
| RAM-Disk-Appliance | `/var/log` liegt im RAM – nichts auf Platte |
| normale Installation, Standard | `/var/log/mpvpn.log` (auf Platte) |
| normale Installation, `MPVPN_LOG="none"` in `/etc/conf.d/mpvpn` | **keine** Datei, nur der Ring |
| systemd | Journal (fuer RAM-only: `Storage=volatile` in journald.conf) |

Mit `MPVPN_LOG="none"` gibt es also wirklich keine Logdatei mehr (getestet:
Datei waechst nicht, die Ausgabe des Prozesses geht nach `/dev/null`, der Ring
ist im Webinterface lesbar). Nach einem Neustart ist das Log leer – gewollt. Er fasst maximal `ring_size` Eintraege (Standard **500**,
spiegelt das Audit-Ring-Vorbild aus `internal/store`), ueberschreibt den
aeltesten und schreibt **nichts auf Platte**. Der Zugriff ist Mutex-geschuetzt.

```yaml
logging:
  ring_size: 500                 # Kapazitaet des RAM-Log-Rings (0 = Default 500).
                                 # nur im Speicher, nichts auf Platte
```

Abruf:

- Webinterface → Einstellungen → **Protokoll (RAM)** → *Laden* (die letzten
  300 Zeilen).
- `GET /api/logs` (`internal/web/logapi.go`) liefert `{"entries": [...]}` mit
  Zeit, Level, Message und Attributen der Ring-Eintraege.
- Nur mit angemeldeter Admin-Sitzung (wie alle `/api/`-Endpunkte).

Der Ring arbeitet auch bei `no_log: true` weiter (er ist per Design nur im RAM
und passt zum No-Log-Konzept); er wird durch No-Log nicht abgeschaltet.

## 3. mlock fuer Schluessel, Core-Dumps aus

Beim Start haertet MPVPN den Prozess (`hardenProcess()` in
`cmd/mpvpn/harden_linux.go`, aufgerufen in `cmd/mpvpn/main.go` direkt nach dem
Logging-Setup und **vor** dem Laden von Admin-DB-Master-Key und
Uplink-Schluesselmaterial). Das Ziel: Schluessel landen weder im Swap noch in
einem Core-Dump. Dies ist **standardmaessig an** fuer alle; es gibt keinen
Config-Schalter.

- **Core-Dumps aus:** `unix.Setrlimit(unix.RLIMIT_CORE, {Cur:0, Max:0})` wird
  **immer** gesetzt (braucht kein Privileg) und zwar **bevor** und unabhaengig
  von mlock. Ein fehlgeschlagener mlock ueberspringt das Abschalten der
  Core-Dumps also nie.
- **Speicher sperren:** `unix.Mlockall(unix.MCL_CURRENT|unix.MCL_FUTURE)`
  (best-effort). Ohne `CAP_IPC_LOCK` oder bei niedrigem `RLIMIT_MEMLOCK`
  schlaegt das fehl; dann wird nur ein `slog.Warn`
  (`harden: could not lock memory (mlockall)`) geloggt und weitergelaufen,
  **nie ein Crash** (gleiche Philosophie wie `applyFingerprint`).
- **Nicht-Linux:** `cmd/mpvpn/harden_other.go` (`//go:build !linux`) ist ein
  No-Op-Stub, damit Cross-Builds sauber bleiben.
- **IPv6/Netz unberuehrt:** die Haertung fasst nur Rlimits und Prozessspeicher
  an, keinerlei Netz-/sysctl-/IPv6-Zustand.

> **RSS-Hinweis:** `MCL_FUTURE` haelt jede kuenftige Allokation resident, was
> unter Last den RSS erhoehen kann. Das ist der bewusste Kompromiss dafuer,
> dass Secrets nie in den Swap gelangen. Wird RSS auf der Appliance zum Problem,
> koennte ein Folgeschritt nur die Schlussel-Buffer sperren statt `MCL_FUTURE`.

### Alpine / OpenRC

Scheitert mlock (VmLck bleibt 0), dem Dienstbenutzer `CAP_IPC_LOCK` geben
(OpenRC: `capabilities`/ambient oder `setcap cap_ipc_lock+ep` auf das Binary)
oder `RLIMIT_MEMLOCK` anheben (z. B. ein hohes `rc_ulimit` fuer den Dienst oder
`memlock unlimited` in den limits fuer den Dienstbenutzer).

## 4. Heap-Profil (SIGUSR1) nur im Dev-Build

Der SIGUSR1-Heap-Dump ist ueber einen Build-Tag abgespalten, analog zu
`cmd/mpvpn/obfs_on.go` / `obfs_off.go`:

- `cmd/mpvpn/memdump_on.go` (`//go:build devprofile`): echtes `dumpMemory()`,
  schreibt ein Heap-Profil nach `$TMPDIR/mpvpn-heap.pprof` plus eine
  Speicher-Logzeile.
- `cmd/mpvpn/memdump_off.go` (`//go:build !devprofile`): No-Op `dumpMemory()`,
  loggt nur eine `slog.Debug`-Zeile.

Die SIGUSR1-Registrierung in `main.go` bleibt in beiden Varianten unveraendert
(Signalsemantik gleich); im Release-Build ist `dumpMemory()` nur das No-Op, es
entsteht also **keine** Heap-Datei und das Binary traegt keinen
pprof-Heap-Dump-Pfad.

```sh
# Release (Heap-Profil AUS) - genau das baut die CI:
make build                       # TAGS default 'obfs'

# Dev-Build (Heap-Profil AN):
make build-dev                   # == make build TAGS='obfs devprofile'
# oder direkt:
go build -trimpath -tags 'obfs devprofile' -o /tmp/mpvpn-dev ./cmd/mpvpn
```

Der `devprofile`-Build ist reine Entwickler-Bequemlichkeit und wird bewusst
**nicht** ausgeliefert; die CI-Workflows bleiben unveraendert.

## Constraints

- **Alpine / OpenRC / BusyBox ash.** Keine systemd-only Konstrukte; die
  mlock/Core-Dump-Haertung ist Linux-only mit sauberem Non-Linux-Stub.
- **IPv6 bleibt aus.** Nichts hier referenziert oder reaktiviert IPv6; die
  Haertung fasst keinen Netz-/sysctl-Zustand an.
- **Keine Secrets.** Weder der Ring noch ein Dump noch die Haertung liest,
  kopiert oder druckt Schluessel, Passwoerter oder Tokens.

## Runbooks (realer Linux-Host / VM)

Diese Teile brauchen einen echten Linux-Host und konnten in CI nicht ausgefuehrt
werden. Log-Ausschnitte kurz und secret-frei halten; die Crash-/Core-Dump-Tests
nur auf einer Wegwerf-VM durchfuehren.

### A - Core-Dumps aus
1. Auf der laufenden Appliance pruefen:
   `cat /proc/$(pidof mpvpn-pro)/limits | grep -i core` zeigt
   `Max core file size   0   0   bytes`. Alternativ ist `ulimit -c` im
   Dienstkontext `0`.
2. Crash auf einem **Wegwerf-Build** ausloesen, um zu bestaetigen, dass keine
   Core-Datei entsteht: sicherstellen, dass `cat /proc/sys/kernel/core_pattern`
   nicht an einen Handler pipt, dann `kill -SIGSEGV $(pidof mpvpn-pro)` (oder
   `kill -ABRT`). Es darf keine `core`/`core.<pid>`-Datei im Arbeitsverzeichnis
   auftauchen und kein neuer Coredump aufgezeichnet werden
   (`coredumpctl list` ist leer fuer mpvpn, falls systemd-coredump vorhanden).
   Nur auf einer Wegwerf-VM.

### B - Speicher gesperrt (mlock)
1. `grep VmLck /proc/$(pidof mpvpn-pro)/status` sollte ein VmLck ungleich 0
   zeigen (idealerweise nahe VmRSS), wenn mlockall erfolgreich war.
2. Ist VmLck `0`, im Startlog nach der Warnung
   `harden: could not lock memory (mlockall)` sehen und `CAP_IPC_LOCK` geben
   (OpenRC: capabilities/ambient oder `setcap cap_ipc_lock+ep`) bzw.
   `RLIMIT_MEMLOCK` anheben (z. B. `memlock unlimited` fuer den Dienstbenutzer
   oder ein hohes `rc_ulimit`). Danach Dienst neu starten und VmLck erneut
   pruefen.

### C - Heap-Profil-Gating
1. Auf dem **Release-Binary** `kill -USR1 $(pidof mpvpn-pro)` senden und
   bestaetigen, dass **keine** `$TMPDIR/mpvpn-heap.pprof` entsteht (hoechstens
   eine Debug-Zeile im Log).
2. Auf einem `devprofile`-Build schreibt dasselbe Signal
   `$TMPDIR/mpvpn-heap.pprof`, lesbar mit `go tool pprof`.

### D - No-Log / Ringpuffer
1. `logging.no_log: true` setzen (oder den UI-Toggle in "Spuren & Speicher"
   umlegen), Dienst neu laden. Danach erscheinen keine per-Query-Zeilen mehr im
   Log, und `GET /api/dns/top` liefert einen leeren Report.
2. `GET /api/logs` liefert die letzten Zeilen aus dem
   RAM-Ring; pruefen, dass die Zahl `ring_size` nicht uebersteigt und dass auf
   Platte keine Logdatei mitwaechst.
