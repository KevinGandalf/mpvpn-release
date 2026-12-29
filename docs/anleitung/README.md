# MPVPN – Anleitung

| Handbuch | Für wen | Inhalt |
|---|---|---|
| [Installationsanleitung](installation.md) | alle, die neu anfangen | Weg wählen, Download prüfen, RAM-Disk auf USB-Stick/VM/PXE, Alpine-Box von Null mit `mpvpn-pro -install`, Installation auf Debian/Ubuntu/Alma, Einrichtungsassistent, erster Anbieter, Geräte ins VPN, Leak-Test, Updates, selbst bauen, deinstallieren |
| [OpenWrt-Router](openwrt.md) ([English](openwrt-en.md)) | alle, die MPVPN auf ihrem Router nutzen | Router prüfen, aus der Paketquelle installieren, einrichten, aktualisieren, entfernen |
| [MPVPN Lite für Windows](windows-lite.md) ([English](windows-lite-en.md)) | alle, die nur einen Windows-PC schützen wollen | installieren, verbinden, Kill-Switch, Werbeblocker, Split-Tunneling, Autostart, entfernen |
| [Go-Anwendung](go-anwendung.md) | alle, die selbst bauen oder auf eigenen Systemen bereitstellen | Go und Werkzeuge installieren (Alpine, Debian, Ubuntu, Alma, macOS, Windows), Quellcode prüfen, bauen, für arm64/andere Systeme bauen, Zielsystem-Voraussetzungen, `-install`/`install.sh`, Dienste, Aktualisieren und Zurückrollen, mehrere Boxen, ohne Internet bauen, Fehler |
| [Benutzerhandbuch](benutzerhandbuch.md) | alle, die MPVPN im Webinterface bedienen | Einrichtung, Dashboard, Uplinks, Regeln, Split DNS, DHCP, Backup, Einstellungen, Notfall, RAM-Disk-Box im Alltag, häufige Fragen |
| [Administratorhandbuch](administratorhandbuch.md) | alle, die MPVPN installieren und betreiben | Installation, Dienste und Dateien, Konfiguration, Gateway/Kill-Switch/DNS, Updates, RAM-Disk-Image, Netz-Fingerprint, Notfall, Spuren, Fehlersuche, Kommandozeile |

Die Bildschirmfotos in `bilder/` stammen aus einer Testinstanz ohne echte VPN-Verbindungen.

MPVPN ist Open Source unter der GPL-3.0 – alle Funktionen ohne Lizenzschlüssel.
