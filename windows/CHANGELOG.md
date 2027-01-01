# Änderungen

Der oberste Abschnitt steht im Programm unter „Updates“.

## Aktuell

- Sicherheit: OpenVPN nimmt das Zertifikat eines anderen Kunden desselben Anbieters nicht mehr als Server an
- Sicherheit: Einen Datenordner, den jemand ohne Administratorrechte vorab angelegt hat, benutzt MPVPN Lite nicht mehr
- Tunnel direkt vom Anbieter holen, ohne Dateien: Mullvad, IVPN, NordVPN, Private Internet Access, AirVPN, AzireVPN und Surfshark. Zugang eintragen, Land und Stadt wählen, fertig
- IVPN mit Post-Quantum-Schlüssel, Zwei-Faktor-Code und wöchentlichem Schlüsselwechsel; Tunnel von Private Internet Access erneuern sich von selbst
- Zugang zu einer MPVPN-Box: holt sich jede Stunde einen neuen Preshared Key (TLS 1.3, X25519MLKEM768) und prüft die Verbindung an der Box selbst
- OpenVPN: ein seltener Fehler beim erneuten Senden während des Verbindungsaufbaus ist behoben

Davor: OpenVPN, Split-Tunneling, Werbeblocker, Updates auf Knopfdruck, Autostart, Internet von Hand sperren.
