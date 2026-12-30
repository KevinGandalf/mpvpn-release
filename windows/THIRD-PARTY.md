# Fremde Bestandteile

| Bestandteil | Lizenz | Wofür |
|---|---|---|
| [wintun.dll 0.14.1](https://www.wintun.net) | eigene Lizenz von WireGuard LLC (LICENSE-Wintun.txt), Weitergabe neben einem Programm erlaubt, das nur die Schnittstelle aus wintun.h nutzt | virtuelle Netzwerkkarte |
| [wireguard-go](https://git.zx2c4.com/wireguard-go) | MIT, © WireGuard LLC | WireGuard-Tunnel |
| [wireguard-windows](https://git.zx2c4.com/wireguard-windows) (winipcfg, tunnel/firewall) | MIT, © WireGuard LLC | Adressen, Routen und Filterregeln in Windows |
| [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) | MIT | AmneziaWG-Tunnel |
| [gVisor](https://github.com/google/gvisor) | Apache-2.0 | Netzwerk-Stack im Programm |
| Stammzertifikat von Private Internet Access (`internal/core/providers/pia-ca.crt`) | aus [manual-connections](https://github.com/pia-foss/manual-connections), MIT, © 2020 Private Internet Access, Inc. | prüft die Server bei der Schlüssel-Anmeldung |
| golang.org/x/crypto, net, sys, text, time, exp | BSD-3-Clause, © The Go Authors | Kryptografie, DNS, Windows-Aufrufe |
| [yaml.v3](https://github.com/go-yaml/yaml) | MIT und Apache-2.0 | liest die Dienst-Vorlagen |
| [google/btree](https://github.com/google/btree) | Apache-2.0 | von gVisor benutzt |

Nicht enthalten, sondern erst auf Wunsch vom Programm geladen: die Blocklisten
[HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) (GPL-3.0).
