# MPVPN – Tests

## Tests

```
make test      # go test ./...
make uitest    # jsdom checks of the admin UI and the first-run wizard (node + npm)
```

`make uitest` loads every embedded page with a mocked API and fails on JS
errors, `alert()`/`prompt()`, unescaped output and requests that do not carry
what the server needs (e.g. the setup PIN, partial uplink updates).

## Run

```
go build -o mpvpn-pro ./cmd/mpvpn
sudo ./mpvpn-pro            # first run: wizard on LAN:9090
```

After wizard, tick *capture default route* if this box should send all IPv4 via MPVPN. Peer must NAT the `local_ip`.

## Still limited

- Obfuscation wraps the first userspace WireGuard listen port when `target` is empty or uses port 51820. A custom target is not rewritten. There is still no separate obfuscation client.
- `dns.local` is a real UDP listener. Domain rules also match UDP/53 that arrives on the TUN. DoH is not visible.
