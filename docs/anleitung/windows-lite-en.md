# MPVPN Lite for Windows

> For everyone who wants to protect a single Windows PC. Deutsch: [windows-lite.md](windows-lite.md). As of 30 December 2026, **preview**.
>
> Connecting with WireGuard and OpenVPN, the ad blocker, split tunneling, updates and start with Windows were tested on a real Windows PC, the manual block and fetching tunnels from a provider not yet. The interface is in German for now, so this guide gives the German labels.

MPVPN Lite sends the internet traffic of one PC through several WireGuard and OpenVPN tunnels at once. It is not a gateway for other devices. For that there is [MPVPN itself](installation.md) (German).

## 1. What you need

- Windows 10 or 11, 64-bit, also on ARM
- an account with administrator rights
- an account at Mullvad, IVPN, NordVPN, Private Internet Access, AirVPN, AzireVPN or Surfshark. For other providers one or more WireGuard files (`.conf`) or OpenVPN files (`.ovpn`), mixed if you like. AmneziaWG files work too, IPsec does not. WireGuard is usually faster.
- for OpenVPN often a user name and password as well. Some providers issue separate ones for this, not those of their website.

## 2. Install

1. Open the [download page](https://github.com/KevinGandalf/mpvpn-release/releases/tag/windows-lite) and download `MPVPN-Lite-Setup.exe`. If your browser blocks it, take the `.zip` and unpack it.
2. To be sure, compare the checksum in PowerShell with `SHA256SUMS`:

   ```powershell
   Get-FileHash .\MPVPN-Lite-Setup.exe
   ```

3. Start the installer. It is not signed, so Windows shows a warning: choose **More info**, then **Run anyway**.

The installer brings everything along, including the Wintun network driver, and adds the rules to the Windows firewall.

## 3. Connect

1. Open **MPVPN Lite** in the start menu. The control page opens in your browser. Only this PC can reach it.
2. Add tunnels in one of two ways:
   - **Tunnel vom Anbieter holen** (fetch from the provider): choose the provider, enter the login, **Anmelden** (sign in), choose the country (**Land**), **Tunnel anlegen** (create). What to enter is listed under [login at the provider](#login-at-the-provider).
   - **Tunnel aus einer Datei hinzufügen** (add from a file): choose your files, several at once if you like. If certificates (`.crt`, `.key`, `.pem`) came with an `.ovpn` file, choose them together with it. If OpenVPN needs a login, fields for user name (**Benutzername**) and password (**Passwort**) appear.
3. Click **Verbinden** (connect).
4. Run the **Leak-Test**. It shows whether websites still see your real address.

The symbol beside the clock shows the state. Left click opens the control page, right click the menu. Windows often hides new symbols behind the ^ arrow; drag it onto the taskbar from there.

Click a heading to fold or unfold a section of the control page.

### Login at the provider

| Provider | What to enter |
|---|---|
| Mullvad | the 16-digit account number |
| IVPN | the account ID (`i-…`), and the two-factor code if your account asks for one |
| NordVPN | an access token: Nord Account → NordVPN → "Set up NordVPN manually" → "Generate new token" |
| Private Internet Access | user name (`p…`) and password |
| AirVPN | the API key from the Client Area, menu "API" (switch it on there first) |
| AzireVPN | user name and password |
| Surfshark | from "Manual setup" in your account: the private WireGuard key or the OpenVPN credentials |

- At Mullvad, IVPN and AzireVPN, MPVPN Lite takes one device slot, however many tunnels you create.
- The login stays on your PC, readable for administrators only.
- MPVPN Lite asks the provider through a tunnel. Only if none is up does it use your normal connection, even with the kill switch on.
- Mullvad did not agree to MPVPN using its interface. If it stops working one day, use the files from your Mullvad account.
- Windscribe, Proton VPN and others: create the file in your account and add it.

## 4. Kill switch and manual block

The kill switch is on by default. After **Verbinden** nothing gets past the tunnels, even if MPVPN Lite crashes.

- **To lift it:** "Trennen" (disconnect), "Beenden" (quit), "MPVPN Lite - Internet freigeben" in the start menu, or restart Windows.
- **Internet sperren** (block the internet; top of the page and in the tray menu) cuts everything off at once, even without a tunnel. "Verbinden" or "Internet freigeben" ends it.
- Devices in your own network such as printers and NAS stay reachable. You can switch that off in the settings (Einstellungen).
- Virtual machines, WSL and Docker are not protected after a crash.

## 5. Ad blocker (Werbeblocker)

Off by default. With **Werbung und Tracker sperren** ticked, MPVPN Lite filters the DNS queries of all programs. The default list is "HaGeZi Normal"; it is downloaded through a tunnel.

- If a page stops working, find the name under **Zuletzt gesperrt** (recently blocked) and click **Erlauben** (allow). Or pause the blocker for 5 minutes and compare.
- Under **Listen** you set the strength and add your own lists.
- Ads that a page loads from its own address, as on YouTube, stay.
- Browsers with their own "secure DNS" bypass the blocker. Switch it off in the browser.

## 6. Split tunneling

Some things should not use the VPN, such as a bank that blocks VPN addresses, or a game. Add a rule under **Split-Tunneling**:

1. Choose the way (**Weg**): "Direkt, ohne VPN" (direct, without VPN) or a certain tunnel.
2. Choose what the rule is about: services from the templates (banking, streaming, games and more), programs, domains or IP addresses. Running programs are in the drop-down list.
3. **Regel speichern** (save rule). It applies to new connections. It is best to restart the program concerned.

If several rules match, the topmost one applies.

> **Direct means unprotected:** the other side sees your real address, and your internet provider sees the name of the site. This is also true with the kill switch on.

- Domain rules need MPVPN Lite's DNS. Switch off "secure DNS" in the browser.
- If two sites share an address, both may take the same way.

## 7. Start with Windows

Off by default. With **Mit Windows starten** ticked, MPVPN Lite runs in the background after you sign in, without a prompt. If it was connected last, it connects again; with the kill switch the internet stays blocked until then. Between booting and the program's start the PC is unprotected.

## 8. Update and remove

- **Update:** under **Updates** click **Jetzt suchen** (check now), then **Installieren** (install). The program checks the signature, restarts and connects again. Tunnels and settings stay. With the kill switch on, the internet stays blocked meanwhile. It also checks once a day by itself, but only through a tunnel; you can switch that off there. Nothing is installed without asking.
- **From version 2026.12.29.5 or older:** download and run the new installer by hand once.
- **Remove:** Windows settings → Apps → MPVPN Lite. The uninstaller asks whether to delete the stored tunnels too.

Settings and log are in `C:\ProgramData\MPVPN Lite`, readable for administrators only.

## 9. If something does not work

| Problem | Solution |
|---|---|
| No internet, MPVPN Lite is not running | "MPVPN Lite - Internet freigeben" in the start menu, otherwise restart Windows (shutting down is not enough) |
| Tunnel "wartet auf Antwort" (waiting for an answer) | create a new file at your provider; some allow each file on one device only |
| The leak test complains about "DNS im Browser" | switch off "secure DNS" in the browser |
| The control page does not open | open it from the start menu, not from a bookmark |
| Something else | run the **Systemprüfung** (system check) and look at the **Protokoll** (log) |
