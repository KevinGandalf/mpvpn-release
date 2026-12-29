package app

import (
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"

	"github.com/KevinGandalf/mpvpn-win/internal/core/openvpn"
	"github.com/KevinGandalf/mpvpn-win/internal/core/wgquick"
)

// Extra is what an OpenVPN profile may need besides itself.
type Extra struct {
	User, Password string
	Files          []openvpn.File // certificates and keys the profile only names
}

// endpoint is the server shown on the page.
func endpoint(conf string) string {
	if openvpn.IsProfile(conf) {
		return "OpenVPN " + openvpn.FirstRemote(conf)
	}
	return wgquick.Check(conf).Endpoint
}

var authLine = regexp.MustCompile(`(?im)^[ \t]*(?:--)?auth-user-pass\b[^\n]*$`)

// profile makes an OpenVPN profile complete, so that one text holds it all,
// and checks it.
func profile(conf string, x Extra) (string, error) {
	conf = strings.ReplaceAll(strings.TrimPrefix(conf, "\ufeff"), "\r\n", "\n")
	conf, _, err := openvpn.WithFiles(conf, x.Files, false)
	if err != nil {
		return "", fmt.Errorf("Zertifikate zur OpenVPN-Datei: %w", err)
	}
	if missing := openvpn.MissingFiles(conf); len(missing) > 0 {
		var names []string
		for _, m := range missing {
			names = append(names, m.Label())
		}
		return "", fmt.Errorf("Zur OpenVPN-Datei fehlt noch: %s. Wähle diese Dateien zusammen mit der .ovpn-Datei aus", strings.Join(names, ", "))
	}
	conf, warnings, err := openvpn.CheckCerts(conf)
	if err != nil {
		return "", fmt.Errorf("Zertifikate in der OpenVPN-Datei: %w", err)
	}
	for _, w := range warnings {
		slog.Warn("openvpn certificate", "warning", w)
	}
	if authLine.MatchString(conf) && !strings.Contains(strings.ToLower(conf), "<auth-user-pass>") {
		if x.User == "" || x.Password == "" {
			return "", errors.New("Dieses OpenVPN-Profil braucht Benutzername und Passwort deines VPN-Anbieters")
		}
		if strings.ContainsAny(x.User+x.Password, "\r\n") {
			return "", errors.New("Benutzername und Passwort müssen jeweils in einer Zeile stehen")
		}
		conf = authLine.ReplaceAllLiteralString(conf, "auth-user-pass") // drops a file name
		conf = strings.TrimRight(conf, "\n") + "\n<auth-user-pass>\n" + x.User + "\n" + x.Password + "\n</auth-user-pass>\n"
	}
	if _, err := openvpn.Parse(conf); err != nil {
		return "", fmt.Errorf("OpenVPN-Datei: %w", err)
	}
	return conf, nil
}

// why turns the reason of a failed connection into a hint for the page.
func why(e string) string {
	switch {
	case e == "":
		return ""
	case strings.Contains(e, openvpn.ErrAuthFailed.Error()):
		return "Der Server lehnt die Anmeldung ab. Stimmen Benutzername und Passwort? Zum Ändern den Tunnel löschen und neu hinzufügen."
	}
	return "Letzter Fehler: " + e
}
