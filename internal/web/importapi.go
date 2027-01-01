package web

import (
	"github.com/KevinGandalf/mpvpn-Full/internal/tailnet"

	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/KevinGandalf/mpvpn-Full/internal/transport"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
	"net/http"
	"path"
	"regexp"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/fremd"
	"github.com/KevinGandalf/mpvpn-Full/internal/ikev2conf"
	"github.com/KevinGandalf/mpvpn-Full/internal/openvpn"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/wgquick"
)

// Importer: the admin UI reads provider files (WireGuard .conf, OpenVPN
// .ovpn) and MPVPN stores them as uplinks itself – names come from the file
// or the server, OpenVPN logins are entered once for all files.

type importFile struct {
	Name    string `json:"name"`    // file name
	Content string `json:"content"` // file text
	Uplink  string `json:"uplink"`  // name chosen in the preview ("" = suggested)
	Skip    bool   `json:"skip"`
}

type importReq struct {
	Files    []importFile `json:"files"`
	Username string       `json:"username"` // OpenVPN auth-user-pass, for files without inline credentials
	Password string       `json:"password"`
	Weight   int          `json:"weight"`
	// CA: a certificate file (base64 of its bytes, PEM or DER) put into every
	// IKEv2 profile of the import – the provider's CA (surfshark_ikev2.crt,
	// NordVPN root.der, AdGuard comodo.crt …)
	CA     string `json:"ca"`
	CAName string `json:"ca_name"`
	// Certs: certificate and key files OpenVPN profiles refer to (ca ca.crt,
	// cert client.crt, key client.key, tls-auth ta.key), offered to every
	// profile of the import that lacks them
	Certs []certFile `json:"certs"`
	// Type: the section of the Verbindung page the files were chosen in
	// ("wireguard", "openvpn", "ipsec", "amneziawg"; "" = any). A file of
	// another kind is reported, not created.
	Type   string `json:"type"`
	Commit bool   `json:"commit"` // false: only check and preview
}

type importResult struct {
	File      string `json:"file"`
	Uplink    string `json:"uplink"`
	Type      string `json:"type"` // "wireguard", "amneziawg", "openvpn", "ipsec"
	Server    string `json:"server"`
	LocalIP   string `json:"local_ip,omitempty"`
	NeedsAuth bool   `json:"needs_auth,omitempty"`
	CA        string `json:"ca,omitempty"` // IKEv2: "file" (from the import), "inline", "system"
	// Missing: files an OpenVPN profile still needs; Certs: files put into it
	Missing []string `json:"missing,omitempty"`
	Certs   []string `json:"certs,omitempty"`
	// CertWarnings: e.g. an expired certificate
	CertWarnings []string `json:"cert_warnings,omitempty"`
	Warnings     []string `json:"warnings,omitempty"`
	// Check: findings and suggestions for a WireGuard/AmneziaWG file
	Check   *wgquick.Report `json:"check,omitempty"`
	Error   string          `json:"error,omitempty"`
	Created bool            `json:"created,omitempty"`
	Skipped bool            `json:"skipped,omitempty"`
}

const maxImportFiles = 100

// certFile is a certificate or key file sent by the admin UI.
type certFile struct {
	Name string `json:"name"`
	Data string `json:"data"` // base64 of the bytes (PEM or DER)
}

func decodeCertFiles(in []certFile) ([]openvpn.File, error) {
	if len(in) > maxImportFiles {
		return nil, fmt.Errorf("at most %d files at once", maxImportFiles)
	}
	out := make([]openvpn.File, 0, len(in))
	for _, f := range in {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(f.Data))
		if err != nil || len(b) == 0 {
			return nil, fmt.Errorf("%s: empty or unreadable file", f.Name)
		}
		out = append(out, openvpn.File{Name: f.Name, Data: b})
	}
	return out, nil
}

// addCertFiles puts certificate and key files into an OpenVPN configuration,
// replacing what it already has inline (uplink form and edit form), and checks
// the format of everything inline. Other configurations pass unchanged.
func addCertFiles(conf string, in []certFile) (string, []string, error) {
	if !openvpn.IsProfile(conf) {
		if len(in) > 0 {
			return "", nil, fmt.Errorf("certificate files are for OpenVPN profiles only")
		}
		return conf, nil, nil
	}
	files, err := decodeCertFiles(in)
	if err != nil {
		return "", nil, err
	}
	if conf, _, err = openvpn.WithFiles(conf, files, true); err != nil {
		return "", nil, err
	}
	return openvpn.CheckCerts(conf)
}

var nameJunk = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// suggestName builds an uplink name: for OpenVPN from the server host
// ("de-ber.prod.surfshark.com" -> "surfshark-de-ber-udp"), else from the
// file name.
func suggestName(file string, r *importResult) string {
	base := strings.TrimSuffix(strings.TrimSuffix(path.Base(file), path.Ext(file)), ".")
	if r.Type == "openvpn" && r.Server != "" {
		host := r.Server
		if i := strings.Index(host, "://"); i >= 0 {
			host = host[i+3:]
		}
		proto := strings.SplitN(r.Server, "://", 2)[0]
		if h, _, ok := strings.Cut(host, ":"); ok {
			host = h
		}
		labels := strings.Split(host, ".")
		if len(labels) >= 3 && !isIPv4ish(host) {
			// first label is the location, the second-level domain the provider
			base = labels[len(labels)-2] + "-" + labels[0] + "-" + proto
		}
	}
	n := strings.Trim(nameJunk.ReplaceAllString(strings.ToLower(base), "-"), "-._")
	if n == "" {
		n = "uplink"
	}
	if len(n) > 60 {
		n = strings.TrimRight(n[:60], "-._")
	}
	return n
}

func isIPv4ish(h string) bool {
	for _, c := range h {
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

var authFile = regexp.MustCompile(`(?im)^[ \t]*auth-user-pass[ \t]+\S.*$`)

// withCredentials adds an <auth-user-pass> block to a profile that asks for
// a login but carries none.
func withCredentials(profile, user, pass string) string {
	if strings.Contains(strings.ToLower(profile), "<auth-user-pass>") {
		return profile
	}
	profile = authFile.ReplaceAllString(profile, "auth-user-pass") // drop a file name
	return strings.TrimRight(profile, "\r\n") + "\n<auth-user-pass>\n" + user + "\n" + pass + "\n</auth-user-pass>\n"
}

func profileNeedsAuth(profile string) bool {
	for _, l := range strings.Split(profile, "\n") {
		f := strings.Fields(l)
		if len(f) > 0 && strings.EqualFold(f[0], "auth-user-pass") {
			return !strings.Contains(strings.ToLower(profile), "<auth-user-pass>")
		}
	}
	return false
}

// POST /api/uplinks/import – check files (commit=false) or store them.
func (s *AdminServer) handleUplinkImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req importReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request (at most 8 MB of files)", http.StatusBadRequest)
		return
	}
	if len(req.Files) == 0 {
		jsonError(w, "no files", http.StatusBadRequest)
		return
	}
	if len(req.Files) > maxImportFiles {
		jsonError(w, fmt.Sprintf("at most %d files at once", maxImportFiles), http.StatusBadRequest)
		return
	}
	if req.Weight <= 0 || req.Weight > 1000 {
		req.Weight = 100
	}
	existing, err := s.store.ListUplinks()
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	taken := map[string]bool{}
	for _, u := range existing {
		taken[strings.ToLower(u.Name)] = true
	}
	user, pass := strings.TrimSpace(req.Username), req.Password
	var caBytes []byte
	if strings.TrimSpace(req.CA) != "" {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.CA))
		if err == nil {
			_, err = ikev2conf.CAToPEM(b)
		}
		if err != nil || len(b) == 0 {
			jsonError(w, "the certificate file is neither PEM nor DER", http.StatusBadRequest)
			return
		}
		caBytes = b
	}

	certs, err := decodeCertFiles(req.Certs)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}

	results := make([]importResult, 0, len(req.Files))
	rows := make([]*store.UplinkRow, len(req.Files))
	for i, f := range req.Files {
		res := importResult{File: path.Base(f.Name)}
		conf := wgquick.Repair(f.Content)
		switch {
		case ikev2conf.IsProfile(conf):
			res.Type = "ipsec"
			if caBytes != nil {
				withCA, err := ikev2conf.WithCA(conf, caBytes)
				if err != nil {
					res.Error = err.Error()
					break
				}
				conf = withCA
			}
			c, err := ikev2conf.Parse(conf)
			if err != nil {
				res.Error = err.Error()
				break
			}
			res.Server = c.Server
			switch {
			case caBytes != nil:
				res.CA = "file"
			case strings.Contains(conf, "BEGIN CERTIFICATE"):
				res.CA = "inline"
			default:
				res.CA = "system"
			}
		case openvpn.IsProfile(conf):
			res.Type = "openvpn"
			res.NeedsAuth = profileNeedsAuth(conf)
			res.Server = openvpn.FirstRemote(conf)
			withFiles, used, err := openvpn.WithFiles(conf, certs, false)
			if err != nil {
				res.Error = err.Error()
				break
			}
			res.Certs = used
			if conf, res.CertWarnings, err = openvpn.CheckCerts(withFiles); err != nil {
				res.Error = err.Error()
				break
			}
			for _, m := range openvpn.MissingFiles(conf) {
				res.Missing = append(res.Missing, m.Label())
			}
			if len(res.Missing) > 0 {
				res.Error = "needs the files " + strings.Join(res.Missing, ", ")
				break
			}
			if res.NeedsAuth && user != "" {
				conf = withCredentials(conf, user, pass)
			}
			if res.NeedsAuth && user == "" {
				// parse without credentials for the preview
				if c, err := openvpn.Parse(withCredentials(conf, "x", "x")); err == nil && len(c.Remotes) > 0 {
					res.Server = c.Remotes[0].String()
				}
				res.Error = "needs user name and password"
				break
			}
			c, err := openvpn.Parse(conf)
			if err != nil {
				res.Error = err.Error()
				break
			}
			res.Server = c.Remotes[0].String()
			if len(c.Remotes) > 1 {
				res.Server += fmt.Sprintf(" (+%d)", len(c.Remotes)-1)
			}
			res.Warnings = c.Unsupported
		case uplink.IsClient(conf):
			res.Type = "client"
			c, err := fremd.Parse(conf)
			if err != nil {
				res.Error = err.Error()
				break
			}
			res.Server = c.Preset
			if c.Location != "" {
				res.Server += " · " + c.Location
			}
		case uplink.IsTailscale(conf):
			res.Type = "tailscale"
			c, err := tailnet.ParseUplink(conf)
			if err != nil {
				res.Error = err.Error()
				break
			}
			res.Server = c.ExitNode + " @ " + orTailscale(c.LoginServer)
		case uplink.IsProxy(conf):
			res.Type = "socks5"
			c, err := uplink.ParseProxy(conf)
			if err != nil {
				res.Error = err.Error()
				break
			}
			res.Server = c.Server
			if c.Via != "" {
				res.Server += " (via " + c.Via + ")"
			}
		case wgquick.Is(conf):
			res.Type = "wireguard"
			rep := wgquick.Check(f.Content)
			rep.Clean = "" // the text stays on the box; the preview needs only the findings
			res.Check = &rep
			if !rep.OK {
				for _, is := range rep.Issues {
					if is.Level == wgquick.LevelError {
						res.Error = is.EN
						break
					}
				}
				break
			}
			wf, err := wgquick.Parse(conf)
			if err != nil {
				res.Error = err.Error()
				break
			}
			if len(wf.AWG) > 0 {
				res.Type = "amneziawg"
				if err := checkAWG(wf.AWG); err != nil {
					res.Error = err.Error()
					break
				}
				res.Warnings = append(res.Warnings, wf.AWGIgnored...)
			}
			if _, err := transport.Parse(conf); err != nil {
				res.Error = err.Error()
				break
			}
			for _, l := range strings.Split(wf.UAPI, "\n") {
				if v, ok := strings.CutPrefix(strings.TrimSpace(l), "endpoint="); ok {
					res.Server = v
					break
				}
			}
			if ip, ok := wgquick.LocalIP(conf); ok {
				res.LocalIP = ip.String()
			}
		default:
			res.Error = "neither a WireGuard/AmneziaWG (.conf), an OpenVPN (.ovpn) nor an IKEv2 ([IKEv2]) file"
		}
		if want := strings.TrimSpace(req.Type); want != "" && res.Error == "" && res.Type != want {
			res.Error = fmt.Sprintf("this is a %s file, not %s – use the %s section", typeLabel(res.Type), typeLabel(want), typeLabel(res.Type))
		}
		// name: chosen in the preview, else suggested; unique
		name := strings.TrimSpace(f.Uplink)
		if name == "" {
			name = suggestName(f.Name, &res)
		}
		if f.Uplink == "" {
			base := name
			for n := 2; taken[strings.ToLower(name)]; n++ {
				name = fmt.Sprintf("%s-%d", base, n)
			}
		}
		res.Uplink = name
		if res.Error == "" {
			if err := checkName(name); err != nil {
				res.Error = err.Error()
			} else if taken[strings.ToLower(name)] {
				res.Error = fmt.Sprintf("an uplink %q exists already", name)
			}
		}
		if f.Skip {
			res.Skipped = true
		} else if res.Error == "" {
			taken[strings.ToLower(name)] = true
			row := &store.UplinkRow{Name: name, Conf: conf, Weight: req.Weight, Enabled: true}
			fillLocalIP(row)
			if err := checkUplinkRow(row); err != nil {
				res.Error = err.Error()
			} else {
				rows[i] = row
			}
		}
		results = append(results, res)
	}

	if req.Commit {
		for _, row := range rows {
			if row != nil && runsProgram(row.Conf, "") {
				if !s.confirmPassword(w, r) {
					return
				}
				break
			}
		}
		created := 0
		for i, row := range rows {
			if row == nil {
				continue
			}
			if _, err := s.store.CreateUplink(row); err != nil {
				results[i].Error = err.Error()
				continue
			}
			results[i].Created = true
			created++
		}
		if created > 0 {
			_ = s.store.LogAudit("import", "uplink", fmt.Sprint(created), "")
			s.notifyChange()
		}
	}
	jsonOK(w, map[string]any{"results": results})
}

func orTailscale(s string) string {
	if s == "" {
		return "Tailscale"
	}
	return s
}
