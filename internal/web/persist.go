package web

import (
	"os"
	"strings"
)

// persistInfo mirrors the RAM-disk persistence state written by the image
// scripts (mpvpn-unlock / mpvpn-vault-sync) to /run/mpvpn. On a normal install
// these files are absent and the dashboard shows nothing.
type persistInfo struct {
	Status string `json:"status"` // persistent | volatile
	Reason string `json:"reason,omitempty"`
}

func readPersist() *persistInfo {
	data, err := os.ReadFile("/run/mpvpn/persist-status")
	if err != nil {
		return nil
	}
	st := strings.TrimSpace(string(data))
	if st == "" {
		return nil
	}
	p := &persistInfo{Status: st}
	if r, err := os.ReadFile("/run/mpvpn/persist-reason"); err == nil {
		p.Reason = strings.TrimSpace(string(r))
	}
	return p
}

// imageVerifyInfo is the result of the RAM-disk boot medium check
// (mpvpn-verify writes /run/mpvpn/image-verify as key=value lines).
type imageVerifyInfo struct {
	Status    string `json:"status"` // ok | failed | unsigned | unverifiable | off
	Reason    string `json:"reason,omitempty"`
	Version   string `json:"version,omitempty"`
	Policy    string `json:"policy,omitempty"`
	Untrusted bool   `json:"untrusted,omitempty"` // USB key was refused
}

var imageVerifyPath = "/run/mpvpn/image-verify"

func readImageVerify() *imageVerifyInfo {
	data, err := os.ReadFile(imageVerifyPath)
	if err != nil {
		return nil
	}
	v := &imageVerifyInfo{}
	for _, line := range strings.Split(string(data), "\n") {
		k, val, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "status":
			v.Status = val
		case "reason":
			v.Reason = val
		case "version":
			v.Version = val
		case "policy":
			v.Policy = val
		}
	}
	if v.Status == "" {
		return nil
	}
	if _, err := os.Stat(strings.TrimSuffix(imageVerifyPath, "image-verify") + "image-untrusted"); err == nil {
		v.Untrusted = true
	}
	return v
}
