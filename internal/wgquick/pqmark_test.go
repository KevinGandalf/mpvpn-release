package wgquick

import "testing"

func TestPQKEM(t *testing.T) {
	for conf, want := range map[string]string{
		"[Peer]\n" + PQMark + "ML-KEM-1024\nPresharedKey = abc\n":            "ML-KEM-1024",
		"[Peer]\r\n" + PQMark + "ML-KEM-1024\r\npresharedkey=abc\r\n":        "ML-KEM-1024",
		"[Peer]\nPresharedKey = abc\n":                                       "",
		"[Peer]\n" + PQMark + "ML-KEM-1024\nPublicKey = x\nPresharedKey = a": "",
		"[Peer]\n" + PQMark + "ML-KEM-1024\nPresharedKey =\n":                "",
	} {
		if got := PQKEM(conf); got != want {
			t.Errorf("%q: %q, want %q", conf, got, want)
		}
	}
}
