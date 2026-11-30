package dns

import (
	"net"
	"testing"
)

func TestBlockedDoH(t *testing.T) {
	for name, want := range map[string]bool{
		"use-application-dns.net.": true, "mask.icloud.com": true, "dns.google": true,
		"chrome.cloudflare-dns.com": true, "cloudflare-dns.com": true, "doh.mullvad.net": true,
		"google.com": false, "icloud.com": false, "mycloudflare-dns.com": false, "quad9.net": false,
	} {
		if got := blockedDoH(name); got != want {
			t.Errorf("blockedDoH(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestClientIsLAN(t *testing.T) {
	if clientIsLAN(&net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5353}) {
		t.Fatal("loopback (the MPVPN host itself) must not be blocked")
	}
	if !clientIsLAN(&net.UDPAddr{IP: net.ParseIP("192.0.2.77"), Port: 5353}) {
		t.Fatal("a LAN device must be blocked")
	}
}
