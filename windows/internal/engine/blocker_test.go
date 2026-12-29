package engine

import (
	"net"
	"testing"

	"github.com/KevinGandalf/mpvpn-win/internal/core/sinkhole"

	"golang.org/x/net/dns/dnsmessage"
)

func blockerWith(allow, deny []string) *sinkhole.Engine {
	b := sinkhole.New("", nil)
	b.SetStats(true, false)
	b.Configure(sinkhole.Config{Enabled: true, Host: true, Lists: []string{}, Allow: allow, Deny: deny})
	return b
}

func TestBlocker(t *testing.T) {
	pc, e, _ := setup(t, Sites)
	b := blockerWith([]string{"gut.ads.example"}, []string{"ads.example", "fritz.box"})
	e.DNS.Blocker.Store(b)
	ip := func(name string) [4]byte {
		t.Helper()
		m := lookup(t, pc, name, dnsmessage.TypeA)
		if len(m.Answers) == 0 {
			t.Fatalf("%s: %+v", name, m)
		}
		return m.Answers[len(m.Answers)-1].Body.(*dnsmessage.AResource).A
	}
	none := [4]byte{}
	if ip("Banner.ADS.example.") != none {
		t.Error("listed name answered")
	}
	if ip("example.com.") != webIP.As4() || ip("gut.ads.example.") != webIP.As4() {
		t.Error("allowed name blocked")
	}
	if ip("alias.example.com.") != none {
		t.Error("tracker behind a CNAME answered")
	}
	if m := lookup(t, pc, "ads.example.", 65); len(m.Answers) != 0 || m.RCode != dnsmessage.RCodeSuccess {
		t.Errorf("HTTPS record: %+v", m)
	}
	if m := lookup(t, pc, dohCanary+".", dnsmessage.TypeA); m.RCode != dnsmessage.RCodeNameError {
		t.Errorf("canary: %+v", m)
	}
	if r := b.Report(9, pcIP); r.Total != 4 || r.Blocked != 2 {
		t.Errorf("counted %d, blocked %d", r.Total, r.Blocked)
	}
	b.Configure(sinkhole.Config{Host: true})
	if ip("banner.ads.example.") != webIP.As4() {
		t.Error("still blocked after switching off")
	}
}

func TestBlockerOverTCP(t *testing.T) {
	d := newDNS(nil)
	d.Blocker.Store(blockerWith(nil, []string{"ads.example"}))
	pc, client := net.Pipe()
	server, far := net.Pipe()
	go d.filterTCP(client, server)
	defer pc.Close()
	query := func(name string) []byte {
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: 5}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		b, _ := m.Pack()
		if err := writeFrame(pc, b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	answer := func() (m dnsmessage.Message) {
		b, err := readFrame(pc)
		if err != nil || m.Unpack(b) != nil {
			t.Fatal(err)
		}
		return m
	}
	query("x.ads.example.") // never reaches the resolver
	if m := answer(); len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{} {
		t.Fatalf("%+v", m)
	}
	q := query("example.com.")
	got, err := readFrame(far)
	if err != nil || string(got) != string(q) {
		t.Fatal("the resolver got something else", err)
	}
	var m dnsmessage.Message
	m.Unpack(q)
	m.Response = true
	r, _ := m.Pack()
	go writeFrame(far, r)
	if m := answer(); !m.Response || m.ID != 5 {
		t.Fatalf("%+v", m)
	}
}
