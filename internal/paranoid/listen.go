package paranoid

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Protocols a knock can arrive on, with their usual port.
var Protocols = map[string]int{
	"imap":       143,
	"imaps":      993,
	"smtp":       25,
	"submission": 587,
	"dns":        53,
}

// ProtocolOrder is the display order.
var ProtocolOrder = []string{"imaps", "imap", "submission", "smtp", "dns"}

// listener is one open knock port.
type listener struct {
	proto string
	addr  string
	close func()
}

const (
	connTimeout = 15 * time.Second
	maxLines    = 6
)

// serve opens proto on addr and calls ok(source) for every valid knock.
func serve(proto, addr string, v *verifier, cert *tls.Certificate, ok func(string)) (*listener, error) {
	if proto == "dns" {
		pc, err := net.ListenPacket("udp4", addr)
		if err != nil {
			return nil, err
		}
		go serveDNS(pc, v, ok)
		return &listener{proto: proto, addr: pc.LocalAddr().String(), close: func() { pc.Close() }}, nil
	}
	if _, known := Protocols[proto]; !known {
		return nil, fmt.Errorf("paranoid: unknown protocol %q", proto)
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, err
	}
	if proto == "imaps" {
		if cert == nil {
			ln.Close()
			return nil, errors.New("paranoid: imaps needs a certificate")
		}
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12})
	}
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(connTimeout))
				src := proto + " " + hostOf(c.RemoteAddr())
				if proto == "imap" || proto == "imaps" {
					imapSession(c, v, func() { ok(src) })
				} else {
					smtpSession(c, v, func() { ok(src) })
				}
			}()
		}
	}()
	return &listener{proto: proto, addr: ln.Addr().String(), close: func() { ln.Close() }}, nil
}

func hostOf(a net.Addr) string {
	if h, _, err := net.SplitHostPort(a.String()); err == nil {
		return h
	}
	return a.String()
}

// imapSession: banner, any LOGIN fails – a valid token in the password counts.
func imapSession(c net.Conn, v *verifier, ok func()) {
	w := bufio.NewWriter(c)
	r := bufio.NewReaderSize(c, 1024)
	fmt.Fprint(w, "* OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE AUTH=PLAIN] Dovecot ready.\r\n")
	_ = w.Flush()
	for i := 0; i < maxLines; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			fmt.Fprint(w, "* BAD Error in IMAP command received by server.\r\n")
			_ = w.Flush()
			continue
		}
		tag, cmd := f[0], strings.ToUpper(f[1])
		switch cmd {
		case "CAPABILITY":
			fmt.Fprintf(w, "* CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE AUTH=PLAIN\r\n%s OK Pre-login capabilities listed, post-login capabilities have more.\r\n", tag)
		case "LOGIN":
			if len(f) >= 4 && v.check(strings.Trim(f[3], `"`)) {
				ok()
			}
			time.Sleep(time.Second) // like a real server after a failed login
			fmt.Fprintf(w, "%s NO [AUTHENTICATIONFAILED] Authentication failed.\r\n", tag)
		case "AUTHENTICATE":
			if len(f) >= 4 && checkPlain(v, f[3]) {
				ok()
			}
			time.Sleep(time.Second)
			fmt.Fprintf(w, "%s NO [AUTHENTICATIONFAILED] Authentication failed.\r\n", tag)
		case "LOGOUT":
			fmt.Fprintf(w, "* BYE Logging out\r\n%s OK Logout completed.\r\n", tag)
			_ = w.Flush()
			return
		case "NOOP":
			fmt.Fprintf(w, "%s OK NOOP completed.\r\n", tag)
		default:
			fmt.Fprintf(w, "%s BAD Error in IMAP command %s: Unknown command.\r\n", tag, cmd)
		}
		_ = w.Flush()
	}
}

// checkPlain: SASL PLAIN (base64 "authzid\0user\0password").
func checkPlain(v *verifier, b64 string) bool {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return false
	}
	parts := strings.Split(string(raw), "\x00")
	return len(parts) == 3 && v.check(parts[2])
}

// smtpSession: Postfix-like dialogue, AUTH PLAIN always fails.
func smtpSession(c net.Conn, v *verifier, ok func()) {
	w := bufio.NewWriter(c)
	r := bufio.NewReaderSize(c, 1024)
	fmt.Fprint(w, "220 mail.localdomain ESMTP Postfix\r\n")
	_ = w.Flush()
	for i := 0; i < maxLines; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		f := strings.Fields(line)
		cmd := ""
		if len(f) > 0 {
			cmd = strings.ToUpper(f[0])
		}
		switch cmd {
		case "EHLO":
			fmt.Fprint(w, "250-mail.localdomain\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-AUTH PLAIN LOGIN\r\n250-ENHANCEDSTATUSCODES\r\n250 8BITMIME\r\n")
		case "HELO":
			fmt.Fprint(w, "250 mail.localdomain\r\n")
		case "AUTH":
			if len(f) >= 3 && strings.EqualFold(f[1], "PLAIN") && checkPlain(v, f[2]) {
				ok()
			}
			time.Sleep(time.Second)
			fmt.Fprint(w, "535 5.7.8 Error: authentication failed: authentication failure\r\n")
		case "QUIT":
			fmt.Fprint(w, "221 2.0.0 Bye\r\n")
			_ = w.Flush()
			return
		case "NOOP", "RSET":
			fmt.Fprint(w, "250 2.0.0 Ok\r\n")
		default:
			fmt.Fprint(w, "502 5.5.2 Error: command not recognized\r\n")
		}
		_ = w.Flush()
	}
}

// serveDNS: the first label of the question is the token; every answer is
// NXDOMAIN.
func serveDNS(pc net.PacketConn, v *verifier, ok func(string)) {
	buf := make([]byte, 1500)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		h, err := p.Start(buf[:n])
		if err != nil || h.Response {
			continue
		}
		q, err := p.Question()
		if err != nil {
			continue
		}
		name := q.Name.String()
		if i := strings.IndexByte(name, '.'); i > 0 && v.check(name[:i]) {
			ok("dns " + hostOf(addr))
		}
		resp := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true, RCode: dnsmessage.RCodeNameError},
			Questions: []dnsmessage.Question{q},
		}
		if out, err := resp.Pack(); err == nil {
			_, _ = pc.WriteTo(out, addr)
		}
	}
}
