package paranoid

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Knock sends one heartbeat to target, e.g. imaps://box.example:993,
// submission://1.2.3.4:587, dns://1.2.3.4:53 (port optional). The server
// answers like a failed login / unknown name either way, so success can only
// be seen on the box (admin UI, log).
func Knock(target string, key []byte) error {
	u, err := url.Parse(target)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return fmt.Errorf("target must look like imaps://host[:port] (imap, imaps, smtp, submission, dns)")
	}
	proto := strings.ToLower(u.Scheme)
	port := Protocols[proto]
	if port == 0 {
		return fmt.Errorf("unknown protocol %q", proto)
	}
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil {
			return err
		}
	}
	addr := net.JoinHostPort(u.Hostname(), strconv.Itoa(port))
	tok := Token(key, time.Now())
	user := "info"
	if u.User != nil && u.User.Username() != "" {
		user = u.User.Username()
	}
	if proto == "dns" {
		return knockDNS(addr, tok)
	}
	d := net.Dialer{Timeout: 15 * time.Second}
	var c net.Conn
	if proto == "imaps" {
		c, err = tls.DialWithDialer(&d, "tcp", addr, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- self-signed decoy; the token is authenticated by HMAC
	} else {
		c, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReader(c)
	if _, err := r.ReadString('\n'); err != nil {
		return fmt.Errorf("no greeting: %w", err)
	}
	expect := func(prefix string) error {
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return err
			}
			if strings.HasPrefix(l, prefix) {
				return nil
			}
		}
	}
	if proto == "imap" || proto == "imaps" {
		fmt.Fprintf(c, "a1 LOGIN %s %s\r\n", user, tok)
		if err := expect("a1 "); err != nil {
			return err
		}
		fmt.Fprint(c, "a2 LOGOUT\r\n")
		return nil
	}
	fmt.Fprint(c, "EHLO mail\r\n")
	if err := expect("250 "); err != nil {
		return err
	}
	fmt.Fprintf(c, "AUTH PLAIN %s\r\n", base64.StdEncoding.EncodeToString([]byte("\x00"+user+"\x00"+tok)))
	if err := expect("5"); err != nil {
		return err
	}
	fmt.Fprint(c, "QUIT\r\n")
	return nil
}

func knockDNS(addr, tok string) error {
	name, err := dnsmessage.NewName(tok + ".mail.example.org.")
	if err != nil {
		return err
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(time.Now().UnixNano()), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, err := q.Pack()
	if err != nil {
		return err
	}
	c, err := net.DialTimeout("udp", addr, 10*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(b); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	_, err = c.Read(buf)
	return err
}
