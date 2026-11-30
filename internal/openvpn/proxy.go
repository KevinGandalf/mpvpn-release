package openvpn

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"golang.org/x/net/proxy"
)

// dialViaProxy opens a TCP connection to target through an HTTP (CONNECT) or
// SOCKS5 proxy, using dial for the connection to the proxy itself.
func dialViaProxy(ctx context.Context, px *Proxy, dial func(ctx context.Context, network, addr string) (net.Conn, error), target string) (net.Conn, error) {
	paddr := net.JoinHostPort(px.Host, strconv.Itoa(px.Port))
	switch px.Type {
	case "socks":
		var auth *proxy.Auth
		if px.User != "" {
			auth = &proxy.Auth{User: px.User, Password: px.Pass}
		}
		d, err := proxy.SOCKS5("tcp", paddr, auth, ctxDialer(dial))
		if err != nil {
			return nil, err
		}
		cd, ok := d.(proxy.ContextDialer)
		if !ok {
			return nil, errors.New("socks proxy: no context dialer")
		}
		c, err := cd.DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, fmt.Errorf("socks proxy %s: %w", paddr, err)
		}
		return c, nil
	case "http":
		c, err := dial(ctx, "tcp4", paddr)
		if err != nil {
			return nil, fmt.Errorf("http proxy %s: %w", paddr, err)
		}
		if dl, ok := ctx.Deadline(); ok {
			_ = c.SetDeadline(dl)
		} else {
			_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		}
		req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nUser-Agent: MPVPN\r\n"
		if px.User != "" {
			req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(px.User+":"+px.Pass)) + "\r\n"
		}
		req += "\r\n"
		if _, err := c.Write([]byte(req)); err != nil {
			c.Close()
			return nil, err
		}
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("http proxy %s: %w", paddr, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			c.Close()
			return nil, fmt.Errorf("http proxy %s: CONNECT %s: %s", paddr, target, resp.Status)
		}
		_ = c.SetDeadline(time.Time{})
		if br.Buffered() > 0 { // the server spoke before us: hand those bytes over
			return &bufferedConn{Conn: c, r: br}, nil
		}
		return c, nil
	}
	return nil, fmt.Errorf("unknown proxy type %q", px.Type)
}

type ctxDialer func(ctx context.Context, network, addr string) (net.Conn, error)

func (d ctxDialer) Dial(network, addr string) (net.Conn, error) {
	return d(context.Background(), network, addr)
}
func (d ctxDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d(ctx, network, addr)
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }
