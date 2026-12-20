package clients

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Notifier sends one HTTP POST per new device to a URL (ntfy, Gotify's
// message endpoint with ?token=, a webhook). The body is plain text, the
// title goes in the Title header (ntfy). Requests leave like every other
// connection of the box: through the tunnels, never past them.
type Notifier struct {
	mu     sync.Mutex
	url    string
	sent   []time.Time
	client *http.Client
}

// notifyPerHour caps the messages, so a burst of random MAC addresses does
// not flood the phone; the rest is only in the admin UI and the log.
const notifyPerHour = 20

// NewNotifier creates a notifier without a URL.
func NewNotifier() *Notifier {
	d := &net.Dialer{Timeout: 10 * time.Second}
	return &Notifier{client: &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DialContext: d.DialContext,
		TLSHandshakeTimeout: 10 * time.Second, MaxIdleConns: 1, IdleConnTimeout: 30 * time.Second}}}
}

// SetURL sets where messages go ("" = nowhere).
func (n *Notifier) SetURL(u string) { n.mu.Lock(); n.url = u; n.mu.Unlock() }

// Text is the message for a: what, where, which address.
func Text(a Alert) (title, body string) {
	name := a.Hostname
	if name == "" {
		name = a.Vendor
	}
	if name == "" {
		name = "unbekanntes Gerät"
	}
	where := a.Network
	if a.VLAN != 0 {
		where = fmt.Sprintf("%s (VLAN %d)", a.Network, a.VLAN)
	}
	body = fmt.Sprintf("%s – %s, MAC %s", name, a.IP, a.MAC)
	if a.Vendor != "" && a.Vendor != name {
		body += ", " + a.Vendor
	}
	if where != "" {
		body += ", Netz " + where
	}
	return "MPVPN: neues Gerät im Netz", body
}

// Send posts a in the background. It returns false when nothing was sent
// (no URL or the hourly cap reached).
func (n *Notifier) Send(a Alert) bool {
	n.mu.Lock()
	u := n.url
	cut := time.Now().Add(-time.Hour)
	keep := n.sent[:0]
	for _, t := range n.sent {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	n.sent = keep
	if u == "" || len(n.sent) >= notifyPerHour {
		n.mu.Unlock()
		return false
	}
	n.sent = append(n.sent, time.Now())
	n.mu.Unlock()
	go func() { _ = n.post(context.Background(), u, a) }()
	return true
}

func (n *Notifier) post(ctx context.Context, u string, a Alert) error {
	title, body := Text(a)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("Title", title)
	req.Header.Set("Tags", "warning")
	req.Header.Set("User-Agent", "MPVPN")
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("notify: HTTP %d", resp.StatusCode)
	}
	return nil
}
