package store

import (
	"fmt"
	"sort"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
)

type ListRow struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	UplinkName string `json:"uplink_name"`
	Priority   int    `json:"priority"`
	Enabled    bool   `json:"enabled"`
	// Template includes every service of a Split DNS template ("streaming");
	// Services single services ("banking/paypal"). Both are references,
	// resolved with the templates of the central repository at runtime.
	Template string   `json:"template"`
	Services []string `json:"services"`
	Domains  []string `json:"domains"`
	IPs      []string `json:"ips"`
	// Overrides sends single patterns of the list through another uplink
	// ("Netflix via wg-de" inside a streaming list via wg-nl).
	Overrides map[string]string `json:"overrides"`
	Entries   []ListEntry       `json:"entries,omitempty"`
	CreatedAt string            `json:"created_at"`
}

type ListEntry struct {
	ID    int64  `json:"id"`
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

func (s *Store) ListLists() ([]ListRow, error) {
	rows, err := s.db.Query(`SELECT id, name, uplink_name, priority, enabled, created_at FROM lists ORDER BY priority, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ListRow
	for rows.Next() {
		var l ListRow
		var en int
		if err := rows.Scan(&l.ID, &l.Name, &l.UplinkName, &l.Priority, &en, &l.CreatedAt); err != nil {
			return nil, err
		}
		l.Enabled = en == 1
		if err := s.fillEntries(&l); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Store) fillEntries(l *ListRow) error {
	rows, err := s.db.Query(`SELECT id, kind, value FROM list_entries WHERE list_id=? ORDER BY id`, l.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	l.Domains = []string{}
	l.IPs = []string{}
	l.Overrides = map[string]string{}
	l.Services = []string{}
	l.Template = ""
	l.Entries = nil
	for rows.Next() {
		var e ListEntry
		if err := rows.Scan(&e.ID, &e.Kind, &e.Value); err != nil {
			return err
		}
		l.Entries = append(l.Entries, e)
		switch e.Kind {
		case "domain":
			l.Domains = append(l.Domains, e.Value)
		case "ip":
			l.IPs = append(l.IPs, e.Value)
		case "template":
			l.Template = e.Value
		case "service":
			l.Services = append(l.Services, e.Value)
		case "override":
			if p, up, ok := strings.Cut(e.Value, "\t"); ok {
				l.Overrides[p] = up
			}
		}
	}
	return rows.Err()
}

func (s *Store) CreateList(l *ListRow) (int64, error) {
	if l.Name == "" || l.UplinkName == "" {
		return 0, fmt.Errorf("name and uplink_name required")
	}
	res, err := s.db.Exec(`INSERT INTO lists (name, uplink_name, priority, enabled) VALUES (?, ?, ?, ?)`,
		l.Name, l.UplinkName, l.Priority, 1)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	l.ID = id
	if err := s.replaceEntries(id, l); err != nil {
		return id, err
	}
	s.audit("create", "list", fmt.Sprint(id), l.Name)
	return id, nil
}

func (s *Store) UpdateList(l *ListRow) error {
	_, err := s.db.Exec(`UPDATE lists SET name=?, uplink_name=?, priority=?, enabled=? WHERE id=?`,
		l.Name, l.UplinkName, l.Priority, boolToInt(l.Enabled), l.ID)
	if err != nil {
		return err
	}
	if l.Domains != nil || l.IPs != nil || l.Overrides != nil || l.Services != nil || l.Template != "" {
		// Fields left out of the update keep their stored entries.
		cur := ListRow{ID: l.ID}
		if err := s.fillEntries(&cur); err != nil {
			return err
		}
		if l.Domains == nil {
			l.Domains = cur.Domains
		}
		if l.IPs == nil {
			l.IPs = cur.IPs
		}
		if l.Overrides == nil {
			l.Overrides = cur.Overrides
		}
		if l.Services == nil {
			l.Services = cur.Services
		}
		if l.Template == "" {
			l.Template = cur.Template
		} else if l.Template == "-" { // explicit "no template"
			l.Template = ""
		}
		if err := s.replaceEntries(l.ID, l); err != nil {
			return err
		}
	}
	s.audit("update", "list", fmt.Sprint(l.ID), l.Name)
	return nil
}

func (s *Store) DeleteList(id int64) error {
	var name string
	_ = s.db.QueryRow(`SELECT name FROM lists WHERE id=?`, id).Scan(&name)
	_, _ = s.db.Exec(`DELETE FROM list_entries WHERE list_id=?`, id)
	_, err := s.db.Exec(`DELETE FROM lists WHERE id=?`, id)
	if err == nil {
		s.audit("delete", "list", fmt.Sprint(id), name)
	}
	return err
}

func (s *Store) replaceEntries(listID int64, l *ListRow) error {
	domains, ips, overrides := l.Domains, l.IPs, l.Overrides
	if _, err := s.db.Exec(`DELETE FROM list_entries WHERE list_id=?`, listID); err != nil {
		return err
	}
	if t := strings.TrimSpace(l.Template); t != "" && t != "-" {
		if _, err := s.db.Exec(`INSERT INTO list_entries (list_id, kind, value) VALUES (?, 'template', ?)`, listID, t); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	for _, k := range l.Services {
		if k = strings.TrimSpace(k); k == "" || seen[k] {
			continue
		}
		seen[k] = true
		if _, err := s.db.Exec(`INSERT INTO list_entries (list_id, kind, value) VALUES (?, 'service', ?)`, listID, k); err != nil {
			return err
		}
	}
	for _, d := range domains {
		if d == "" {
			continue
		}
		if _, err := s.db.Exec(`INSERT INTO list_entries (list_id, kind, value) VALUES (?, 'domain', ?)`, listID, d); err != nil {
			return err
		}
	}
	for _, ip := range ips {
		if ip == "" {
			continue
		}
		if _, err := s.db.Exec(`INSERT INTO list_entries (list_id, kind, value) VALUES (?, 'ip', ?)`, listID, ip); err != nil {
			return err
		}
	}
	keys := make([]string, 0, len(overrides))
	for p := range overrides {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	for _, p := range keys {
		up := strings.TrimSpace(overrides[p])
		if strings.TrimSpace(p) == "" || up == "" {
			continue
		}
		if _, err := s.db.Exec(`INSERT INTO list_entries (list_id, kind, value) VALUES (?, 'override', ?)`, listID, strings.TrimSpace(p)+"\t"+up); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) AsListConfigs() ([]config.ListConfig, error) {
	rows, err := s.ListLists()
	if err != nil {
		return nil, err
	}
	var out []config.ListConfig
	for _, l := range rows {
		if !l.Enabled {
			continue
		}
		out = append(out, config.ListConfig{
			Name: l.Name, Uplink: l.UplinkName, Template: l.Template, Services: l.Services, Domains: l.Domains, IPs: l.IPs, Priority: l.Priority, Overrides: l.Overrides,
		})
	}
	return out, nil
}
