package store

import (
	"encoding/json"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/dhcp"
)

// DHCP leases and static assignments; the server configuration is one JSON
// setting ("dhcp").

func (s *Store) LoadLeases() ([]dhcp.Lease, error) {
	rows, err := s.db.Query(`SELECT mac, ip, hostname, expires FROM dhcp_leases`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []dhcp.Lease
	for rows.Next() {
		var l dhcp.Lease
		var exp int64
		if err := rows.Scan(&l.MAC, &l.IP, &l.Hostname, &exp); err != nil {
			return nil, err
		}
		l.Expires = time.Unix(exp, 0)
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Store) SaveLease(l dhcp.Lease) error {
	_, err := s.db.Exec(`INSERT INTO dhcp_leases (mac, ip, hostname, expires) VALUES (?, ?, ?, ?)
		ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, hostname=excluded.hostname, expires=excluded.expires`,
		l.MAC, l.IP, l.Hostname, l.Expires.Unix())
	return err
}

func (s *Store) DeleteLease(mac string) error {
	_, err := s.db.Exec(`DELETE FROM dhcp_leases WHERE mac=?`, mac)
	return err
}

func (s *Store) ListStatics() ([]dhcp.Static, error) {
	rows, err := s.db.Query(`SELECT mac, ip, hostname FROM dhcp_static ORDER BY ip`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []dhcp.Static{}
	for rows.Next() {
		var st dhcp.Static
		if err := rows.Scan(&st.MAC, &st.IP, &st.Hostname); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

func (s *Store) SaveStatic(st dhcp.Static) error {
	_, err := s.db.Exec(`INSERT INTO dhcp_static (mac, ip, hostname) VALUES (?, ?, ?)
		ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, hostname=excluded.hostname`, st.MAC, st.IP, st.Hostname)
	if err == nil {
		s.audit("save", "dhcp_static", st.MAC, st.IP+" "+st.Hostname)
	}
	return err
}

func (s *Store) DeleteStatic(mac string) error {
	_, err := s.db.Exec(`DELETE FROM dhcp_static WHERE mac=?`, mac)
	if err == nil {
		s.audit("delete", "dhcp_static", mac, "")
	}
	return err
}

func (s *Store) DHCPConfig() (dhcp.Config, error) {
	var c dhcp.Config
	v, err := s.GetSetting("dhcp")
	if err != nil || v == "" {
		return c, err
	}
	err = json.Unmarshal([]byte(v), &c)
	return c, err
}

func (s *Store) SetDHCPConfig(c dhcp.Config) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := s.SetSetting("dhcp", string(b)); err != nil {
		return err
	}
	state := "off"
	if c.Enabled {
		state = "on"
	}
	s.audit("update", "dhcp", "", state+" "+c.RangeStart+"-"+c.RangeEnd)
	return nil
}
