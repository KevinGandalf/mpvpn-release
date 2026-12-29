package config

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/sinkhole"
)

// applySinkholeSetting stores one dns_sinkhole… setting; "-" empties a list.
// Own lists and the entries for devices and VLANs are JSON, like "vlans".
func applySinkholeSetting(s *sinkhole.Config, key, val string) (err error) {
	none := val == "-"
	switch key {
	case "dns_sinkhole", "dns_sinkhole_host":
		if val != "yes" && val != "no" {
			return fmt.Errorf("%s: yes or no", key)
		}
		if key == "dns_sinkhole" {
			s.Enabled = val == "yes"
		} else {
			s.Host = val == "yes"
		}
	case "dns_sinkhole_lists":
		l := []string{}
		if !none {
			l, err = sinkhole.NormLists(strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == '\n' }))
		}
		if err == nil {
			s.Lists = l
		}
	case "dns_sinkhole_allow", "dns_sinkhole_deny":
		l := []string{}
		if !none {
			l, err = sinkhole.ParseNames(val)
		}
		if err == nil {
			if key == "dns_sinkhole_allow" {
				s.Allow = l
			} else {
				s.Deny = l
			}
		}
	case "dns_sinkhole_custom":
		var l []sinkhole.Custom
		if !none {
			if err = strictJSON(val, &l); err == nil {
				l, err = sinkhole.NormCustom(l)
			}
		}
		if err == nil {
			s.Custom = l
		}
	case "dns_sinkhole_targets":
		var l []sinkhole.Target
		if !none {
			if err = strictJSON(val, &l); err == nil {
				l, err = sinkhole.NormTargets(l)
			}
		}
		if err == nil {
			s.Targets = l
		}
	}
	if err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	return nil
}

func strictJSON(val string, v any) error {
	d := json.NewDecoder(strings.NewReader(val))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

// SinkholeSettings are the settings that hold the blocker's configuration.
var SinkholeSettings = []string{"dns_sinkhole", "dns_sinkhole_custom", "dns_sinkhole_lists", "dns_sinkhole_allow", "dns_sinkhole_deny", "dns_sinkhole_targets", "dns_sinkhole_host"}

func sinkholeSettingValue(s *sinkhole.Config, key string) string {
	// "-" stands for an empty list: an empty value means "use the config file"
	join := func(l []string, sep string) string {
		if len(l) == 0 {
			return "-"
		}
		return strings.Join(l, sep)
	}
	asJSON := func(v any, n int) string {
		if n == 0 {
			return "-"
		}
		b, _ := json.Marshal(v)
		return string(b)
	}
	switch key {
	case "dns_sinkhole":
		return yesNo(s.Enabled)
	case "dns_sinkhole_host":
		return yesNo(s.Host)
	case "dns_sinkhole_lists":
		return join(s.ListIDs(), ",")
	case "dns_sinkhole_allow":
		return join(s.Allow, " ")
	case "dns_sinkhole_deny":
		return join(s.Deny, " ")
	case "dns_sinkhole_custom":
		return asJSON(s.Custom, len(s.Custom))
	case "dns_sinkhole_targets":
		return asJSON(s.Targets, len(s.Targets))
	}
	return ""
}
