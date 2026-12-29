//go:build !windows

package check

import (
	"errors"
	"net/netip"
)

func ReadFirewall() ([]Profile, []Rule)           { return nil, nil }
func AllowFirewall(string) error                  { return errors.New("only on Windows") }
func RemoveFirewall()                             {}
func DNSBypass(string) bool                       { return false }
func Bypass(netip.Addr, string) (got, known bool) { return false, false }
