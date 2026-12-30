package main

import (
	"errors"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
)

// When the kernel refuses the rules (modules gone after a kernel update), the
// road-warrior access is taken out, so the rest of the firewall still loads.
func TestSafeGuard(t *testing.T) {
	defer func(f func(stack.InputGuard) error) { checkGuard = f }(checkGuard)
	c := &config.Config{}
	c.Admin.Listen = "0.0.0.0:8443"
	c.RoadWarrior.Enabled = true
	c.RoadWarrior.HTTP3.Enabled = true
	c.Admin.ManagementWG.Enabled = true

	checkGuard = func(stack.InputGuard) error { return nil }
	if eff, g, err := safeGuard(c, ":53"); err != nil || eff != c || g.RoadWarrior == "" || !g.RoadWarriorPSK.IsValid() {
		t.Fatalf("%+v %v", g, err)
	}
	checkGuard = func(g stack.InputGuard) error {
		if len(g.InboundUDP) > 0 {
			return errors.New("no fib module")
		}
		return nil
	}
	eff, g, err := safeGuard(c, ":53")
	if err == nil || eff.RoadWarrior.Enabled || g.RoadWarrior != "" || len(g.InboundUDP)+len(g.InboundTCP) != 0 || g.AdminPort != 8443 {
		t.Fatalf("%+v %v", g, err)
	}
	if !c.RoadWarrior.Enabled {
		t.Fatal("the stored configuration was changed")
	}
	// nothing from outside: the kernel is not asked
	checkGuard = func(stack.InputGuard) error { t.Fatal("asked"); return nil }
	if _, _, err := safeGuard(&config.Config{}, ":53"); err != nil {
		t.Fatal(err)
	}
}
