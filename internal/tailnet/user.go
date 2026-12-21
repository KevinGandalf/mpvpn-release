package tailnet

import (
	"fmt"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"sync"
)

// UplinkUser runs the tailscaled of the Tailscale uplinks. The firewall marks
// the sockets of this user (table inet mpvpn_ts), so tailscaled's own traffic
// – WireGuard to the peers, DERP relays, the coordination server – goes
// straight to the WAN like the WireGuard packets of the other uplinks, while
// the kill switch stays closed for everything else.
const UplinkUser = "mpvpn-ts"

var (
	userMu sync.Mutex
	// lookupUser and addUser are replaced in tests.
	lookupUser = user.Lookup
	addUser    = func(name string) error {
		if p, err := exec.LookPath("adduser"); err == nil && isBusybox(p) {
			// Alpine (BusyBox): system user, no home, no login
			out, err := exec.Command(p, "-S", "-D", "-H", "-h", "/var/empty", "-s", "/sbin/nologin", name).CombinedOutput()
			if err != nil {
				return fmt.Errorf("adduser: %v: %s", err, strings.TrimSpace(string(out)))
			}
			return nil
		}
		p, err := exec.LookPath("useradd")
		if err != nil {
			return fmt.Errorf("neither BusyBox adduser nor useradd found to create the user %s", name)
		}
		out, err := exec.Command(p, "--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--user-group", name).CombinedOutput()
		if err != nil {
			return fmt.Errorf("useradd: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
)

func isBusybox(path string) bool {
	out, _ := exec.Command(path, "--help").CombinedOutput()
	return strings.Contains(string(out), "BusyBox")
}

// EnsureUplinkUser returns the uid/gid of UplinkUser, creating the system
// user when it does not exist yet (also on every boot of the RAM-disk image).
func EnsureUplinkUser() (uint32, uint32, error) {
	userMu.Lock()
	defer userMu.Unlock()
	u, err := lookupUser(UplinkUser)
	if err != nil {
		if err := addUser(UplinkUser); err != nil {
			return 0, 0, err
		}
		if u, err = lookupUser(UplinkUser); err != nil {
			return 0, 0, fmt.Errorf("user %s: %w", UplinkUser, err)
		}
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil || uid == 0 {
		return 0, 0, fmt.Errorf("user %s: unusable uid/gid %s/%s", UplinkUser, u.Uid, u.Gid)
	}
	return uint32(uid), uint32(gid), nil
}

type userT = user.User
