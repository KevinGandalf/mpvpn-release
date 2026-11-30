# amneziawg-go (patched copy)

Copy of github.com/amnezia-vpn/amneziawg-go/v3 v3.1.20260828 (MIT, see LICENSE),
used through a replace directive in ../../go.mod. Tests removed.

Patch: device/timers.go resets timer.duration while holding modifyingLock.
Upstream writes it after the unlock: a data race with Timer.Mod/Del (go test -race),
and a Mod that runs in between is lost. Drop this copy once upstream fixes it.
