Rules for the Windows Filtering Platform: kill switch and DNS guard.

- Own code: `rules.go` (what is allowed, with a test that plays Windows) and
  `wfp_windows.go` (hands the rules to Windows).
- Copied from `tunnel/firewall` of golang.zx2c4.com/wireguard/windows v1.1.1
  (MIT, see LICENSE): `types_windows*.go`, `syscall_windows.go`,
  `zsyscall_windows.go`, `helpers_windows.go`. Changed: package name; the
  helpers that only WireGuard needs are gone; errors come from the return value,
  because these functions do not set the last error.

The kill switch's rules are neither dynamic nor persistent: they outlive the
program, also after a crash, and end when Windows restarts.
