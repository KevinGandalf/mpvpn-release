// mpvpn-lite sends the internet traffic of a Windows PC through several
// WireGuard tunnels at once.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/KevinGandalf/mpvpn-win/internal/app"
	"github.com/KevinGandalf/mpvpn-win/internal/autostart"
	"github.com/KevinGandalf/mpvpn-win/internal/check"
	"github.com/KevinGandalf/mpvpn-win/internal/tray"
	"github.com/KevinGandalf/mpvpn-win/internal/updater"
	"github.com/KevinGandalf/mpvpn-win/internal/web"
	"github.com/KevinGandalf/mpvpn-win/internal/wfp"
	"github.com/KevinGandalf/mpvpn-win/internal/winnet"

	"golang.org/x/sys/windows"
)

// version is set by the build.
var version = "dev"

const (
	title     = "MPVPN Lite"
	mutexName = `Global\MPVPN-Lite`
)

// alive reports whether an instance is running, also one that hangs.
func alive() bool {
	name, _ := windows.UTF16PtrFromString(mutexName)
	h, err := windows.OpenMutex(windows.SYNCHRONIZE, false, name)
	if err != nil {
		return false
	}
	windows.CloseHandle(h)
	return true
}

func main() {
	firewall := flag.String("firewall", "", "add or remove the rules of the Windows firewall, then exit (used by the installer)")
	quit := flag.Bool("quit", false, "end a running MPVPN Lite (used by the installer)")
	unlock := flag.Bool("unlock", false, "end MPVPN Lite and the kill switch, so that the PC is online without tunnels")
	quiet := flag.Bool("quiet", false, "with -unlock: no message (used by the uninstaller)")
	background := flag.Bool(strings.TrimPrefix(autostart.Flag, "-"), false, "started by Windows: do not open the browser")
	flag.Parse()
	if err := run(*firewall, *quit, *unlock, *quiet, *background); err != nil {
		slog.Error("stopped", "error", err)
		if *firewall == "" && !*quit && !*quiet && !*background {
			message(err.Error(), windows.MB_ICONERROR)
		}
		os.Exit(1)
	}
}

func message(text string, icon uint32) {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString(title)
	windows.MessageBox(0, t, c, windows.MB_OK|icon|windows.MB_SETFOREGROUND)
}

func run(firewall string, quit, unlock, quiet, background bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		if firewall != "" || quit || quiet || background {
			return errors.New("Administratorrechte fehlen")
		}
		if unlock {
			return elevate(exe, "-unlock")
		}
		return elevate(exe, "")
	}
	switch firewall {
	case "":
	case "add":
		return check.AllowFirewall(exe)
	case "remove":
		check.RemoveFirewall()
		return nil
	default:
		return errors.New("-firewall: add or remove")
	}

	dir, err := dataDir()
	if err != nil {
		return fmt.Errorf("Datenordner: %w", err)
	}
	inst := filepath.Join(dir, "running")
	if quit {
		return stopOther(inst)
	}
	if unlock {
		// A program that hangs may not answer; the rules can go anyway.
		stopErr := stopOther(inst)
		if err := wfp.Release(); err != nil {
			return fmt.Errorf("Die Sperre ließ sich nicht aufheben: %w. Bitte Windows neu starten.", err)
		}
		if quiet {
			return nil
		}
		if stopErr != nil || alive() {
			return errors.New("Die Sperre ist aufgehoben, aber MPVPN Lite reagiert nicht. Bitte im Task-Manager beenden.")
		}
		message("Die Sperre ist aufgehoben. Der PC geht jetzt ohne Tunnel ins Internet.", windows.MB_ICONINFORMATION)
		return nil
	}
	// Only one instance: a second start opens the page of the first.
	name, _ := windows.UTF16PtrFromString(mutexName)
	mutex, err := windows.CreateMutex(nil, false, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		if background {
			return nil
		}
		url, err := askOther(inst, "ticket")
		if err != nil {
			return errors.New("MPVPN Lite läuft schon, antwortet aber nicht. Bitte im Task-Manager beenden und neu starten.")
		}
		return openBrowser(url)
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(mutex)

	logs, err := openLog(filepath.Join(dir, "log.txt"))
	if err != nil {
		return err
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	slog.Info("start", "version", version)

	a, err := app.New(dir, func(f func(string)) (app.Net, error) { return winnet.Start(f) }, killSwitch{})
	if err != nil {
		return fmt.Errorf("Einstellungen lesen: %w", err)
	}
	l, err := web.Listen()
	if err != nil {
		return fmt.Errorf("Webinterface: %w", err)
	}
	done := make(chan struct{})
	var once sync.Once
	up := updater.New(version, dir, a.Dial)
	up.Auto = a.CheckUpdates
	var updating atomic.Bool
	up.Install = func(file string) error {
		// Its first step is to end this program; then it starts the new one.
		c := exec.Command(file, "/S", "/UPDATE")
		if err := c.Start(); err != nil {
			return err
		}
		updating.Store(true)
		go func() {
			err := c.Wait() // still here: it did not get far
			updating.Store(false)
			slog.Error("installer ended without an update", "error", err)
		}()
		return nil
	}
	s := &web.Server{App: a, Updates: up, Exe: exe, Logs: logs.tail, Secret: web.Token(), Version: version, Autostart: startup{exe, dir},
		Quit: func() { time.Sleep(200 * time.Millisecond); once.Do(func() { close(done) }) }}
	ready := make(chan error, 1)
	go func() { ready <- s.Serve(l) }()
	// The folder is readable for administrators only, see dataDir.
	if err := os.WriteFile(inst, []byte(l.Addr().String()+"\n"+s.Secret), 0o600); err != nil {
		return err
	}
	defer os.Remove(inst)
	if url, err := askOther(inst, "ticket"); err != nil {
		return fmt.Errorf("Webinterface: %w", err)
	} else if background {
		slog.Info("started with Windows")
	} else if err := openBrowser(url); err != nil {
		slog.Warn("browser", "error", err)
	}
	symbol := &tray.Tray{App: a, Open: func() error { return openBrowser(s.Ticket()) }, Quit: s.Quit}
	if err := symbol.Start(); err != nil {
		slog.Warn("symbol beside the clock", "error", err)
	} else {
		defer symbol.Stop()
	}
	go a.Resume()
	go up.Run(context.Background())
	select {
	case <-done:
		err = nil
	case err = <-ready:
	}
	if updating.Load() {
		a.Suspend()
	} else {
		a.Shutdown()
	}
	slog.Info("end")
	return err
}

type killSwitch struct{}

func (killSwitch) Locked() (bool, error) { return wfp.Locked() }
func (killSwitch) Engage(lan bool) error { return wfp.Apply(wfp.Mode{Kill: true, LAN: lan}, 0) }
func (killSwitch) Release() error        { return wfp.Release() }

type startup struct{ exe, dir string }

func (s startup) Enabled() bool     { return autostart.Enabled(s.exe) }
func (s startup) Set(on bool) error { return autostart.Set(on, s.exe, s.dir) }

// elevate starts the program again with administrator rights (UAC prompt):
// network cards and routes need them.
func elevate(exe, args string) error {
	verb, _ := windows.UTF16PtrFromString("runas")
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	var argp *uint16
	if args != "" {
		if argp, err = windows.UTF16PtrFromString(args); err != nil {
			return err
		}
	}
	err = windows.ShellExecute(0, verb, file, argp, nil, windows.SW_NORMAL)
	if errors.Is(err, windows.ERROR_CANCELLED) {
		return nil // the user said no
	}
	return err
}

// dataDir returns %ProgramData%\MPVPN Lite, closed to everybody but
// administrators and the system: it holds private keys.
func dataDir() (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, title)
	sd, err := windows.SecurityDescriptorFromString("O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return "", err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	err = windows.CreateDirectory(p, sa)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) && !ownedByAdmins(dir) {
		// Everybody may create folders in ProgramData. Somebody without
		// administrator rights made this one, maybe with files inside that
		// stay readable to them (the key in "running"). Start with a clean one.
		if err := os.Rename(dir, fmt.Sprintf("%s (fremd %s)", dir, time.Now().Format("2006-01-02 150405"))); err != nil {
			return "", fmt.Errorf("%s gehört keinem Administrator. Bitte den Ordner löschen: %w", dir, err)
		}
		err = windows.CreateDirectory(p, sa) // must be ours now
		if err != nil {
			return "", err
		}
	}
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return "", err
	}
	// It existed: set the rights again.
	if fi, err := os.Lstat(dir); err != nil {
		return "", err
	} else if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%s ist kein normaler Ordner", dir)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return "", err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return "", err
	}
	return dir, windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, acl, nil)
}

// ownedByAdmins: dataDir makes the administrators the owner. A folder without
// administrator rights cannot get them as its owner.
func ownedByAdmins(path string) bool {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	return err == nil && (owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || owner.IsWellKnown(windows.WinLocalSystemSid))
}

// openBrowser asks the desktop to open url, so that the browser runs with the
// user's normal rights and not as administrator.
func openBrowser(url string) error {
	win, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return err
	}
	c := exec.Command(filepath.Join(win, "explorer.exe"), url)
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	if err := c.Start(); err != nil {
		return err
	}
	go c.Wait()
	return nil
}

// askOther talks to the running instance.
func askOther(inst, what string) (string, error) {
	b, err := os.ReadFile(inst)
	if err != nil {
		return "", err
	}
	addr, secret, ok := strings.Cut(string(b), "\n")
	if h, _, err := net.SplitHostPort(addr); !ok || err != nil || h != "127.0.0.1" {
		return "", errors.New("broken file")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+"/own/"+what, nil)
	if err != nil {
		return "", err
	}
	r.Header.Set("X-MPVPN-Secret", secret)
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(r)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New(resp.Status)
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return string(out), err
}

// stopOther ends the running instance and waits until it is gone.
func stopOther(inst string) error {
	if _, err := os.Stat(inst); err != nil {
		return nil
	}
	if _, err := askOther(inst, "quit"); err != nil {
		os.Remove(inst) // left over from a crash
		return nil
	}
	for range 100 {
		if _, err := os.Stat(inst); err != nil {
			time.Sleep(500 * time.Millisecond) // the process ends right after
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("still running")
}

// logFile keeps the last lines in memory for the page.
type logFile struct {
	mu   sync.Mutex
	f    *os.File
	last bytes.Buffer
}

func openLog(path string) (*logFile, error) {
	if fi, err := os.Stat(path); err == nil && fi.Size() > 1<<20 {
		os.Remove(path + ".old")
		os.Rename(path, path+".old")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	return &logFile{f: f}, err
}

func (l *logFile) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last.Len() > 64<<10 {
		b := l.last.Bytes()
		b = append([]byte(nil), b[len(b)-32<<10:]...)
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b = b[i+1:]
		}
		l.last.Reset()
		l.last.Write(b)
	}
	l.last.Write(p)
	return l.f.Write(p)
}

func (l *logFile) tail() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.last.String()
}
