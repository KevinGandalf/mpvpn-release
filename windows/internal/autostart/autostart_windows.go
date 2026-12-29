package autostart

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

func schtasks(args ...string) ([]byte, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, filepath.Join(dir, "schtasks.exe"), args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return c.CombinedOutput()
}

// Enabled reports whether the task is there and on.
func Enabled(exe string) bool {
	out, err := schtasks("/Query", "/TN", TaskName, "/XML")
	return err == nil && active(out, exe)
}

// Set creates or removes the task. dir is a folder that only administrators
// can write to: nobody else may swap the description on its way.
func Set(on bool, exe, dir string) error {
	if !on {
		if _, err := schtasks("/Query", "/TN", TaskName); err != nil {
			return nil // there is none
		}
		return result(schtasks("/Delete", "/TN", TaskName, "/F"))
	}
	f := filepath.Join(dir, "autostart.xml")
	defer os.Remove(f)
	if err := os.WriteFile(f, encode(taskXML(exe)), 0o600); err != nil {
		return err
	}
	return result(schtasks("/Create", "/TN", TaskName, "/XML", f, "/F"))
}

func result(out []byte, err error) error {
	if err != nil {
		return fmt.Errorf("Windows-Aufgabenplanung: %w: %s", err, strings.TrimSpace(strings.ToValidUTF8(string(out), "?")))
	}
	return nil
}
