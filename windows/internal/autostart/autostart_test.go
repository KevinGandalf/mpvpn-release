package autostart

import (
	"encoding/xml"
	"io"
	"strings"
	"testing"
)

func TestTask(t *testing.T) {
	exe := `C:\Program Files\A & B\mpvpn-lite.exe`
	x := taskXML(exe)
	d := xml.NewDecoder(strings.NewReader(x))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	var task struct {
		Settings struct{ ExecutionTimeLimit, DisallowStartIfOnBatteries string }
		Actions  struct {
			Exec struct{ Command, Arguments string }
		}
	}
	if err := d.Decode(&task); err != nil {
		t.Fatal(err)
	}
	if task.Actions.Exec.Command != exe || task.Actions.Exec.Arguments != Flag ||
		task.Settings.ExecutionTimeLimit != "PT0S" || task.Settings.DisallowStartIfOnBatteries != "false" {
		t.Errorf("%+v", task)
	}
	out := encode(x)
	if !active(out, strings.ToUpper(exe)) {
		t.Error("own task not recognised")
	}
	if active(encode(strings.Replace(x, "<Enabled>true", "<Enabled>false", 1)), exe) {
		t.Error("switched off in Windows, but reported as on")
	}
	if active(out, `D:\mpvpn-lite.exe`) || active(nil, exe) {
		t.Error("task of another program")
	}
}
