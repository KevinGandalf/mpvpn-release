// Package autostart starts MPVPN Lite when somebody signs in to Windows. A
// scheduled task does it: unlike the usual autostart it can give the program
// its administrator rights without asking every time.
package autostart

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"strings"
	"unicode/utf16"
)

// TaskName is also in the installer, which removes the task.
const TaskName = "MPVPN Lite"

// Flag tells the program that nobody clicked it: no browser, no questions.
const Flag = "-background"

// taskXML describes the task. A plain "schtasks /create" would not do: such a
// task does not start on battery and is ended after three days.
func taskXML(exe string) string {
	var p bytes.Buffer
	xml.EscapeText(&p, []byte(exe))
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Startet MPVPN Lite bei der Anmeldung.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <GroupId>S-1-5-32-544</GroupId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>` + p.String() + `</Command>
      <Arguments>` + Flag + `</Arguments>
    </Exec>
  </Actions>
</Task>
`
}

// encode writes the file the way Windows wants it: UTF-16 with a mark.
func encode(s string) []byte {
	out := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(strings.ReplaceAll(s, "\n", "\r\n"))) {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}

// active reads the output of "schtasks /query /xml": the task starts this
// program and nobody switched it off in Windows.
func active(out []byte, exe string) bool {
	s := strings.ToLower(string(bytes.ReplaceAll(out, []byte{0}, nil)))
	var p bytes.Buffer
	xml.EscapeText(&p, []byte(strings.ToLower(exe)))
	return strings.Contains(s, "<command>"+p.String()+"</command>") && !strings.Contains(s, "<enabled>false</enabled>")
}
