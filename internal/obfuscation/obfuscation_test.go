package obfuscation

import (
	"bytes"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	payload := []byte("hello-wg")
	var buf bytes.Buffer
	if err := writeFrame(&buf, payload); err != nil {
		t.Fatal(err)
	}
	got, err := readFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("got %q", got)
	}
}

func TestFrameRejectsEmptyAndHuge(t *testing.T) {
	if err := writeFrame(&bytes.Buffer{}, nil); err == nil {
		t.Fatal("empty")
	}
	huge := make([]byte, maxDatagram+1)
	if err := writeFrame(&bytes.Buffer{}, huge); err == nil {
		t.Fatal("huge")
	}
	var buf bytes.Buffer
	buf.Write([]byte{0x08, 0x00}) // 2048 ok? 0x0800 = 2048 == max, allowed
	buf.Write(make([]byte, 2048))
	if _, err := readFrame(&buf); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	buf.Write([]byte{0x08, 0x01}) // 2049
	if _, err := readFrame(&buf); err == nil {
		t.Fatal("expected reject")
	}
}

func TestStartRequiresToken(t *testing.T) {
	s := New("tls", "127.0.0.1:0", "127.0.0.1:1", "")
	if err := s.Start(); err == nil {
		t.Fatal("expected token required")
	}
}
