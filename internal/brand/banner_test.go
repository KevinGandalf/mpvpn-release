package brand

import "testing"

func TestASCIINotEmpty(t *testing.T) {
	if len(ASCIIPlain) < 100 || len(LogoPNG) < 1000 {
		t.Fatal("missing brand assets")
	}
}
