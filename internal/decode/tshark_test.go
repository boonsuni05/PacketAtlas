package decode

import (
	"strings"
	"testing"
)

func TestMissingBinary(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	t.Setenv("ProgramFiles", t.TempDir())
	if _, err := Binary(); err == nil || !strings.Contains(err.Error(), "TShark is missing") {
		t.Fatal(err)
	}
}
func TestMalformedRow(t *testing.T) {
	if _, err := parse("1\tgarbled"); err == nil {
		t.Fatal("accepted invalid decoder output")
	}
}
