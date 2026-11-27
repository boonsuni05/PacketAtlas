package report

import (
	"bytes"
	"packetatlas/internal/atlas"
	"strings"
	"testing"
)

func TestCaptureLabelsAreText(t *testing.T) {
	label := "<img src=x onerror=alert(1)>"
	e := &atlas.Exchange{Protocol: "DNS", Key: label, Note: "missing response"}
	r := atlas.Compare(label, "candidate", []*atlas.Exchange{e}, nil)
	var out bytes.Buffer
	if err := HTML(&out, r); err != nil {
		t.Fatal(err)
	}
	html := out.String()
	for _, want := range []string{"&lt;img", "incomplete", "unmatched", "No exchange"} {
		if !strings.Contains(html, want) {
			t.Fatal(want)
		}
	}
	if strings.Contains(html, "<img") {
		t.Fatal("unescaped capture label")
	}
}
