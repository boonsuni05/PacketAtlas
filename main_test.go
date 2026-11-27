package main

import (
	"bytes"
	"encoding/json"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"packetatlas/internal/atlas"
	"packetatlas/internal/decode"
)

func requireDecoder(t *testing.T) string {
	t.Helper()
	bin, err := decode.Binary()
	if err != nil {
		if os.Getenv("PACKETATLAS_REQUIRE_TSHARK") != "" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
	return bin
}
func compareFixture(t *testing.T, candidate string, extra ...string) atlas.Result {
	t.Helper()
	var out bytes.Buffer
	args := []string{"compare", "--baseline", "fixtures/baseline.pcap", "--candidate", candidate, "--json"}
	if err := run(append(args, extra...), &out); err != nil {
		t.Fatal(err)
	}
	var r atlas.Result
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRealDecoderDemo(t *testing.T) {
	requireDecoder(t)
	var want map[string]struct {
		Base      float64 `json:"baseline_ms"`
		Candidate float64 `json:"candidate_ms"`
		Delta     float64 `json:"delta_ms"`
		Left      []int   `json:"baseline_packets"`
		Right     []int   `json:"candidate_packets"`
	}
	data, err := os.ReadFile("fixtures/expected.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "report.html")
	r := compareFixture(t, "fixtures/candidate.pcap", "--html", path)
	if len(r.Groups) != len(want) || !strings.HasPrefix(r.Conclusion, "DNS accounts for most") {
		t.Fatal(r)
	}
	for _, g := range r.Groups {
		w := want[g.Protocol]
		if g.Status != "matched" || *g.Delta != w.Delta || *g.Baseline[0].MS != w.Base || *g.Candidate[0].MS != w.Candidate {
			t.Fatal(g)
		}
		for i, e := range []*atlas.Exchange{g.Baseline[0], g.Candidate[0]} {
			var nums []int
			for _, p := range e.Packets {
				nums = append(nums, p.Number)
			}
			if !reflect.DeepEqual(nums, [][]int{w.Left, w.Right}[i]) {
				t.Fatal(nums)
			}
		}
	}
	markup, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{r.Conclusion, "+380 ms", "+2 ms", "400 ms", "32 ms", "#5 ACK", "Packet details"} {
		if !strings.Contains(html.UnescapeString(string(markup)), part) {
			t.Errorf("report missing %q", part)
		}
	}
}
func TestRealDecoderScenarios(t *testing.T) {
	requireDecoder(t)
	for _, tc := range []struct{ name, dns, tcp string }{
		{"unchanged", "matched", "matched"}, {"ambiguous", "ambiguous", "ambiguous"}, {"retries", "matched", "incomplete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := compareFixture(t, "fixtures/"+tc.name+".pcap")
			if len(r.Groups) != 2 || r.Groups[0].Status != tc.dns || r.Groups[1].Status != tc.tcp {
				t.Fatal(r)
			}
			for _, g := range r.Groups {
				if g.Status == "matched" && *g.Delta != 0 || g.Status != "matched" && g.Delta != nil {
					t.Fatal(g)
				}
				if tc.name == "ambiguous" && len(g.Candidate) != 2 {
					t.Fatal(g)
				}
			}
		})
	}
}
func TestPCAPNG(t *testing.T) {
	bin := requireDecoder(t)
	tool := filepath.Join(filepath.Dir(bin), "editcap"+filepath.Ext(bin))
	path := filepath.Join(t.TempDir(), "converted.pcapng")
	if out, err := exec.Command(tool, "-F", "pcapng", "fixtures/candidate.pcap", path).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	r := compareFixture(t, path)
	if len(r.Groups) != 2 || *r.Groups[0].Delta != 380 || *r.Groups[1].Delta != 2 {
		t.Fatal(r)
	}
}
func TestInvalidAndEmptyCapture(t *testing.T) {
	requireDecoder(t)
	path := filepath.Join(t.TempDir(), "invalid.pcap")
	if err := os.WriteFile(path, []byte("not a capture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"compare", "--baseline", path, "--candidate", path}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "could not decode") {
		t.Fatal(err)
	}
	data, err := os.ReadFile("fixtures/baseline.pcap")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data[:24], 0600); err != nil {
		t.Fatal(err)
	}
	r := compareFixture(t, path)
	if len(r.Groups) != 2 || r.Groups[0].Status != "unmatched" || r.Groups[1].Status != "unmatched" {
		t.Fatal(r)
	}
}
