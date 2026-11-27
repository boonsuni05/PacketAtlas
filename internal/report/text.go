package report

import (
	"fmt"
	"io"
	"packetatlas/internal/atlas"
	"strings"
)

func describe(e *atlas.Exchange) string {
	refs := make([]string, len(e.Packets))
	for i, p := range e.Packets {
		refs[i] = fmt.Sprintf("#%d %s", p.Number, p.Role)
	}
	timing := "incomplete (" + e.Note + ")"
	if e.MS != nil {
		timing = fmt.Sprintf("%g ms", *e.MS)
	}
	return timing + " [" + strings.Join(refs, ", ") + "]"
}
func Text(w io.Writer, r atlas.Result) error {
	var s strings.Builder
	fmt.Fprintf(&s, "Baseline  %s\nCandidate %s\n", r.Baseline, r.Candidate)
	for _, g := range r.Groups {
		fmt.Fprintf(&s, "\n%s  %s  [%s]", g.Protocol, g.Key, g.Status)
		if g.Delta != nil {
			fmt.Fprintf(&s, "  delta %+.9g ms", *g.Delta)
		}
		s.WriteByte('\n')
		for _, e := range g.Baseline {
			fmt.Fprintf(&s, "  baseline   %s\n", describe(e))
		}
		for _, e := range g.Candidate {
			fmt.Fprintf(&s, "  candidate  %s\n", describe(e))
		}
	}
	fmt.Fprintln(&s, "\n"+r.Conclusion)
	_, err := io.WriteString(w, s.String())
	return err
}
