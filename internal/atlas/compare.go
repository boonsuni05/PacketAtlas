package atlas

import "sort"

type Group struct {
	Protocol  string      `json:"protocol"`
	Key       string      `json:"key"`
	Status    string      `json:"status"`
	Baseline  []*Exchange `json:"baseline"`
	Candidate []*Exchange `json:"candidate"`
	Delta     *float64    `json:"delta_ms"`
}
type Result struct {
	Baseline   string   `json:"baseline_file"`
	Candidate  string   `json:"candidate_file"`
	Groups     []*Group `json:"groups"`
	Conclusion string   `json:"conclusion"`
}

func Compare(base, cand string, left, right []*Exchange) Result {
	r := Result{Baseline: base, Candidate: cand, Groups: []*Group{}, Conclusion: "No comparable DNS/TCP pair for attribution."}
	groups := map[[2]string]*Group{}
	for side, items := range [][]*Exchange{left, right} {
		for _, e := range items {
			id := [2]string{e.Protocol, e.Key}
			g := groups[id]
			if g == nil {
				g = &Group{Protocol: e.Protocol, Key: e.Key, Baseline: []*Exchange{}, Candidate: []*Exchange{}}
				groups[id] = g
				r.Groups = append(r.Groups, g)
			}
			if side == 0 {
				g.Baseline = append(g.Baseline, e)
			} else {
				g.Candidate = append(g.Candidate, e)
			}
		}
	}
	sort.Slice(r.Groups, func(i, j int) bool {
		a, b := r.Groups[i], r.Groups[j]
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		return a.Key < b.Key
	})
	for _, g := range r.Groups {
		switch {
		case len(g.Baseline) == 0 || len(g.Candidate) == 0:
			g.Status = "unmatched"
		case len(g.Baseline) > 1 || len(g.Candidate) > 1:
			g.Status = "ambiguous"
		case g.Baseline[0].MS == nil || g.Candidate[0].MS == nil:
			g.Status = "incomplete"
		default:
			g.Status = "matched"
			d := *g.Candidate[0].MS - *g.Baseline[0].MS
			g.Delta = &d
		}
	}
	if len(r.Groups) == 2 {
		a, b := r.Groups[0], r.Groups[1]
		if a.Protocol == "DNS" && b.Protocol == "TCP" && a.Delta != nil && b.Delta != nil {
			switch {
			case *a.Delta+*b.Delta <= 0:
				r.Conclusion = "No net increase across these two measured exchanges."
			case *a.Delta > *b.Delta:
				r.Conclusion = "DNS accounts for most of the measured increase in these two exchanges."
			case *b.Delta > *a.Delta:
				r.Conclusion = "TCP accounts for most of the measured increase in these two exchanges."
			default:
				r.Conclusion = "DNS and TCP contribute equally to the measured increase."
			}
		}
	}
	return r
}
