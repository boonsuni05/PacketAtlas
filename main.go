package main

import (
	"context"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"packetatlas/internal/analysis"
	"packetatlas/internal/report"
	"packetatlas/internal/ui"
)

//go:embed fixtures/*.pcap
var demos embed.FS

func run(args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "ui" {
		fs := flag.NewFlagSet("ui", flag.ContinueOnError)
		port := fs.Int("port", 8765, "local port for the interactive app")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return ui.Serve(*port, demos)
	}
	if len(args) == 0 || args[0] != "compare" {
		return fmt.Errorf("usage: packetatlas ui [--port PORT] or packetatlas compare --baseline FILE --candidate FILE [--json] [--html PATH]")
	}
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	base := fs.String("baseline", "", "saved baseline capture")
	cand := fs.String("candidate", "", "saved candidate capture")
	asJSON := fs.Bool("json", false, "write JSON to stdout")
	htmlPath := fs.String("html", "", "save a self-contained HTML report")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *base == "" || *cand == "" || fs.NArg() != 0 {
		return fmt.Errorf("compare requires --baseline FILE and --candidate FILE")
	}
	paths := [2]string{*base, *cand}
	r, err := analysis.Compare(context.Background(), paths, paths)
	if err != nil {
		return err
	}
	var observed [2]bool
	for _, g := range r.Groups {
		observed[0] = observed[0] || len(g.Baseline) > 0
		observed[1] = observed[1] || len(g.Candidate) > 0
	}
	for i, ok := range observed {
		if !ok {
			fmt.Fprintf(os.Stderr, "%s: no supported exchanges\n", paths[i])
		}
	}
	if *htmlPath != "" {
		if err := report.SaveHTML(*htmlPath, r); err != nil {
			return err
		}
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	return report.Text(out, r)
}
func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "packetatlas:", err)
		os.Exit(1)
	}
}
