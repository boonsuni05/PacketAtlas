package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"packetatlas/internal/atlas"
	"packetatlas/internal/decode"
	"packetatlas/internal/report"
)

func run(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "compare" {
		return fmt.Errorf("usage: packetatlas compare --baseline FILE --candidate FILE [--json] [--html PATH]")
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
	binary, err := decode.Binary()
	if err != nil {
		return err
	}
	var builders [2]atlas.Builder
	for i, path := range []string{*base, *cand} {
		if err := decode.Read(context.Background(), binary, path, builders[i].Observe); err != nil {
			return err
		}
		if len(builders[i].Exchanges) == 0 {
			fmt.Fprintf(os.Stderr, "%s: no supported exchanges\n", path)
		}
	}
	r := atlas.Compare(*base, *cand, builders[0].Exchanges, builders[1].Exchanges)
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
