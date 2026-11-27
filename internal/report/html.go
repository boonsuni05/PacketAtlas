package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"os"
	"packetatlas/internal/atlas"
	"path/filepath"
)

//go:embed report.html
var layout string

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"duration": func(ms *float64) string { return fmt.Sprintf("%.9g ms", *ms) },
	"delta":    func(ms *float64) string { return fmt.Sprintf("%+.9g ms", *ms) },
}).Parse(layout))

func HTML(w io.Writer, r atlas.Result) error { return page.Execute(w, r) }

func SaveHTML(path string, r atlas.Result) error {
	target, err := os.Stat(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if target != nil {
		for _, src := range []string{r.Baseline, r.Candidate} {
			info, err := os.Stat(src)
			if err != nil {
				return err
			}
			if os.SameFile(target, info) {
				return fmt.Errorf("report path refers to input capture %s", src)
			}
		}
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".packetatlas-*.html")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = HTML(f, r)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
