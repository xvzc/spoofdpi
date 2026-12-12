package livetest

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
)

// writeCase prints the block of one finished case: its header, with the
// case's rule, then for each of its targets a row for HTTPS and one for
// QUIC, for the protocols the case tried, with the tries that succeeded out
// of all and the codes of the others. The header ends with the warnings and
// errors spoofdpi logged during the case, when there are any. A case that
// failed to run, with caseErr, has the error under its header. commonArgs
// are the options every case runs with, which the baseline's header shows.
func writeCase(
	w io.Writer,
	l layout,
	c testCase,
	results []result,
	caseErr error,
	commonArgs []string,
) error {
	header := "case " + caseLabel(c.id, c.name)
	switch {
	case c.id != baselineID:
		header += ": " + c.rule
	case len(commonArgs) > 0:
		header += ": " + strings.Join(commonArgs, " ")
	}

	// Every result of a case has the counts of the whole case.
	if len(results) > 0 {
		if results[0].warns > 0 {
			header += fmt.Sprintf("  warn %d", results[0].warns)
		}
		if results[0].errs > 0 {
			header += fmt.Sprintf("  err %d", results[0].errs)
		}
	}

	l = l.fit(results)
	var rows [][]string
	for _, site := range resultsBySite(results) {
		for _, r := range site {
			rows = append(rows, siteRows(r, l)...)
		}
	}
	var b strings.Builder
	b.WriteString(header + "\n")
	if caseErr != nil {
		fmt.Fprintf(&b, "  error: %v\n", caseErr)
	}
	if err := writeTable(&b, rows); err != nil {
		return err
	}
	b.WriteString("\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// siteRows returns the rows of r: one per protocol with tries, with the
// site on the first, laid out by l.
func siteRows(r result, l layout) [][]string {
	var rows [][]string
	for _, p := range []struct {
		name string
		t    tally
	}{
		{"https", r.https},
		{"quic", r.quic},
	} {
		if p.t.tries == 0 {
			continue
		}
		site := ""
		if len(rows) == 0 {
			site = l.site(r.site)
		}
		rows = append(rows, []string{
			"  " + site, p.name, l.ratio(p.t), p.t.failures(),
		})
	}
	return rows
}

// writeTable writes rows with their columns aligned, without trailing
// spaces.
func writeTable(w io.Writer, rows [][]string) error {
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	for _, row := range rows {
		_, _ = fmt.Fprintln(tw, strings.Join(row, "\t")+"\t")
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	lines := strings.SplitAfter(b.String(), "\n")
	for i, line := range lines {
		if trimmed, ok := strings.CutSuffix(line, "\n"); ok {
			lines[i] = strings.TrimRight(trimmed, " ") + "\n"
		}
	}
	_, err := io.WriteString(w, strings.Join(lines, ""))
	return err
}

// writeBest prints, for each site, the case with the most successful tries
// over HTTPS and over QUIC, among the cases that tried the protocol for the
// site, and the logs directory when outDir is set. results are those of all
// cases.
func writeBest(w io.Writer, l layout, results []result, outDir string) error {
	l = l.fit(results)
	bySite := resultsBySite(results)
	hasBest := len(bySite) > 0
	if hasBest {
		var rows [][]string
		for _, site := range bySite {
			siteCell := l.site(site[0].site)
			for _, p := range []struct {
				name  string
				tally func(result) tally
			}{
				{"https", func(r result) tally { return r.https }},
				{"quic", func(r result) tally { return r.quic }},
			} {
				best, checked := bestResult(site, p.tally)
				if !checked {
					continue
				}
				row := []string{"  " + siteCell, p.name, "none"}
				if t := p.tally(best); t.ok > 0 {
					row = []string{
						"  " + siteCell, p.name, "case " + caseLabel(best.caseID, best.caseName),
						l.ratio(t),
					}
				}
				rows = append(rows, row)
				siteCell = ""
			}
		}
		if _, err := io.WriteString(w, "best\n"); err != nil {
			return err
		}
		if err := writeTable(w, rows); err != nil {
			return err
		}
	}

	if outDir == "" {
		return nil
	}
	blank := ""
	if hasBest {
		blank = "\n"
	}
	_, err := fmt.Fprintf(w, "%slogs: %s/<case>.log\n", blank, outDir)
	return err
}

// resultsBySite groups results by site, in the order the sites first
// appear, keeping the order of the results for each site. Results whose
// sites have the same key, such as A.test and a.test, are of one site.
func resultsBySite(results []result) [][]result {
	var bySite [][]result
	index := map[string]int{}
	for _, r := range results {
		i, ok := index[r.site.key()]
		if !ok {
			i = len(bySite)
			index[r.site.key()] = i
			bySite = append(bySite, nil)
		}
		bySite[i] = append(bySite[i], r)
	}
	return bySite
}

// bestResult returns the first of results whose tally of one protocol has
// the most successful tries, and whether any result has tries of that
// protocol. Warnings and errors do not count: they are logged per case,
// not per site.
func bestResult(results []result, of func(result) tally) (best result, checked bool) {
	for _, r := range results {
		t := of(r)
		if t.tries == 0 {
			continue
		}
		if !checked || t.ok > of(best).ok {
			best = r
		}
		checked = true
	}
	return best, checked
}

// layout is the widths that make the blocks and best line up: host for
// the site column and count for each number of the counts. fit widens
// them to the results of a block where they are too narrow.
type layout struct {
	host, count int
}

// newLayout returns the layout of a run against sites with repeat tries
// for each.
func newLayout(sites []site, repeat int) layout {
	l := layout{count: len(strconv.Itoa(repeat))}
	for _, s := range sites {
		l.host = max(l.host, len(s.String()))
	}
	return l
}

// fit returns l widened to the sites of results and, when the count
// width is zero, to their most tries.
func (l layout) fit(results []result) layout {
	for _, r := range results {
		l.host = max(l.host, len(r.site.String()))
	}
	if l.count == 0 {
		most := 0
		for _, r := range results {
			most = max(most, r.https.tries, r.quic.tries)
		}
		l.count = len(strconv.Itoa(most))
	}
	return l
}

// site returns the site cell of s, padded to the host width.
func (l layout) site(s site) string {
	return fmt.Sprintf("%-*s", l.host, s.String())
}

// ratio returns the successful tries of t out of all, as OK/TRIES, with
// OK right-aligned and TRIES left-aligned to the count width, so that the
// slashes line up.
func (l layout) ratio(t tally) string {
	return fmt.Sprintf("%*d/%-*d", l.count, t.ok, l.count, t.tries)
}

// caseLabel names a case in the report: by its id, followed by its name
// in parentheses when it has one, as in "2 (ru)".
func caseLabel(id, name string) string {
	if name == "" {
		return id
	}
	return id + " (" + name + ")"
}
