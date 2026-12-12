package livetest

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// at returns the site of host on the default port.
func at(host string) site { return site{host: host, port: defaultPort} }

func TestWriteCase(t *testing.T) {
	baseline := testCase{id: "default"}
	numbered := testCase{
		rule: `match.domains=["a.test"], tls-split="mode=chunk:size=17"`,
		id:   "1",
	}
	results := []result{
		{
			caseID: "1", site: at("www.pornhub.com"),
			https: tallyOf(
				codeRST, codeRST, codeRST, codeRST, codeRST,
				codeRST, codeRST, codeRST, codeRST, codeRST,
			),
			warns: 10, errs: 2,
		},
		{
			caseID: "1", site: at("www.google.com"),
			https: tallyOf(codeOK, codeOK), quic: tallyOf(codeOK, codeTLE, codeOK, codeUNK),
			warns: 10, errs: 2,
		},
		{
			caseID: "1", site: site{host: "b.test", port: 8443},
			https: tallyOf(codeOK, codeEOF, codeOK, codeEOF, codeRST),
			warns: 10, errs: 2,
		},
		{caseID: "1", site: at("::1"), https: tallyOf(codeOK), warns: 10, errs: 2},
	}
	tcs := []struct {
		name       string
		c          testCase
		results    []result
		caseErr    error
		commonArgs []string
		want       string
	}{
		{
			name:    "only non-OK outcomes, warn and err only when non-zero, QUIC row only for QUIC sites",
			c:       numbered,
			results: results,
			want: "" +
				"case 1: match.domains=[\"a.test\"], tls-split=\"mode=chunk:size=17\"  warn 10  err 2\n" +
				"  www.pornhub.com  https   0/10  RST(10)\n" +
				"  www.google.com   https   2/2\n" +
				"                   quic    2/4   TLE(1) UNK(1)\n" +
				"  b.test:8443      https   2/5   EOF(2) RST(1)\n" +
				"  [::1]            https   1/1\n" +
				"\n",
		},
		{
			name: "baseline without common options",
			c:    baseline,
			results: []result{
				{caseID: "default", site: at("a.test"), https: tallyOf(codeOK, codeOK)},
				{
					caseID: "default",
					site:   at("b.test"),
					https:  tallyOf(codeOK),
					quic:   tallyOf(codeOK),
				},
			},
			want: "" +
				"case default\n" +
				"  a.test  https  2/2\n" +
				"  b.test  https  1/1\n" +
				"          quic   1/1\n" +
				"\n",
		},
		{
			name:       "baseline with common options",
			c:          baseline,
			commonArgs: []string{"--dns-mode", "https"},
			results: []result{
				{caseID: "default", site: at("a.test"), https: tallyOf(codeOK)},
			},
			want: "" +
				"case default: --dns-mode https\n" +
				"  a.test  https  1/1\n" +
				"\n",
		},
		{
			name: "named case",
			c: testCase{
				id: "2", name: "ru", rule: `name="ru", match.domains=["a.test"], tls-skip=true`,
			},
			results: []result{
				{caseID: "2", caseName: "ru", site: at("a.test"), https: tallyOf(codeOK)},
			},
			want: "" +
				"case 2 (ru): name=\"ru\", match.domains=[\"a.test\"], tls-skip=true\n" +
				"  a.test  https  1/1\n" +
				"\n",
		},
		{
			name:    "failed case has its error under the header",
			c:       numbered,
			caseErr: errors.New("spoofdpi exited before starting: FTL bad flag"),
			want: "" +
				"case 1: match.domains=[\"a.test\"], tls-split=\"mode=chunk:size=17\"\n" +
				"  error: spoofdpi exited before starting: FTL bad flag\n" +
				"\n",
		},
		{
			name: "header shows err alone",
			c:    numbered,
			results: []result{
				{caseID: "1", site: at("a.test"), https: tallyOf(codeOK), errs: 3},
			},
			want: "" +
				"case 1: match.domains=[\"a.test\"], tls-split=\"mode=chunk:size=17\"  err 3\n" +
				"  a.test  https  1/1\n" +
				"\n",
		},
		{
			name: "site with QUIC tries only",
			c:    baseline,
			results: []result{
				{caseID: "default", site: at("a.test"), quic: tallyOf(codeTLE), warns: 2},
			},
			want: "" +
				"case default  warn 2\n" +
				"  a.test  quic  0/1  TLE(1)\n" +
				"\n",
		},
		{
			name: "counts are padded to the digits of the largest number of tries",
			c:    baseline,
			results: []result{
				{
					caseID: "default", site: at("a.test"),
					https: tallyOf(
						codeOK, codeRST, codeRST, codeRST, codeRST,
						codeRST, codeRST, codeRST, codeRST, codeRST,
					),
				},
				{
					caseID: "default", site: at("b.test"),
					https: tallyOf(
						codeOK, codeOK, codeOK, codeOK, codeOK,
						codeOK, codeOK, codeOK, codeOK, codeOK,
					),
				},
			},
			want: "" +
				"case default\n" +
				"  a.test  https   1/10  RST(9)\n" +
				"  b.test  https  10/10\n" +
				"\n",
		},
		{
			name: "a partial case with fewer tries is padded like the others",
			c:    baseline,
			results: []result{
				{
					caseID: "default", site: at("a.test"),
					https: tallyOf(
						codeOK, codeOK, codeOK, codeOK, codeOK,
						codeOK, codeOK, codeOK, codeOK, codeOK,
					),
				},
				{
					caseID: "default",
					site:   at("b.test"),
					https:  tallyOf(codeOK, codeEOF, codeOK),
				},
			},
			want: "" +
				"case default\n" +
				"  a.test  https  10/10\n" +
				"  b.test  https   2/3   EOF(1)\n" +
				"\n",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			require.NoError(
				t,
				writeCase(&out, layout{}, tc.c, tc.results, tc.caseErr, tc.commonArgs),
			)
			assert.Equal(t, tc.want, out.String())
		})
	}
}

func TestLayout_LinesUpBlocks(t *testing.T) {
	l := newLayout([]site{at("a.test"), {host: "long-name.test", port: 8443}}, 10)
	assert.Equal(t, layout{host: len("long-name.test:8443"), count: 2}, l)

	var out bytes.Buffer
	require.NoError(t, writeCase(&out, l, testCase{id: "1", rule: "r"}, []result{
		{caseID: "1", site: at("a.test"), https: tallyOf(codeOK, codeRST, codeOK)},
	}, nil, nil))
	require.NoError(t, writeBest(&out, l, []result{
		{caseID: "1", site: at("a.test"), https: tallyOf(codeOK, codeRST, codeOK)},
	}, ""))
	assert.Equal(t, ""+
		"case 1: r\n"+
		"  a.test               https   2/3   RST(1)\n"+
		"\n"+
		"best\n"+
		"  a.test               https  case 1   2/3\n",
		out.String(), "the host and count widths come from the run, not the block")
}

func TestWriteBest(t *testing.T) {
	results := []result{
		{
			caseID: "default",
			site:   at("a.test"),
			https:  tallyOf(codeRST, codeOK),
			quic:   tallyOf(codeTLE),
		},
		{caseID: "default", site: at("b.test"), https: tallyOf(codeEOF, codeEOF)},
		{
			caseID: "1",
			site:   at("a.test"),
			https:  tallyOf(codeOK, codeOK),
			quic:   tallyOf(codeOK),
		},
		{caseID: "1", site: at("b.test"), https: tallyOf(codeEOF, codeEOF)},
		{caseID: "12", site: at("long-name.test"), https: tallyOf(codeOK)},
		{caseID: "12", site: at("same.test"), https: tallyOf(codeOK, codeRST)},
		{caseID: "13", caseName: "ru", site: at("named.test"), https: tallyOf(codeOK)},
		{caseID: "default", site: at("same.test"), https: tallyOf(codeOK, codeRST)},
	}

	var out bytes.Buffer
	require.NoError(t, writeBest(&out, layout{}, results, "out/livetest"))
	assert.Equal(t, ""+
		"best\n"+
		"  a.test          https  case 1        2/2\n"+
		"                  quic   case 1        1/1\n"+
		"  b.test          https  none\n"+
		"  long-name.test  https  case 12       1/1\n"+
		"  same.test       https  case 12       1/2\n"+
		"  named.test      https  case 13 (ru)  1/1\n"+
		"\n"+
		"logs: out/livetest/<case>.log\n",
		out.String(), "none keeps the columns aligned; the earlier case wins a tie; "+
			"a named case has its name")

	out.Reset()
	require.NoError(t, writeBest(&out, layout{}, []result{
		{caseID: "default", site: at("a.test"), https: tallyOf(
			codeOK, codeRST, codeRST, codeRST, codeRST,
			codeRST, codeRST, codeRST, codeRST, codeRST,
		)},
		{caseID: "1", site: at("b.test"), https: tallyOf(codeOK, codeOK, codeOK)},
	}, ""))
	assert.Equal(t, ""+
		"best\n"+
		"  a.test  https  case default   1/10\n"+
		"  b.test  https  case 1         3/3\n",
		out.String(), "counts are padded to the digits of the largest number of tries")

	out.Reset()
	require.NoError(t, writeBest(&out, layout{}, results[:1], ""))
	assert.NotContains(t, out.String(), "logs:")

	out.Reset()
	require.NoError(t, writeBest(&out, layout{}, nil, "out"))
	assert.Equal(t, "logs: out/<case>.log\n", out.String(), "no blank line without best")

	out.Reset()
	require.NoError(t, writeBest(&out, layout{}, nil, ""))
	assert.Empty(t, out.String(), "no best block without results")

	out.Reset()
	require.NoError(t, writeBest(&out, layout{}, []result{
		{caseID: "default", site: at("a.test"), quic: tallyOf(codeTLE)},
	}, ""))
	assert.Equal(t, "best\n  a.test  quic  none\n", out.String(),
		"a site with QUIC results only, as when interrupted, has no HTTPS best")
}

func TestResultsBySite(t *testing.T) {
	results := []result{
		{caseID: "default", site: at("A.test")},
		{caseID: "default", site: at("b.test")},
		{caseID: "1", site: at("a.test")},
		{caseID: "1", site: at("::1")},
		{caseID: "2", site: site{host: "0:0::1", port: defaultPort}},
	}
	got := resultsBySite(results)
	require.Len(t, got, 3)
	assert.Equal(t, []result{results[0], results[2]}, got[0],
		"sites with the same key are one site")
	assert.Equal(t, []result{results[1]}, got[1])
	assert.Equal(t, []result{results[3], results[4]}, got[2])
}

func TestCaseLabel(t *testing.T) {
	assert.Equal(t, "default", caseLabel("default", ""))
	assert.Equal(t, "1", caseLabel("1", ""))
	assert.Equal(t, "2 (ru)", caseLabel("2", "ru"))
}

func TestBestResult(t *testing.T) {
	https := func(r result) tally { return r.https }
	r := func(id string, ok, tries, errs, warns int) result {
		return result{
			caseID: id,
			https:  tally{tries: tries, ok: ok},
			errs:   errs,
			warns:  warns,
		}
	}
	tcs := []struct {
		name        string
		results     []result
		want        string
		wantChecked bool
	}{
		{
			name: "most ok wins",
			results: []result{
				r("default", 3, 5, 0, 0), r("1", 5, 5, 9, 9), r("2", 4, 5, 0, 0),
			},
			want:        "1",
			wantChecked: true,
		},
		{
			name:        "warnings and errors do not break a tie",
			results:     []result{r("default", 5, 5, 3, 4), r("1", 5, 5, 0, 0)},
			want:        "default",
			wantChecked: true,
		},
		{
			name:        "then the first, so the baseline wins a tie",
			results:     []result{r("default", 5, 5, 1, 2), r("1", 5, 5, 1, 2)},
			want:        "default",
			wantChecked: true,
		},
		{
			name:        "all zero",
			results:     []result{r("default", 0, 5, 0, 0), r("1", 0, 5, 0, 0)},
			want:        "default",
			wantChecked: true,
		},
		{
			name:        "results without tries are skipped",
			results:     []result{r("default", 0, 0, 0, 0), r("1", 0, 5, 0, 0)},
			want:        "1",
			wantChecked: true,
		},
		{
			name:    "no tries",
			results: []result{r("default", 0, 0, 0, 0)},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			best, checked := bestResult(tc.results, https)
			assert.Equal(t, tc.wantChecked, checked)
			assert.Equal(t, tc.want, best.caseID)
		})
	}
}
