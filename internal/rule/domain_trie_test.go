package rule

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDomainTrie_SearchAll(t *testing.T) {
	tr := newDomainTrie[string]()
	assert.NoError(t, tr.Add("example.com", "exact"))
	assert.NoError(t, tr.Add("*.google.com", "wildcard"))
	assert.NoError(t, tr.Add("**.youtube.com", "globstar"))
	assert.NoError(t, tr.Add("mail.google.com", "mail"))
	assert.NoError(t, tr.Add("**.google.com", "google globstar"))
	assert.NoError(t, tr.Add("a.*.org", "middle wildcard"))
	assert.NoError(t, tr.Add("a.**.org", "middle globstar"))
	assert.NoError(t, tr.Add("foo_bar.example.net", "underscore"))

	tcs := []struct {
		name   string
		domain string
		want   []string
	}{
		{"exact match", "example.com", []string{"exact"}},
		{"wildcard match", "maps.google.com", []string{"wildcard", "google globstar"}},
		{"wildcard matches apex", "google.com", []string{"wildcard", "google globstar"}},
		{
			"exact, wildcard and globstar",
			"mail.google.com",
			[]string{"mail", "wildcard", "google globstar"},
		},
		{"globstar matches direct sub", "a.youtube.com", []string{"globstar"}},
		{"globstar matches deep sub", "foo.bar.youtube.com", []string{"globstar"}},
		{"globstar matches apex", "youtube.com", []string{"globstar"}},
		{"wildcard does not match deep", "a.b.google.com", []string{"google globstar"}},
		{
			"middle wildcard takes one label",
			"a.b.org",
			[]string{"middle wildcard", "middle globstar"},
		},
		{"middle globstar takes none", "a.org", []string{"middle globstar"}},
		{"middle globstar takes several", "a.b.c.org", []string{"middle globstar"}},
		{"no match", "naver.com", nil},
		{"trailing dot", "example.com.", []string{"exact"}},
		{"underscore label", "foo_bar.example.net", []string{"underscore"}},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			// A globstar may match in several ways; each pattern counts once.
			got := map[string]bool{}
			for _, v := range tr.SearchAll(tc.domain) {
				got[v] = true
			}
			want := map[string]bool{}
			for _, v := range tc.want {
				want[v] = true
			}
			assert.Equal(t, want, got)
		})
	}
}

func TestDomainTrie_Set_Overwrite(t *testing.T) {
	tr := newDomainTrie[string]()
	assert.NoError(t, tr.Add("example.com", "first"))
	assert.NoError(t, tr.Add("example.com", "second"))

	assert.Equal(t, []string{"second"}, tr.SearchAll("example.com"))
}

func TestDomainTrie_Set_EmptyPattern(t *testing.T) {
	tr := newDomainTrie[string]()
	assert.Error(t, tr.Add("", "value"))
}
