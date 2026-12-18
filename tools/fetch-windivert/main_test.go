package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// makeZip builds an archive with the entries in the given order, so a test can
// repeat a name.
func makeZip(t *testing.T, entries ...zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			hdr.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(hdr)
		require.NoError(t, err)
		_, err = w.Write([]byte(e.body))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

type zipEntry struct {
	name string
	body string
	mode os.FileMode
}

func testRelease(archive []byte) release {
	sum := sha256.Sum256(archive)
	return release{
		url:    "https://example.invalid/test.zip",
		sha256: hex.EncodeToString(sum[:]),
		extract: []extraction{
			{"pkg/x64/a.dll", "a.dll"},
			{"pkg/LICENSE", "LICENSE"},
		},
	}
}

func goodEntries(extra ...zipEntry) []zipEntry {
	return append([]zipEntry{
		{name: "pkg/x64/a.dll", body: "dll"},
		{name: "pkg/LICENSE", body: "licence"},
		{name: "pkg/README", body: "ignored"},
	}, extra...)
}

// fetcher serves archive to fetch and counts the downloads.
type fetcher struct {
	archive []byte
	calls   int
}

func (f *fetcher) download(string) ([]byte, error) {
	f.calls++
	return f.archive, nil
}

func (f *fetcher) fetch(out string, rel release) error {
	return fetch(out, rel, f.download)
}

func TestFetch(t *testing.T) {
	t.Run("success extracts only the listed entries", func(t *testing.T) {
		f := &fetcher{archive: makeZip(t, goodEntries()...)}
		rel := testRelease(f.archive)
		out := filepath.Join(t.TempDir(), "out")

		require.NoError(t, f.fetch(out, rel))

		dll, err := os.ReadFile(filepath.Join(out, "a.dll"))
		require.NoError(t, err)
		assert.Equal(t, "dll", string(dll))
		licence, err := os.ReadFile(filepath.Join(out, "LICENSE"))
		require.NoError(t, err)
		assert.Equal(t, "licence", string(licence))
		stamp, err := os.ReadFile(filepath.Join(out, stampName))
		require.NoError(t, err)
		assert.Equal(
			t,
			stampFor(rel, [][]byte{[]byte("dll"), []byte("licence")}),
			string(stamp),
		)

		names, err := os.ReadDir(out)
		require.NoError(t, err)
		assert.Len(t, names, 3, "no temporary files or other entries are left")
	})

	t.Run("hash mismatch writes nothing", func(t *testing.T) {
		f := &fetcher{archive: makeZip(t, goodEntries()...)}
		rel := testRelease(f.archive)
		rel.sha256 = hex.EncodeToString(make([]byte, sha256.Size))
		out := filepath.Join(t.TempDir(), "out")

		err := f.fetch(out, rel)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "sha256")
		assert.NoDirExists(t, out)
	})

	t.Run("hash is checked before the archive is parsed", func(t *testing.T) {
		f := &fetcher{archive: []byte("not a zip")}
		rel := testRelease(f.archive)
		rel.sha256 = hex.EncodeToString(make([]byte, sha256.Size))

		err := f.fetch(t.TempDir(), rel)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "sha256")
	})

	t.Run("not a zip with a matching hash", func(t *testing.T) {
		f := &fetcher{archive: []byte("not a zip")}

		err := f.fetch(t.TempDir(), testRelease(f.archive))

		require.Error(t, err)
		assert.Contains(t, err.Error(), "open archive")
	})

	t.Run("download error is returned", func(t *testing.T) {
		boom := errors.New("boom")

		err := fetch(t.TempDir(), testRelease(nil), func(string) ([]byte, error) {
			return nil, boom
		})

		assert.ErrorIs(t, err, boom)
	})

	t.Run("second run skips the download", func(t *testing.T) {
		f := &fetcher{archive: makeZip(t, goodEntries()...)}
		rel := testRelease(f.archive)
		out := t.TempDir()

		require.NoError(t, f.fetch(out, rel))
		require.NoError(t, f.fetch(out, rel))

		assert.Equal(t, 1, f.calls)
	})

	t.Run(
		"a file or the stamp that is not as stamped downloads again",
		func(t *testing.T) {
			tcs := []struct {
				name  string
				spoil func(t *testing.T, out string)
			}{
				{"missing file", func(t *testing.T, out string) {
					require.NoError(t, os.Remove(filepath.Join(out, "a.dll")))
				}},
				{"truncated file", func(t *testing.T, out string) {
					require.NoError(
						t,
						os.WriteFile(filepath.Join(out, "a.dll"), []byte("d"), 0o644),
					)
				}},
				{"stale stamp", func(t *testing.T, out string) {
					require.NoError(
						t,
						os.WriteFile(filepath.Join(out, stampName), []byte("old\n"), 0o644),
					)
				}},
				{"files without a stamp", func(t *testing.T, out string) {
					require.NoError(t, os.Remove(filepath.Join(out, stampName)))
				}},
			}
			for _, tc := range tcs {
				t.Run(tc.name, func(t *testing.T) {
					f := &fetcher{archive: makeZip(t, goodEntries()...)}
					rel := testRelease(f.archive)
					out := t.TempDir()
					require.NoError(t, f.fetch(out, rel))

					tc.spoil(t, out)
					require.NoError(t, f.fetch(out, rel))

					assert.Equal(t, 2, f.calls)
					dll, err := os.ReadFile(filepath.Join(out, "a.dll"))
					require.NoError(t, err)
					assert.Equal(t, "dll", string(dll))
				})
			}
		},
	)

	t.Run("failure midway leaves no temporary files and no stamp", func(t *testing.T) {
		f := &fetcher{archive: makeZip(t, goodEntries()...)}
		rel := testRelease(f.archive)
		out := t.TempDir()
		require.NoError(t, f.fetch(out, rel))
		// A non-empty directory where the second file goes makes its rename fail.
		require.NoError(t, os.Remove(filepath.Join(out, "LICENSE")))
		require.NoError(t, os.Mkdir(filepath.Join(out, "LICENSE"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(out, "LICENSE", "x"), nil, 0o644))

		require.Error(t, f.fetch(out, rel))

		assert.NoFileExists(t, filepath.Join(out, stampName))
		tmps, err := filepath.Glob(filepath.Join(out, "*.tmp-*"))
		require.NoError(t, err)
		assert.Empty(t, tmps)
	})
}

func TestFetch_RefusedArchives(t *testing.T) {
	tcs := []struct {
		name    string
		entries []zipEntry
		wantErr string
	}{
		{"parent directory", goodEntries(zipEntry{name: "../evil"}), "unsafe path"},
		{
			"inner parent directory",
			goodEntries(zipEntry{name: "pkg/../../evil"}),
			"unsafe path",
		},
		{"absolute path", goodEntries(zipEntry{name: "/abs/evil"}), "unsafe path"},
		{"backslashes", goodEntries(zipEntry{name: `pkg\..\evil`}), "unsafe path"},
		{
			"missing entry",
			[]zipEntry{{name: "pkg/x64/a.dll", body: "dll"}},
			`no entry "pkg/LICENSE"`,
		},
		{
			"duplicate entry",
			goodEntries(zipEntry{name: "pkg/LICENSE", body: "other"}),
			"twice",
		},
		{
			"symlink entry",
			[]zipEntry{
				{name: "pkg/x64/a.dll", body: "dll"},
				{name: "pkg/LICENSE", body: "/etc/passwd", mode: os.ModeSymlink | 0o777},
			},
			"not a regular file",
		},
		{
			"directory entry",
			[]zipEntry{
				{name: "pkg/x64/a.dll", body: "dll"},
				{name: "pkg/LICENSE", mode: os.ModeDir | 0o755},
			},
			"not a regular file",
		},
		{
			"oversize entry",
			[]zipEntry{
				{name: "pkg/x64/a.dll", body: strings.Repeat("a", maxEntrySize+1)},
				{name: "pkg/LICENSE", body: "licence"},
			},
			"too large",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			f := &fetcher{archive: makeZip(t, tc.entries...)}
			out := filepath.Join(t.TempDir(), "out")

			err := f.fetch(out, testRelease(f.archive))

			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
			assert.NoDirExists(t, out)
		})
	}
}

func TestDownload(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		srv := httptest.NewServer(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("body"))
			}),
		)
		defer srv.Close()

		data, err := download(srv.Client(), srv.URL, 4)

		require.NoError(t, err)
		assert.Equal(t, "body", string(data))
	})

	t.Run("non-200 status", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		defer srv.Close()

		_, err := download(srv.Client(), srv.URL, 4)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "404")
	})

	t.Run("body over the limit", func(t *testing.T) {
		srv := httptest.NewServer(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("12345"))
			}),
		)
		defer srv.Close()

		_, err := download(srv.Client(), srv.URL, 4)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "larger than 4 bytes")
	})

	t.Run("redirect is followed", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/final", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("body"))
		})
		mux.Handle("/", http.RedirectHandler("/final", http.StatusFound))
		srv := httptest.NewServer(mux)
		defer srv.Close()

		data, err := download(srv.Client(), srv.URL, 4)

		require.NoError(t, err)
		assert.Equal(t, "body", string(data))
	})

	t.Run("redirect to a non-https URL is refused", func(t *testing.T) {
		srv := httptest.NewServer(http.RedirectHandler("/final", http.StatusFound))
		defer srv.Close()

		_, err := download(newClient(), srv.URL, 4)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "non-https")
	})
}

func TestPinned(t *testing.T) {
	assert.Regexp(t, `^[0-9a-f]{64}$`, pinned.sha256)
	assert.Len(t, pinned.extract, 3)
}
