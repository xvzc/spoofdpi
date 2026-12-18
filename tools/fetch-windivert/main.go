// Command fetch-windivert downloads the pinned WinDivert release, verifies its
// SHA-256 and extracts the DLL, the driver and the licence into a directory.
//
// It uses only the standard library, so it runs the same on every host that
// builds spoofdpi, including Windows.
//
//	go run ./tools/fetch-windivert [-out out/windivert]
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	windivertVersion = "2.2.2-A"
	windivertURL     = "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip"
	windivertSHA256  = "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15"

	// stampName holds the SHA-256 of the archive and of each extracted file.
	stampName = ".sha256"

	// maxArchiveSize and maxEntrySize bound what a download or an entry may
	// take in memory. The real archive is about 1 MB.
	maxArchiveSize = 16 << 20
	maxEntrySize   = 16 << 20
)

// extraction maps an archive entry to the file it is written to. Only these
// entries are extracted.
type extraction struct {
	entry string
	name  string
}

// release describes an archive and the entries to take from it.
type release struct {
	url     string
	sha256  string
	extract []extraction
}

var pinned = release{
	url:    windivertURL,
	sha256: windivertSHA256,
	extract: []extraction{
		{"WinDivert-" + windivertVersion + "/x64/WinDivert.dll", "WinDivert.dll"},
		{"WinDivert-" + windivertVersion + "/x64/WinDivert64.sys", "WinDivert64.sys"},
		{"WinDivert-" + windivertVersion + "/LICENSE", "LICENSE"},
	},
}

func main() {
	out := flag.String(
		"out",
		"out/windivert",
		"directory to extract the WinDivert files into",
	)
	flag.Parse()

	client := newClient()
	downloadPinned := func(url string) ([]byte, error) {
		return download(client, url, maxArchiveSize)
	}
	if err := fetch(*out, pinned, downloadPinned); err != nil {
		fmt.Fprintln(os.Stderr, "fetch-windivert:", err)
		os.Exit(1)
	}
}

// fetch makes out hold the files of rel. It does not call download when the
// files are present and match the stamp.
func fetch(out string, rel release, download func(url string) ([]byte, error)) error {
	if upToDate(out, rel) {
		fmt.Println("fetch-windivert: up to date:", out)
		return nil
	}

	archive, err := download(rel.url)
	if err != nil {
		return err
	}
	// Verify before the archive is opened: a zip reader parses untrusted data.
	sum := sha256.Sum256(archive)
	if got := hex.EncodeToString(sum[:]); got != rel.sha256 {
		return fmt.Errorf("sha256 of %s is %s, want %s", rel.url, got, rel.sha256)
	}

	if err := extractArchive(out, archive, rel); err != nil {
		return err
	}
	fmt.Println("fetch-windivert: extracted to", out)
	return nil
}

// upToDate reports whether out holds the files of rel, unmodified since they
// were extracted: the stamp lists their hashes, so a truncated file fails it.
func upToDate(out string, rel release) bool {
	stamp, err := os.ReadFile(filepath.Join(out, stampName))
	if err != nil {
		return false
	}
	contents := make([][]byte, len(rel.extract))
	for i, x := range rel.extract {
		if contents[i], err = os.ReadFile(filepath.Join(out, x.name)); err != nil {
			return false
		}
	}
	return string(stamp) == stampFor(rel, contents)
}

// stampFor returns the archive hash followed by the hash of each extracted file.
func stampFor(rel release, contents [][]byte) string {
	var b strings.Builder
	b.WriteString(rel.sha256 + "\n")
	for i, x := range rel.extract {
		sum := sha256.Sum256(contents[i])
		fmt.Fprintf(&b, "%s  %s\n", hex.EncodeToString(sum[:]), x.name)
	}
	return b.String()
}

// newClient returns a client that follows redirects only to https URLs.
func newClient() *http.Client {
	return &http.Client{
		Timeout: 2 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return fmt.Errorf("redirect to non-https URL %s", req.URL)
			}
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

func download(client *http.Client, url string, limit int64) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", url, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("download %s: larger than %d bytes", url, limit)
	}
	return data, nil
}

// extractArchive writes the entries of rel from a verified archive into out.
// The stamp is removed first and written last, so an interrupted run is not taken as complete.
func extractArchive(out string, archive []byte, rel release) error {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	// ErrInsecurePath is reported by the entry checks below.
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return fmt.Errorf("open archive: %w", err)
	}

	// Output names are fixed in rel, so a hostile entry name can never choose
	// where a file goes. Refusing such names still rejects a tampered archive.
	entries := make(map[string]*zip.File, len(zr.File))
	for _, f := range zr.File {
		// IsLocal accepts backslashes, which Windows hosts read as separators.
		if !filepath.IsLocal(f.Name) || strings.ContainsRune(f.Name, '\\') {
			return fmt.Errorf("archive entry %q has an unsafe path", f.Name)
		}
		if _, dup := entries[f.Name]; dup {
			return fmt.Errorf("archive has the entry %q twice", f.Name)
		}
		entries[f.Name] = f
	}

	contents := make([][]byte, len(rel.extract))
	for i, x := range rel.extract {
		f, ok := entries[x.entry]
		if !ok {
			return fmt.Errorf("archive has no entry %q", x.entry)
		}
		if !f.Mode().IsRegular() {
			return fmt.Errorf("archive entry %q is not a regular file", x.entry)
		}
		if contents[i], err = readEntry(f); err != nil {
			return err
		}
	}

	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	// The stamp must exist only while the set is complete.
	err = os.Remove(filepath.Join(out, stampName))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for i, x := range rel.extract {
		if err := writeAtomic(filepath.Join(out, x.name), contents[i]); err != nil {
			return err
		}
	}
	return writeAtomic(filepath.Join(out, stampName), []byte(stampFor(rel, contents)))
}

// writeAtomic writes data to a temporary file next to path and renames it, so a
// reader never sees a partial file.
func writeAtomic(path string, data []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

var errEntryTooLarge = errors.New("archive entry is too large")

func readEntry(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", f.Name, err)
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(io.LimitReader(rc, maxEntrySize+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", f.Name, err)
	}
	if len(data) > maxEntrySize {
		return nil, fmt.Errorf("read %q: %w", f.Name, errEntryTooLarge)
	}
	return data, nil
}
