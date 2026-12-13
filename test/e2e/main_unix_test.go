//go:build e2e && unix

package e2e

import (
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// chownToSudoUser gives the artifacts dir, and the parents root created, back
// to the user who ran sudo.
func chownToSudoUser() {
	uid, errU := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, errG := strconv.Atoi(os.Getenv("SUDO_GID"))
	if errU != nil || errG != nil || os.Geteuid() != 0 {
		return
	}
	if _, err := os.Stat(outDir); err != nil {
		return
	}
	_ = filepath.WalkDir(outDir, func(p string, _ os.DirEntry, err error) error {
		if err == nil {
			_ = os.Lchown(p, uid, gid)
		}
		return nil
	})
	for d := filepath.Dir(outDir); d != filepath.Dir(d); d = filepath.Dir(d) {
		st, err := os.Stat(d)
		if err != nil || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return
		}
		_ = os.Lchown(d, uid, gid)
	}
}

// interrupt asks spoofdpi, started as p, to stop, with SIGINT.
func interrupt(p *os.Process) error {
	return p.Signal(os.Interrupt)
}
