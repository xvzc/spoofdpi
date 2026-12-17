//go:build darwin || freebsd || linux

package capture

import (
	"errors"

	"github.com/google/gopacket/layers"
	"golang.org/x/sys/unix"
)

// bpfHandle is what setBPFFilter needs of a Unix handle.
type bpfHandle interface {
	LinkType() layers.LinkType
	SetBPFRawInstructionFilter(filters []BPFInstruction) error
	ClearBPF() error
}

// setBPFFilter installs the BPF program of f on h. It builds the program
// first, so a filter that does not build leaves the previous one. The
// program replaces the previous filter, but clearing first also removes it
// when the install fails. Detaching fails on a Linux socket that has no
// filter yet (ENOENT), so a failed clear is harmless.
func setBPFFilter(h bpfHandle, f Filter) error {
	prog, err := f.BPF(h.LinkType())
	if err != nil {
		return err
	}
	_ = h.ClearBPF()
	return h.SetBPFRawInstructionFilter(prog)
}

// IsReadTimeout reports whether err is the error ReadPacketData returns
// when the read timeout of a handle from NewHandleWithReadTimeout expires.
func IsReadTimeout(err error) bool {
	return errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK)
}
