package main

import (
	"io"
	"sync/atomic"
	"time"
)

// SwitchableWriter writes to a target that can be switched while other
// goroutines write. SetWriter must be called before the first Write.
type SwitchableWriter struct {
	target atomic.Pointer[io.Writer]
}

func (sw *SwitchableWriter) SetWriter(w io.Writer) {
	sw.target.Store(&w)
}

func (sw *SwitchableWriter) Write(p []byte) (n int, err error) {
	return (*sw.target.Load()).Write(p)
}

type DelayedWriter struct {
	writer io.Writer
	delay  time.Duration
}

// DelayedWriter is stateless, so value receiver is technically fine,
// but pointer receiver is preferred for consistency in Go.
func (dw *DelayedWriter) Write(p []byte) (n int, err error) {
	if dw.delay > 0 {
		time.Sleep(dw.delay)
	}
	return dw.writer.Write(p)
}
