package proto

import (
	"errors"
)

// ErrQUICCryptoLimit is returned by QUICCryptoStream.Add when a frame ends
// beyond the stream's limit.
var ErrQUICCryptoLimit = errors.New("QUIC CRYPTO data exceeds the stream limit")

// QUICCryptoStream reassembles the CRYPTO stream of one QUIC flow from frames
// that may arrive out of order, duplicated or overlapping. It is not safe for
// concurrent use.
type QUICCryptoStream struct {
	limit int
	// data and have are as long as the highest frame end seen so far;
	// have[i] reports whether data[i] has been received.
	data []byte
	have []bool
	// prefixLen is the length of the contiguous run of received bytes
	// from offset 0.
	prefixLen int
}

// NewQUICCryptoStream returns a stream that holds at most limit bytes.
func NewQUICCryptoStream(limit int) *QUICCryptoStream {
	return &QUICCryptoStream{limit: max(limit, 0)}
}

// Add copies the bytes of f into the stream. Bytes already held are kept, as
// a retransmission carries the same bytes. It returns ErrQUICCryptoLimit,
// leaving the stream unchanged, when f ends beyond the limit.
func (s *QUICCryptoStream) Add(f QUICCryptoFrame) error {
	limit := uint64(s.limit)
	if f.Offset > limit || uint64(len(f.Data)) > limit-f.Offset {
		return ErrQUICCryptoLimit
	}

	start := int(f.Offset)
	end := start + len(f.Data)
	if end > len(s.data) {
		s.data = append(s.data, make([]byte, end-len(s.data))...)
		s.have = append(s.have, make([]bool, end-len(s.have))...)
	}

	for i, b := range f.Data {
		if !s.have[start+i] {
			s.data[start+i] = b
			s.have[start+i] = true
		}
	}

	for s.prefixLen < len(s.have) && s.have[s.prefixLen] {
		s.prefixLen++
	}
	return nil
}

// Prefix returns the contiguous bytes received from offset 0. The result is
// empty when offset 0 is missing and valid until the next call to Add.
func (s *QUICCryptoStream) Prefix() []byte {
	return s.data[:s.prefixLen:s.prefixLen]
}
