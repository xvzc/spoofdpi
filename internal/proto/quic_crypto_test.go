package proto

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQUICCryptoStream(t *testing.T) {
	frame := func(offset uint64, data string) QUICCryptoFrame {
		return QUICCryptoFrame{Offset: offset, Data: []byte(data)}
	}

	tcs := []struct {
		name     string
		limit    int
		frames   []QUICCryptoFrame
		expected string
	}{
		{
			name:     "in order",
			limit:    16,
			frames:   []QUICCryptoFrame{frame(0, "abc"), frame(3, "def")},
			expected: "abcdef",
		},
		{
			name:     "out of order",
			limit:    16,
			frames:   []QUICCryptoFrame{frame(6, "ghi"), frame(3, "def"), frame(0, "abc")},
			expected: "abcdefghi",
		},
		{
			name:     "gap stops the prefix",
			limit:    16,
			frames:   []QUICCryptoFrame{frame(0, "abc"), frame(5, "fgh")},
			expected: "abc",
		},
		{
			name:     "filling the gap extends the prefix",
			limit:    16,
			frames:   []QUICCryptoFrame{frame(0, "abc"), frame(5, "fgh"), frame(3, "de")},
			expected: "abcdefgh",
		},
		{
			name:     "no frame at offset 0",
			limit:    16,
			frames:   []QUICCryptoFrame{frame(2, "cde")},
			expected: "",
		},
		{
			name:     "duplicate",
			limit:    16,
			frames:   []QUICCryptoFrame{frame(0, "abc"), frame(0, "abc"), frame(3, "def")},
			expected: "abcdef",
		},
		{
			name:     "partial overlap keeps the first copy",
			limit:    16,
			frames:   []QUICCryptoFrame{frame(0, "abcd"), frame(2, "XXef")},
			expected: "abcdef",
		},
		{
			name:     "overlap covering earlier bytes keeps the first copy",
			limit:    16,
			frames:   []QUICCryptoFrame{frame(2, "cd"), frame(0, "XXXXef")},
			expected: "XXcdef",
		},
		{
			name:     "empty frame",
			limit:    16,
			frames:   []QUICCryptoFrame{frame(0, ""), frame(0, "ab"), frame(9, "")},
			expected: "ab",
		},
		{
			name:     "frame ending exactly at the limit",
			limit:    6,
			frames:   []QUICCryptoFrame{frame(0, "abcdef")},
			expected: "abcdef",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			s := NewQUICCryptoStream(tc.limit)
			for _, f := range tc.frames {
				require.NoError(t, s.Add(f))
			}
			assert.Equal(t, tc.expected, string(s.Prefix()))
		})
	}

	t.Run("limit exceeded leaves the stream unchanged", func(t *testing.T) {
		s := NewQUICCryptoStream(6)
		require.NoError(t, s.Add(frame(0, "abc")))

		assert.ErrorIs(t, s.Add(frame(3, "defg")), ErrQUICCryptoLimit)
		assert.ErrorIs(t, s.Add(frame(7, "")), ErrQUICCryptoLimit)
		assert.Equal(t, "abc", string(s.Prefix()))

		require.NoError(t, s.Add(frame(3, "def")))
		assert.Equal(t, "abcdef", string(s.Prefix()))
	})

	t.Run("offsets near the uint64 maximum", func(t *testing.T) {
		s := NewQUICCryptoStream(16)
		for _, offset := range []uint64{math.MaxUint64, math.MaxUint64 - 1, math.MaxUint64 - 5} {
			assert.NotPanics(t, func() {
				assert.ErrorIs(t, s.Add(frame(offset, "abcdef")), ErrQUICCryptoLimit)
			})
		}
		assert.Empty(t, s.Prefix())
	})

	t.Run("caller mutating its slice does not change the stream", func(t *testing.T) {
		s := NewQUICCryptoStream(16)
		data := []byte("abc")
		require.NoError(t, s.Add(QUICCryptoFrame{Offset: 0, Data: data}))

		data[0] = 'X'
		assert.Equal(t, "abc", string(s.Prefix()))
	})
}
