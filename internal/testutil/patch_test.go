package testutil

import (
	"testing"

	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
)

func TestPatchOf(t *testing.T) {
	type settings struct {
		Count int
		Name  string
		Data  []byte
	}
	type patch struct {
		Count *int
		Name  *string
		Data  *[]byte
		Extra *bool
	}

	t.Run("sets every field of the settings", func(t *testing.T) {
		s := settings{Count: 0, Name: "a", Data: []byte{1}}
		assert.Equal(t, patch{
			Count: lo.ToPtr(0),
			Name:  lo.ToPtr("a"),
			Data:  lo.ToPtr([]byte{1}),
			Extra: nil,
		}, PatchOf[patch](s))
	})

	t.Run("copies the values", func(t *testing.T) {
		s := settings{Count: 1}
		p := PatchOf[patch](s)
		s.Count = 2
		assert.Equal(t, 1, *p.Count)
	})

	t.Run("a pointer to the settings", func(t *testing.T) {
		assert.PanicsWithValue(t,
			"PatchOf takes a struct value, not *testutil.settings",
			func() { PatchOf[patch](&settings{}) })
	})

	t.Run("a field the patch lacks", func(t *testing.T) {
		assert.Panics(t, func() { PatchOf[struct{ Count *int }](settings{}) })
	})

	t.Run("a field of another type", func(t *testing.T) {
		type wrong struct {
			Count *int64
			Name  *string
			Data  *[]byte
		}
		assert.Panics(t, func() { PatchOf[wrong](settings{}) })
	})
}
