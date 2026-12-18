//go:build windows && amd64

package windivert

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDLLDir(t *testing.T) {
	t.Run("absolute env", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv(dirEnv, dir)

		got, err := dllDir()
		require.NoError(t, err)
		assert.Equal(t, dir, got)
	})

	tcs := []struct {
		name string
		env  string
	}{
		{name: "relative env", env: `out\windivert`},
		{name: "rooted env without a drive", env: `\windivert`},
		{name: "drive-relative env", env: `C:windivert`},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(dirEnv, tc.env)

			_, err := dllDir()
			var openErr *OpenError
			require.ErrorAs(t, err, &openErr)
			assert.Equal(t, opLoad, openErr.Op)
			assert.Equal(t, tc.env, openErr.Path)
			assert.ErrorIs(t, err, errNotAbsolute)
			assert.ErrorIs(t, err, ErrUnavailable)
			assert.NotErrorIs(t, err, ErrNeedsAdmin)
			assert.Contains(t, err.Error(), dirHint)
		})
	}

	t.Run("executable directory", func(t *testing.T) {
		t.Setenv(dirEnv, "")
		exe, err := os.Executable()
		require.NoError(t, err)
		exe, err = filepath.EvalSymlinks(exe)
		require.NoError(t, err)

		got, err := dllDir()
		require.NoError(t, err)
		assert.Equal(t, filepath.Dir(exe), got)
	})
}

func TestDLLPath(t *testing.T) {
	t.Run("absolute env", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv(dirEnv, dir)

		got, err := DLLPath()
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(dir, dllName), got)
	})

	t.Run("relative env", func(t *testing.T) {
		t.Setenv(dirEnv, `out\windivert`)

		_, err := DLLPath()
		var openErr *OpenError
		require.ErrorAs(t, err, &openErr)
		assert.ErrorIs(t, err, ErrUnavailable)
	})
}

func TestLoadDLL(t *testing.T) {
	t.Run("dll directory", func(t *testing.T) {
		dir := requireDLLDir(t)

		d, err := loadDLL(dir)
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(dir, dllName), d.path)
	})

	tcs := []struct {
		name  string
		setup func(t *testing.T) string
	}{
		{
			name: "missing directory",
			setup: func(t *testing.T) string {
				return filepath.Join(t.TempDir(), "missing")
			},
		},
		{
			name: "directory without the dll",
			setup: func(t *testing.T) string {
				return t.TempDir()
			},
		},
		{
			name: "file that is not a dll",
			setup: func(t *testing.T) string {
				dir := t.TempDir()
				err := os.WriteFile(filepath.Join(dir, dllName), []byte("not a dll"), 0o600)
				require.NoError(t, err)
				return dir
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			dir := tc.setup(t)

			_, err := loadDLL(dir)
			require.ErrorIs(t, err, ErrUnavailable)
			assert.NotErrorIs(t, err, ErrNeedsAdmin)
			assert.Contains(t, err.Error(), dir)
		})
	}
}
