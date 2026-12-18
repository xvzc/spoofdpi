//go:build windows && amd64

package windivert

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/windows"
)

const testDLLPath = `C:\spoofdpi\WinDivert.dll`

func TestNewOpenError(t *testing.T) {
	tcs := []struct {
		name     string
		errno    windows.Errno
		wantKind error
		wantHint string
	}{
		{
			name:     "driver file missing",
			errno:    windows.ERROR_FILE_NOT_FOUND,
			wantKind: ErrUnavailable,
			wantHint: "WinDivert64.sys not found",
		},
		{
			name:     "not elevated",
			errno:    windows.ERROR_ACCESS_DENIED,
			wantKind: ErrNeedsAdmin,
			wantHint: "run spoofdpi as Administrator",
		},
		{
			name:     "invalid filter",
			errno:    windows.ERROR_INVALID_PARAMETER,
			wantKind: nil,
			wantHint: "",
		},
		{
			name:     "signature rejected",
			errno:    windows.ERROR_INVALID_IMAGE_HASH,
			wantKind: ErrUnavailable,
			wantHint: "Secure Boot, HVCI and WDAC",
		},
		{
			name:     "other version loaded",
			errno:    windows.ERROR_DRIVER_FAILED_PRIOR_UNLOAD,
			wantKind: ErrUnavailable,
			wantHint: "stop the tool that uses it, or reboot",
		},
		{
			name:     "driver blocked",
			errno:    windows.ERROR_DRIVER_BLOCKED,
			wantKind: ErrUnavailable,
			wantHint: "security software and the vulnerable driver blocklist",
		},
		{
			name:     "bfe disabled",
			errno:    windows.EPT_S_NOT_REGISTERED,
			wantKind: ErrUnavailable,
			wantHint: "start the BFE service",
		},
		{
			name:     "unknown error",
			errno:    windows.ERROR_GEN_FAILURE,
			wantKind: ErrUnavailable,
			wantHint: "",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := newOpenError(testDLLPath, tc.errno)

			assert.ErrorIs(t, err, tc.errno)
			assert.Equal(t, tc.wantKind == ErrUnavailable, errors.Is(err, ErrUnavailable))
			assert.Equal(t, tc.wantKind == ErrNeedsAdmin, errors.Is(err, ErrNeedsAdmin))
			assert.Contains(
				t,
				err.Error(),
				"windivert: open handle (DLL "+testDLLPath+"): ",
			)
			if tc.wantHint == "" {
				assert.Empty(t, err.hint)
			} else {
				assert.Contains(t, err.Error(), tc.wantHint)
			}
		})
	}
}

func TestNewUnavailableError(t *testing.T) {
	t.Run("version mismatch", func(t *testing.T) {
		err := newUnavailableError(opOpen, testDLLPath, checkVersion(2, 1), "")

		assert.ErrorIs(t, err, ErrUnavailable)
		assert.NotErrorIs(t, err, ErrNeedsAdmin)
		assert.Contains(t, err.Error(), "WinDivert driver 2.1 is loaded, need 2.2")
	})

	// A version check whose GetParam fails with an errno that the open
	// table classifies otherwise still means that WinDivert is unavailable.
	t.Run("version check failure", func(t *testing.T) {
		cause := fmt.Errorf(
			"get param %d: %w",
			ParamVersionMajor,
			windows.ERROR_ACCESS_DENIED,
		)
		err := newUnavailableError(opOpen, testDLLPath, cause, "")

		assert.ErrorIs(t, err, ErrUnavailable)
		assert.NotErrorIs(t, err, ErrNeedsAdmin)
		assert.ErrorIs(t, err, windows.ERROR_ACCESS_DENIED)
		assert.Equal(t, 1, strings.Count(err.Error(), "windivert:"))
	})
}

func TestOpenError_Error(t *testing.T) {
	tcs := []struct {
		name string
		err  *OpenError
		want string
	}{
		{
			name: "path and hint",
			err:  newUnavailableError(opLoad, `C:\x`, errNotAbsolute, "a hint"),
			want: `windivert: load C:\x: not an absolute path (a hint)`,
		},
		{
			name: "open with path",
			err:  newOpenError(`C:\x\WinDivert.dll`, windows.ERROR_ACCESS_DENIED),
			want: `windivert: open handle (DLL C:\x\WinDivert.dll): ` +
				windows.ERROR_ACCESS_DENIED.Error() + " (run spoofdpi as Administrator)",
		},
		{
			name: "no path and no hint",
			err:  newUnavailableError(opLoad, "", errNotAbsolute, ""),
			want: "windivert: load: not an absolute path",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.err.Error())
		})
	}
}

func TestNewLoadError(t *testing.T) {
	tcs := []struct {
		name     string
		err      error
		wantCode windows.Errno
		wantHint string
	}{
		{
			name:     "dll missing",
			err:      windows.ERROR_MOD_NOT_FOUND,
			wantCode: windows.ERROR_MOD_NOT_FOUND,
			wantHint: "put WinDivert.dll and WinDivert64.sys in that directory, " +
				"or set SPOOFDPI_WINDIVERT_DIR",
		},
		{
			name:     "wrong architecture",
			err:      windows.ERROR_BAD_EXE_FORMAT,
			wantCode: windows.ERROR_BAD_EXE_FORMAT,
			wantHint: "use the x64 WinDivert.dll",
		},
		{
			name: "missing function",
			err: &windows.DLLError{
				Err:     windows.ERROR_PROC_NOT_FOUND,
				ObjName: "WinDivertOpen",
				Msg:     "Failed to find WinDivertOpen procedure in WinDivert.dll",
			},
			wantCode: windows.ERROR_PROC_NOT_FOUND,
			wantHint: "not WinDivert 2.2",
		},
		{
			name:     "access denied",
			err:      windows.ERROR_ACCESS_DENIED,
			wantCode: windows.ERROR_ACCESS_DENIED,
			wantHint: "",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := newLoadError(testDLLPath, tc.err)

			assert.ErrorIs(t, err, ErrUnavailable)
			assert.NotErrorIs(t, err, ErrNeedsAdmin)
			assert.ErrorIs(t, err, tc.wantCode)
			assert.Contains(t, err.Error(), "windivert: load "+testDLLPath+": ")
			if tc.wantHint == "" {
				assert.Empty(t, err.hint)
			} else {
				assert.Contains(t, err.Error(), tc.wantHint)
			}
		})
	}
}

func TestCheckVersion(t *testing.T) {
	tcs := []struct {
		name         string
		major, minor uint64
		wantErr      bool
	}{
		{"2.2", 2, 2, false},
		{"later 2.x", 2, 3, false},
		{"2.1", 2, 1, true},
		{"1.4", 1, 4, true},
		{"3.0", 3, 0, true},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := checkVersion(tc.major, tc.minor)
			if !tc.wantErr {
				assert.NoError(t, err)
				return
			}
			var verErr *versionError
			assert.ErrorAs(t, err, &verErr)
		})
	}
}
