//go:build windows && amd64

package windivert

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

var (
	// ErrUnavailable is wrapped by the errors that mean WinDivert cannot
	// run on this host as it is set up: WinDivert.dll or its driver is
	// missing, of a wrong version, or cannot be loaded.
	ErrUnavailable = errors.New("WinDivert is unavailable")

	// ErrNeedsAdmin is wrapped by the error of opening a handle without
	// Administrator rights.
	ErrNeedsAdmin = errors.New("WinDivert needs Administrator rights")
)

// Values of OpenError.Op.
const (
	opLoad = "load"
	opOpen = "open"
)

// OpenError is the error of loading WinDivert.dll or opening a handle. It
// unwraps to its cause and, unless the cause is a mistake of the caller,
// such as an invalid filter, to ErrUnavailable or ErrNeedsAdmin. Its
// message names the remedy when one is known, except for ErrNeedsAdmin,
// whose callers name it.
type OpenError struct {
	// Op is what failed: "load" or "open".
	Op string
	// Path is the path of WinDivert.dll or, when it could not be found,
	// the value of SPOOFDPI_WINDIVERT_DIR; it is empty when the directory
	// of the executable could not be found.
	Path string
	// Err is the cause, such as a windows.Errno or the driver version
	// mismatch.
	Err error

	kind error
	hint string
}

func (e *OpenError) Error() string {
	msg := "windivert: " + e.Op
	switch {
	case e.Path == "":
	case e.Op == opOpen:
		// The driver denies or fails an open, not the DLL file at Path.
		msg += " handle (DLL " + e.Path + ")"
	default:
		msg += " " + e.Path
	}
	msg += fmt.Sprintf(": %v", e.Err)
	if e.hint != "" {
		msg += " (" + e.hint + ")"
	}
	return msg
}

func (e *OpenError) Unwrap() []error {
	if e.kind == nil {
		return []error{e.Err}
	}
	return []error{e.kind, e.Err}
}

// loadHints maps the errors of loading WinDivert.dll and resolving its
// functions to their remedies. Every load error wraps ErrUnavailable.
var loadHints = map[windows.Errno]string{
	windows.ERROR_MOD_NOT_FOUND: "put WinDivert.dll and WinDivert64.sys in that " +
		"directory, or set " + dirEnv + " to the directory that holds them",
	windows.ERROR_BAD_EXE_FORMAT: "not a 64-bit DLL: use the x64 WinDivert.dll",
	windows.ERROR_PROC_NOT_FOUND: "not WinDivert 2.2: use the WinDivert.dll of " +
		"WinDivert 2.2",
}

// openFailure is what an error of opening a handle means to the caller.
type openFailure struct {
	// kind is ErrUnavailable or ErrNeedsAdmin, or nil for a mistake of the
	// caller.
	kind error
	hint string
}

// openFailures maps the errors of WinDivertOpen to what they mean. An
// error not in the map wraps ErrUnavailable, without a hint.
var openFailures = map[windows.Errno]openFailure{
	windows.ERROR_FILE_NOT_FOUND: {
		ErrUnavailable,
		"WinDivert64.sys not found: put it next to WinDivert.dll",
	},
	// No hint: the callers that wrap ErrNeedsAdmin name the remedy, with
	// the command to run elevated.
	windows.ERROR_ACCESS_DENIED: {ErrNeedsAdmin, ""},
	// An invalid filter, layer, priority or flags.
	windows.ERROR_INVALID_PARAMETER: {nil, ""},
	windows.ERROR_INVALID_IMAGE_HASH: {
		ErrUnavailable,
		"Windows rejected the driver signature: check Secure Boot, HVCI " +
			"and WDAC policies",
	},
	windows.ERROR_DRIVER_FAILED_PRIOR_UNLOAD: {
		ErrUnavailable,
		"another WinDivert version is loaded: stop the tool that uses it, " +
			"or reboot",
	},
	windows.ERROR_DRIVER_BLOCKED: {
		ErrUnavailable,
		"the driver is blocked: check security software and the " +
			"vulnerable driver blocklist",
	},
	windows.EPT_S_NOT_REGISTERED: {
		ErrUnavailable,
		"the Base Filtering Engine is disabled: start the BFE service",
	},
}

// dirHint is the remedy when the directory of WinDivert.dll cannot be
// found.
const dirHint = "set " + dirEnv + " to an absolute path"

// errNotAbsolute is the cause of the error of a SPOOFDPI_WINDIVERT_DIR that
// is not an absolute path.
var errNotAbsolute = errors.New("not an absolute path")

// newUnavailableError returns an *OpenError of op on path, caused by err,
// that wraps ErrUnavailable whatever err is.
func newUnavailableError(op, path string, err error, hint string) *OpenError {
	return &OpenError{Op: op, Path: path, Err: err, kind: ErrUnavailable, hint: hint}
}

// newLoadError returns the error of loading the WinDivert.dll at path, or
// of resolving one of its functions, that failed with err.
func newLoadError(path string, err error) *OpenError {
	var errno windows.Errno
	errors.As(err, &errno)
	return newUnavailableError(opLoad, path, err, loadHints[errno])
}

// newOpenError returns the error of WinDivertOpen, called through the
// WinDivert.dll at path, that failed with err.
func newOpenError(path string, err error) *OpenError {
	failure := openFailure{kind: ErrUnavailable, hint: ""}
	var errno windows.Errno
	if errors.As(err, &errno) {
		if known, ok := openFailures[errno]; ok {
			failure = known
		}
	}
	return &OpenError{
		Op:   opOpen,
		Path: path,
		Err:  err,
		kind: failure.kind,
		hint: failure.hint,
	}
}

// versionError is the cause of an OpenError when the loaded driver is not
// of WinDivert 2.2 or a later 2.x.
type versionError struct {
	major, minor uint64
}

func (e *versionError) Error() string {
	return fmt.Sprintf(
		"WinDivert driver %d.%d is loaded, need 2.2 or a later 2.x: stop the "+
			"tool that loaded it, or reboot",
		e.major, e.minor,
	)
}

// checkVersion returns a *versionError unless major.minor is 2.2 or a
// later 2.x, the driver versions this package works with.
func checkVersion(major, minor uint64) error {
	if major != 2 || minor < 2 {
		return &versionError{major: major, minor: minor}
	}
	return nil
}
