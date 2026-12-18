//go:build windows && amd64

package windivert

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/windows"
)

// dirEnv names the environment variable that holds the absolute path of
// the directory of WinDivert.dll. Without it, the DLL is looked for next
// to the executable, which test binaries and go run are not.
const dirEnv = "SPOOFDPI_WINDIVERT_DIR"

// dllName is the file name of the WinDivert DLL. The DLL installs the
// driver from WinDivert64.sys in its own directory.
const dllName = "WinDivert.dll"

// dll is a loaded WinDivert.dll with the functions this package calls.
type dll struct {
	path          string
	open          *windows.Proc
	recv          *windows.Proc
	send          *windows.Proc
	shutdown      *windows.Proc
	close         *windows.Proc
	getParam      *windows.Proc
	compileFilter *windows.Proc
	evalFilter    *windows.Proc
}

// defaultDLL loads WinDivert.dll from dllDir once, and returns it or the
// error of loading it on every call.
var defaultDLL = sync.OnceValues(func() (*dll, error) {
	dir, err := dllDir()
	if err != nil {
		return nil, err
	}
	return loadDLL(dir)
})

// DLLPath loads WinDivert.dll, if it is not loaded yet, and returns the
// path it was loaded from, which Open and the filter helpers use for the
// life of the process. It fails with the *OpenError that Open fails with
// when the DLL cannot be loaded.
func DLLPath() (string, error) {
	d, err := defaultDLL()
	if err != nil {
		return "", err
	}
	return d.path, nil
}

// dllDir returns the directory to load WinDivert.dll from: the value of
// dirEnv, which must be an absolute path, or else the directory of the
// executable, with symbolic links resolved. It fails with an *OpenError
// that wraps ErrUnavailable.
func dllDir() (string, error) {
	if dir := os.Getenv(dirEnv); dir != "" {
		if !filepath.IsAbs(dir) {
			return "", newUnavailableError(
				opLoad,
				dir,
				fmt.Errorf("%s: %w", dirEnv, errNotAbsolute),
				dirHint,
			)
		}
		return dir, nil
	}
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return "", newUnavailableError(
			opLoad,
			"",
			fmt.Errorf("find the directory of the executable: %w", err),
			dirHint,
		)
	}
	return filepath.Dir(exe), nil
}

// loadDLL loads WinDivert.dll from dir, which must be absolute, and
// resolves every function it calls, so that a DLL of another version fails
// here. The DLL stays loaded for the life of the process.
func loadDLL(dir string) (*dll, error) {
	path := filepath.Join(dir, dllName)
	// The search flags confine the DLLs that WinDivert.dll imports to its
	// own directory and System32; the DLL itself is loaded from path only.
	h, err := windows.LoadLibraryEx(
		path,
		0,
		windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32,
	)
	if err != nil {
		return nil, newLoadError(path, err)
	}
	lib := &windows.DLL{Name: path, Handle: h}
	d := &dll{path: path}
	procs := []struct {
		proc **windows.Proc
		name string
	}{
		{&d.open, "WinDivertOpen"},
		{&d.recv, "WinDivertRecv"},
		{&d.send, "WinDivertSend"},
		{&d.shutdown, "WinDivertShutdown"},
		{&d.close, "WinDivertClose"},
		{&d.getParam, "WinDivertGetParam"},
		{&d.compileFilter, "WinDivertHelperCompileFilter"},
		{&d.evalFilter, "WinDivertHelperEvalFilter"},
	}
	for _, p := range procs {
		if *p.proc, err = lib.FindProc(p.name); err != nil {
			_ = lib.Release()
			return nil, newLoadError(path, err)
		}
	}
	return d, nil
}
