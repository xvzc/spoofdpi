// Package windivert binds the user-mode API of WinDivert 2.2, which
// captures, drops and injects packets on Windows through its kernel
// driver. It calls WinDivert.dll without cgo and builds on Windows amd64
// only.
//
// Its roles are:
//
//   - windivert.go: the handle (open, receive, send, shut down, close),
//     its constants and the filter helpers;
//   - dll.go: finding and loading WinDivert.dll;
//   - address.go: the address that comes with every packet;
//   - errors.go: the errors of loading WinDivert and opening a handle.
//
// The package knows the WinDivert API only: which filters to open and
// what to do with the packets is left to its callers.
package windivert
