# Build and Run

## Prerequisites

* **Go Version:** Go **1.27 or higher** is required.

spoofdpi does not need cgo, so no C compiler or libpcap is needed.

The end-to-end tests (`make test-e2e` and `make test-e2e-proxy`) are the exception on macOS,
Linux, and FreeBSD. They need cgo, a C compiler, and the libpcap development headers. On
Windows they need none of these.

On Windows (amd64), fake packets and capture use WinDivert. Download `WinDivert.dll` and
`WinDivert64.sys` into `out\windivert` with `make windivert`, and put them next to
`spoofdpi.exe` or in the directory named by the absolute path in `SPOOFDPI_WINDIVERT_DIR`.
Run spoofdpi from an elevated (Administrator) shell to use fake packets. TUN mode is not
supported on Windows.

## Running from Source Code

To run the application without building an executable, use `go run`. Command-line arguments can be passed directly after the package path.

```console
$ go run ./cmd/spoofdpi --desync-tls-split mode=chunk:size=1
```

## Building an Executable

To build the executable, build the packages under `./cmd`:

```console
$ go build -ldflags="-w -s" ./cmd/...
```
