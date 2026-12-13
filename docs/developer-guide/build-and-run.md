# Build and Run

## Prerequisites

* **Go Version:** Go **1.27 or higher** is required.

spoofdpi does not need cgo, so no C compiler or libpcap is needed.

The end-to-end tests (`make test-e2e` and `make test-e2e-proxy`) are the exception. They
need cgo, a C compiler, and the libpcap development headers.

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
