.PHONY: build test test-unit test-network test-root test-e2e test-e2e-proxy test-all lint fmt fmt-check pre-commit

# The e2e binary, relative to the repository root. The recipes make it
# absolute with the shell, so the Makefile works with GNU and BSD make.
E2E_BIN = out/e2e/spoofdpi

# The -timeout of the runs that include the proxy mode test. With its
# default timeouts, when every request of its 12 runs times out, it takes
# about 22 minutes, more than go test's default of 10.
E2E_PROXY_TIMEOUT = 30m

# spoofdpi arguments added to every run of the end-to-end tests, such as
# APP_ARGS="--desync-fake-ttl-offset=-2".
APP_ARGS ?=

# The command that runs root steps. Without a terminal, use
# SUDO="sudo -A" with SUDO_ASKPASS set.
SUDO ?= sudo

# Sets the shell's arguments to the go test flags that the -race runs need.
# On FreeBSD, while ASLR is enabled, a -race test binary built as PIE exits
# at start without running a test, and go test reports ok; proccontrol
# disables ASLR for each test binary alone.
RACE_EXEC = if [ "$$(uname)" = FreeBSD ]; then set -- -exec "proccontrol -m aslr -s disable"; else set --; fi

build:
	go build ./cmd/...

# The default test run, as in CI: unit and network tests.
test: test-network

# Tests without a build tag.
test-unit:
	$(RACE_EXEC); go test $(ARGS) -race "$$@" ./... -v

# Unit tests plus the tests tagged network, which read the host's routes.
test-network:
	$(RACE_EXEC); go test $(ARGS) -race "$$@" -tags network ./... -v

# Tests named ...RequireRoot. Go builds them as the current user and runs
# only the test binaries through sudo. -p 1 runs one package at a time:
# the TUN tests of several packages share /dev/tun.
test-root:
	$(SUDO) -v
	go test $(ARGS) -exec "$(SUDO)" -tags network -count=1 -p 1 -v -run RequireRoot ./internal/...

# End-to-end tests: build spoofdpi, check that it refuses to send fakes
# without root, run the HTTP and SOCKS5 modes without fakes, then run proxy
# and TUN mode as root. Pass test flags such as -url with E2E_ARGS.
test-e2e:
	mkdir -p out/e2e
	go build -o $(E2E_BIN) ./cmd/spoofdpi
	go test -tags e2e -count=1 -timeout $(E2E_PROXY_TIMEOUT) -v -run NonRoot ./test/e2e/ -args -bin="$$(pwd)/$(E2E_BIN)" -app-args='$(APP_ARGS)' $(E2E_ARGS)
	$(SUDO) -v
	go test -exec "$(SUDO)" -tags e2e -count=1 -v -run RequireRoot ./test/e2e/ -args -bin="$$(pwd)/$(E2E_BIN)" -app-args='$(APP_ARGS)' $(E2E_ARGS)

# The HTTP and SOCKS5 modes alone, without fakes and without root, on the
# network the host is on.
test-e2e-proxy:
	mkdir -p out/e2e
	go build -o $(E2E_BIN) ./cmd/spoofdpi
	go test -tags e2e -count=1 -timeout $(E2E_PROXY_TIMEOUT) -v -run '^TestProxyModes_NonRoot$$' ./test/e2e/ -args -bin="$$(pwd)/$(E2E_BIN)" -app-args='$(APP_ARGS)' $(E2E_ARGS)

# Everything a change to fake packets, capture, routes, or TUN setup needs.
test-all: test test-root test-e2e

lint:
	golangci-lint run

fmt:
	golangci-lint fmt

fmt-check:
	golangci-lint fmt --diff

pre-commit:
	$(MAKE) test
	$(MAKE) fmt-check
	$(MAKE) lint

