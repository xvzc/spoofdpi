## Requirements

spoofdpi requires the [libpcap](https://github.com/the-tcpdump-group/libpcap) library on all operating systems **except Linux**.

```console
- macOS
$ brew install libpcap 

- FreeBSD
$ pkg install libpcap
```

## Install Using Script
You can install `spoofdpi` using the provided script. The binary will be installed to `/usr/local/bin`.
```console
$ curl -fsSL https://raw.githubusercontent.com/xvzc/spoofdpi/main/install.sh | bash
```

## Install With Package Manager
Packaged versions may lag behind; see [Packaging Status](#packaging-status).

```console
- macOS
$ brew install spoofdpi

- Arch Linux
$ yay -S spoofdpi

- Fedora
$ sudo dnf install spoofdpi

- FreeBSD
$ pkg install spoofdpi
```

## Manual Build
To build spoofdpi manually, you need [Go](https://go.dev) **1.27 or higher**, and [libpcap](https://github.com/the-tcpdump-group/libpcap) except on Linux.

### Git
Include the commit hash in the build:

```sh
#!/usr/bin/env sh

BUILD_INFO="git"
SRC="spoofdpi"
DIST="dist"

mkdir -p ./$DIST

git clone https://github.com/xvzc/spoofdpi.git

BUILD_LDFLAGS="-s -w"
BUILD_LDFLAGS="$BUILD_LDFLAGS -X 'main.commit=$(git -C ./$SRC rev-parse --short HEAD)'"
BUILD_LDFLAGS="$BUILD_LDFLAGS -X 'main.build=$BUILD_INFO'"

# You can disable CGO on Linux by setting `CGO_ENABLED=0`
CGO_ENABLED=1 go build -C ./$SRC \
  -ldflags "$BUILD_LDFLAGS" \
  -o ../$DIST/spoofdpi ./cmd/spoofdpi
```

### GitHub Release

The install script supports Linux and macOS. On FreeBSD, use `pkg` or build from a release's source archive; its `COMMIT` file gives the commit hash.

```bash
#!/usr/bin/env bash

VERSION="#REPLACE_THIS_WITH_VERSION#"
BUILD_INFO="freebsd"
ASSET="spoofdpi-$VERSION.tar.gz"
SRC="spoofdpi-$VERSION"
DIST="dist"

curl -fsSL \
  https://github.com/xvzc/spoofdpi/releases/download/v$VERSION/$ASSET \
  -o ./$ASSET

tar -xvzf ./spoofdpi-$VERSION.tar.gz

BUILD_LDFLAGS="-s -w"
BUILD_LDFLAGS="$BUILD_LDFLAGS -X 'main.version=$VERSION'"
BUILD_LDFLAGS="$BUILD_LDFLAGS -X 'main.commit=$(cat ./$SRC/COMMIT)'"
BUILD_LDFLAGS="$BUILD_LDFLAGS -X 'main.build=$BUILD_INFO'"

# You can disable CGO on Linux by setting `CGO_ENABLED=0`
CGO_ENABLED=1 go build -C ./$SRC \
  -ldflags "$BUILD_LDFLAGS" \
  -o ../$DIST/spoofdpi ./cmd/spoofdpi
```


## Packaging Status
<a href="https://repology.org/project/spoofdpi/versions">
    <img src="https://repology.org/badge/vertical-allrepos/spoofdpi.svg?columns=1" alt="Packaging status">
</a>

