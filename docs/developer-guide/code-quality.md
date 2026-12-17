# Code Quality

This project utilizes [golangci-lint](https://github.com/golangci/golangci-lint) as the **single entry point** for both code quality checks (linting) and style enforcement (formatting). This ensures consistent code standards across the entire project.

Format the code with the formatters configured in `.golangci.yml`:

```console
$ golangci-lint fmt
```

Run all quality checks:

```console
$ golangci-lint run
```

## Conventions

### Parameter Order

Order a function's parameters as follows, skipping the kinds it does not take:

1. `ctx context.Context`.
2. `logger zerolog.Logger`.
3. What it reads from or writes to, such as `conn net.Conn`. With two, put the local
   side first, as in `client, remote`.
4. The data the call works on, such as `hello` or `pieces`.
5. The state and helpers it uses or updates, such as `cursor`, `fakes` or `rng`.
6. Options and configuration, such as `opts *config.DesyncOptions`.

When a function takes many parameters of the same kind, group them in a struct.

### Package and File Layout

Split packages by responsibility, not by file count: one package does one thing.

- Write OS-specific code in per-OS files of the package, such as `foo_linux.go`, or in a
  file for an OS group, such as `foo_bsd.go` or `foo_unix.go`, when the code is the same.
- Give a feature that exists only on some systems one fallback file, `foo_stub.go`, with
  the complement of their constraint. Do not write a stub per OS.
- Keep logic that needs no system calls, such as parsing or building kernel messages, in
  a file without a build constraint, named after its role, so that it is tested on every
  OS. The OS file holds only the system calls.
- Make a subpackage for OS code only when it binds an OS facility with its own API that
  several packages use, such as netlink or the routing socket.
- When a package has more than about 15 source files, start the file names with the role
  they belong to, such as `jobs_` or `policy_`, and list the groups in the package doc.
- Do not start file names with the package name, as in `netconfig_linux.go` in package
  `netconfig`.
