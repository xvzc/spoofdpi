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

- Put the package's main and shared types and functions in `<package>.go`, and their
  OS-specific parts in `<package>_<os>.go`.
- When the code of one feature grows, move it to a file named after its role,
  `<role>.go`, with its OS-specific parts in `<role>_<os>.go`. Do not put the package
  name in front of a role, as in `livetest_case.go`.
- Declare the exported API of a role in `<role>.go`, with its doc comments. Its
  OS-specific files hold only unexported code, and the types whose fields differ by
  OS, defined under the same name in each, such as `Entry` in `table_bsd.go` and
  `table_linux.go`.
- When one role grows to many types, functions or files, consider moving it to its own
  package or a subpackage.
- Give a feature that exists only on some systems one fallback file, `<name>_stub.go`,
  with the complement of their constraint. Do not write a stub per OS.
- Put the code of a feature that exists only on some systems in their files, such as
  `<role>_linux.go`. A file without a build constraint holds only code that every
  system uses.
- Make a subpackage for OS code only when it binds an OS facility with its own API that
  several packages use, such as netlink or the routing socket.
- Write the package doc above the package clause of `<package>.go`. When there is no
  `<package>.go`, or it does not build on every OS, write it in `doc.go`.
- When a package has many files, list its roles in the package doc.
