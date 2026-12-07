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
