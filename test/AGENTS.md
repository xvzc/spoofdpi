# AGENTS.md

How to run the root-privileged and end-to-end tests, what each check means, and the rules for
those runs are in `docs/developer-guide/running-tests.md`. Follow them, and also:

- Ask a human to type the sudo password or approve the request before a root
  command, and say which command needs it.
- Run one OS at a time, Linux first and then FreeBSD. When OSes share a machine,
  such as a FreeBSD VM on the Linux host, finish every run on one before starting
  the other, so that their routes, captures, and load do not mix.
- Report the results per OS in the form below.

## Reporting Results

Quote the lines as printed:

```text
os: <uname -sr>, host: <hostname>, commit: <git rev-parse --short HEAD>
root-privileged tests: <ok or FAIL line per package that ran tests>
  failures: <--- FAIL lines with their output, or none>
  skips: <--- SKIP lines with their reason>
nonroot: <--- PASS/FAIL line>
e2e: <ok or FAIL line>
  <--- PASS/FAIL line per check, with the evidence it logs>
artifacts: <paths>
left running: <pgrep -lx spoofdpi output, or none>
```

Do not summarize a failure away: add the evidence from the artifacts. A `SKIP` is
not a failure, but give its reason.
