# AGENTS.md

How to run the root-privileged and end-to-end tests is in
`docs/developer-guide/running-tests.md`, and what each check means is in the comments of
the tests in `test/e2e/`. Follow the guide, and also:

- Ask a human to type the sudo password or approve the request before a root
  command, and say which command needs it.
- Run one OS at a time, Linux first and then FreeBSD. When OSes share a machine,
  such as a FreeBSD VM on the Linux host, finish every run on one before starting
  the other, so that their routes, captures, and load do not mix.
- Do not change routes, rules, FIBs, or interfaces by hand, and do not edit a test
  to make a check pass. If a check fails, stop and keep the evidence. Rerun once
  only for the failures that the guide or the test's comments say can come from
  the network, and keep both results.
- In a command that uses `-exec sudo`, keep a `-run` pattern that selects only
  tests whose names end in `RequireRoot`.
- When a TUN run does not reset, keep `reset.diff`, and report it before anyone
  touches the routes.
- Leave nothing running: check with `pgrep -lx spoofdpi` at the end.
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
