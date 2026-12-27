# Other servers' vulnerabilities, and agensio

The published vulnerabilities of Apache httpd, Caddy, h2o, HAProxy, lighttpd and nginx, newest first, and for
each one whether agensio was checked for the same mistake, in which version and how. A scanner cannot do
this: it knows a product by its name and version. Each entry is read as a question, "can this happen in
agensio's code?", and answered with a request that was sent, a test that ran, or the code that was read.

This page is made by `scripts/known-vulnerabilities.py` from `tests/known-vulnerabilities/list.tsv` and
`tests/known-vulnerabilities/checks.tsv`; do not edit it by hand.

```
scripts/known-vulnerabilities.py update        # download the lists, add what is new
scripts/known-vulnerabilities.py todo 20       # the newest twenty not checked yet
scripts/known-vulnerabilities.py check CVE-2026-1 safe test "tests/x.py, row y"
tests/outside/run.sh http11probe               # an outside tool: http11probe, http-garden, testssl, h3spec, slowhttptest
```

- **not affected**: the same mistake was looked for and is not there.
- **was affected, fixed**: it was there, and is fixed since the version named.
- **under review**: something was found and is being decided; the details come with the fix.
- **no such feature**: agensio has nothing of the kind (a module, a platform). Look again when it gets one.

A check is good for the version it was made in. Checking an entry again in a later version adds a line, so the
versions it was checked in all stay on the page. The work stops at the first finding, which is reviewed with the
owner before anything else is checked.

What agensio itself had, by the kind of mistake, is in [security-findings.md](security-findings.md).
