# How inspector.py works

The inspector requests one URL, checks the response headers and cookies, and reports what it finds. It can save the report as JSON, compare two reports, and fail a CI/CD job through its exit code.

A finding is a hint about where to look, not proof of a vulnerability.

## The overall design

Fetching, checking and printing are kept apart:

1. `get_data` does the networking.
2. The `check_*` functions take plain data and return findings.
3. The `print_*` functions display them.

The checks don't touch the network, so tests can feed them fake headers and cookies. Every check returns the same shape of finding, so printing, saving, comparing and the exit code all work from one list.

## Settings at the top

- `DEFAULT_ALLOWED_HOSTS`: the hosts that can be scanned without `--allow-host`.
- `EXIT_OK`, `EXIT_FINDINGS`, `EXIT_ERROR` (0, 1, 2): lets a pipeline tell "found something" apart from "could not run".
- `SECURITY_HEADERS`: each expected header with the reason it matters. Adding a simple presence check means adding one line.
- `LEAKY_HEADERS`: headers that reveal server software.
- `PROBE_ORIGIN`: a made-up website used to test CORS. `.invalid` domains can never be registered, so no server has a good reason to trust it.

## Fetching

### `BlockedRedirect` and `redirect_guard(extra_hosts)`
`requests` follows redirects by itself. The guard runs on each response before the next step is taken, and raises `BlockedRedirect` if the new address is not on the allowlist, so that host is never contacted. `BlockedRedirect` is a kind of request error, so the normal error handling reports it and exits with code 2.

### `probe_cors(url, timeout, extra_hosts)`
Requests the URL again with a fake `Origin` header. Many servers only send CORS headers when they receive an origin, so the normal request can't reveal whether a server echoes back any origin. A failure returns `None`, so a failed probe doesn't throw away the main scan. Its redirects are guarded too.

### `get_data(url, timeout, extra_hosts)`
Makes the request and returns a plain dictionary: final URL, status, redirects, time, headers, cookies and the probe result.

- Header names are lowercased because HTTP header names ignore case.
- Cookies are read with `raw.headers.getlist("Set-Cookie")`, because `r.headers` joins repeated headers into one string. `Expires` dates contain commas, so that string can't be split reliably.
- Cookies are collected from redirect responses too, since a login redirect often sets one.
- The probe goes to the final URL, after redirects.

## Checking

### `finding(header, status, value, note)`
Builds one result. The status is `ok`, `warn`, `missing` or `skip`. Using one builder keeps every result the same shape.

### `check_headers(headers, final_url)`
Checks the response headers.

- HSTS is skipped on HTTP, because browsers ignore that header over HTTP. It is judged by the final URL, after redirects.
- `x-content-type-options` must be `nosniff`; other values do nothing useful.
- Framing protection is accepted from either `X-Frame-Options` or CSP `frame-ancestors`, since either one works.
- `Server` and `X-Powered-By` warn because they help an attacker pick known exploits.
- CORS: `*` and `null` warn. A specific origin is `ok`, but check that you trust it.

It only checks that most headers are present, not that their values are strong. A weak `Content-Security-Policy` still shows `ok`.

### `check_reflected_origin(probe_headers)`
Warns if the server echoed the fake origin. With credentials allowed, that lets other websites read a logged-in user's data. It is separate from `check_headers` because it reads a different response.

### `parse_set_cookie(raw_string)`
Splits one `Set-Cookie` string into name, value and attributes. It splits at the first `=` only, because values can contain `=`. Attribute names are lowercased so `Secure` and `SECURE` match.

### `cookie_finding(name, status, value, note, severity)`
A `finding` with a `severity` added. Header findings have no severity, and `--compare` uses that difference to tell the two apart.

### `check_cookies(cookies, final_url)`
Checks three attributes on each cookie.

| Problem | Severity | Why |
|---|---|---|
| No `Secure` on an HTTPS site | medium | The cookie can travel unencrypted |
| No `HttpOnly` | medium | Injected scripts can read it |
| No `SameSite` | low | The browser's default applies |
| `SameSite=None` without `Secure` | high | Browsers reject the cookie |
| `SameSite=None` with `Secure` | low | Sent with cross-site requests |

The severity levels are this project's own judgement, not a standard. Severity is for the reader; the exit code looks only at the status.

## Output

### `print_report(data)`
Prints the request summary and redirect chain, so you know which page was actually checked.

### `print_findings(findings)`
Prints header results with a fixed-width status, so they line up.

### `print_cookie_findings(findings)`
Prints cookie results with the severity. It says "No cookies set." so an empty section doesn't look like a fault. Cookie values are never printed.

## Safety, reports and CI

### `host_allowed(url, extra_hosts)`
Refuses hosts that are not on the allowlist, to stop accidental scans of systems you don't own. It compares the hostname exactly, so subdomains must be added separately.

It reads the host from the URL the way `requests` will send it, because Python's `urlparse` can be fooled by a backslash into naming a different host. Redirects are checked with the same function.

Limit: `--allow-host` must be written in lowercase.

### `build_report(data, findings)`
Puts the scan, findings, timestamp and a count of each status into one dictionary for `--json`.

**The report contains raw cookie values.** Don't commit or share reports from logged-in sessions.

### `exit_code_for(findings, fail_on)`
Turns findings into the exit code a pipeline reads. `--fail-on any` (the default) fails on `warn` or `missing`, `warn` fails only on warnings, and `none` never fails because of findings. The default is strict, and many sites will fail it.

## Comparing

### `index_findings(findings)`
Groups findings by which check produced them, so the same check can be matched across two reports even if the order differs. Two cookies can share a name, so each group is a list.

### `compare_reports(old, new)`
Returns what was added, removed or changed. It ignores time taken and scan time, which differ on every run. It compares check results, so a new cookie value alone is not reported.

### `describe(side)`
Turns one side of a change into readable text.

### `print_comparison(changes)`
Prints each change with its old and new result, or "No changes."

### `run_compare(old_path, new_path)`
Loads the two files and compares them. A missing or wrong file gives a short message and exit code 2 instead of a traceback. It exits 1 if anything changed, so a pipeline can catch a change from a saved baseline.

## Running

### `parse_args(argv)`
Defines the command line options. You give either a URL or `--compare`, not both. Accepting `argv` lets tests pass their own arguments.

### `main(argv)`
Ties it together: check the URL, fetch, run the checks, save and print, then return the exit code. It returns the code instead of exiting, so tests can call it.

## Tests

`test_inspector.py` feeds fake headers, cookies and responses to the functions, without leaving your computer. The redirect tests use a small local server. Run it with `python -m pytest`. A pass means the code behaves as the tests expect, not that a scanned site is safe.

## Using it in CI/CD

```
python inspector.py https://your-site.example --allow-host your-site.example --fail-on warn --json report.json
```
