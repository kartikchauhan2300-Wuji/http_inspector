# HTTP Inspector

A small command line tool that requests one URL and reports on its security headers, cookies, CORS settings and redirects. It is a learning project.

## Purpose

Missing headers and loosely configured cookies don't prove a site is vulnerable, but they show where it may be open to attack. This tool points those places out so you can review them.

## Use cases

- Check your own site before or after a deployment.
- Fail a CI/CD job when a check reports a problem.
- Compare two scans to see what a change did.
- Learn what security headers and cookie attributes do.

## Setup

You need Python 3.9 or newer.

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

On Linux or macOS, activate with `source .venv/bin/activate`.

## Usage

Scan a URL:

```
python inspector.py https://httpbin.org/get
```

`localhost`, `127.0.0.1` and `httpbin.org` are allowed by default. Add a host you own with `--allow-host` (lowercase, repeat it for several hosts):

```
python inspector.py https://your-site.example --allow-host your-site.example
```

| Option | What it does |
|---|---|
| `--allow-host HOST` | Allow scanning a host you own |
| `--timeout SECONDS` | How long to wait (default 5) |
| `--json FILE` | Also save the report as JSON |
| `--compare OLD NEW` | Show what changed between two saved reports |
| `--quiet` | Print a one-line summary of a scan |
| `--fail-on any\|warn\|none` | Choose what makes a scan exit with 1 (default `any`) |

Compare two scans:

```
python inspector.py https://httpbin.org/get --json old.json
python inspector.py https://httpbin.org/get --json new.json
python inspector.py --compare old.json new.json
```

## Exit codes

| Code | Scan | Compare |
|---|---|---|
| 0 | Nothing to fail on | No changes |
| 1 | Findings matched `--fail-on` | Something changed |
| 2 | Could not run, or blocked by the allowlist | A file could not be read |

In CI, `--fail-on warn` is a gentler start than the default, which also fails on any missing header:

```
python inspector.py https://your-site.example --allow-host your-site.example --fail-on warn
```

## What not to use it on or for

- **Do not scan sites or systems you don't own**, unless you have clear written permission from the owner. `--allow-host` is your statement that you may scan that host. It does not grant permission.
- **Do not use it to hunt for targets** or to scan many third-party sites.
- **Do not use it to plan or carry out an attack.**
- **Do not treat a clean result as proof that a site is secure.** It doesn't test for injection, broken login, outdated software or most other vulnerabilities.
- **Do not point it at a URL where a GET request changes something**, such as a delete or unsubscribe link. Each scan requests the page twice.
- **Do not use URLs that contain passwords or tokens.** The URL is printed and saved in reports.
- **Do not commit or share JSON reports from logged-in or private pages.** They contain raw cookie values.

## Limitations

- It checks that most headers are present, not that their values are strong.
- The CORS probe tries one made-up origin with a plain GET. It does not test preflight requests or look-alike domains.
- Cookie severity levels are this project's own judgement, not a standard.
- A redirect to a host that isn't allowed stops the scan.

## Tests

```
python -m pytest
```

The tests use fake data and a local server.

## How it works

See [explain.md](explain.md).

## Credits

I designed and structured this project and wrote the first version of the header checker. The rest of the coding was done through Claude, Anthropic's AI model.

Thank you for taking the time to look at it!
