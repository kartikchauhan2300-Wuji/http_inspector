import sys
import requests
from urllib.parse import urljoin, urlparse
import argparse
import json
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

DEFAULT_ALLOWED_HOSTS = {"localhost", "127.0.0.1", "httpbin.org"}
EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


SECURITY_HEADERS = {
    "content-security-policy": "Limits where scripts and other content can load from, reduces the damage of XSS attacks.",
    "x-content-type-options": "Stop the browser from guessing file types(MIME Sniffing), the safe value is 'NoSniff.'",
    "referrer-policy": "Controls how much of the page address is sent to other sites.",
    "permissions-policy": "Restricts browser features such as Camera, Microphone and Location.",
}

LEAKY_HEADERS = {"server", "x-powered-by"}

# A made-up origin no server should trust; .invalid domains can never be registered.
PROBE_ORIGIN = "https://cors-probe.invalid"

class BlockedRedirect(requests.RequestException):
    """A redirect pointed at a host that is not on the allowlist."""

def redirect_guard(extra_hosts):
    """Response hook for requests: stops a redirect before it is followed."""
    def check(response, **kwargs):
        target = requests.Session().get_redirect_target(response)
        if target:
            url = urljoin(response.url, target)
            if not host_allowed(url, extra_hosts):
                raise BlockedRedirect(f"redirect to {url} blocked: host not on the allowlist. "
                                      "Add it with --allow-host if you own it.")
    return {"response": check}

def probe_cors(url, timeout=5, extra_hosts=()):
    """Request the URL again with a foreign Origin; returns lowercased headers, or None if it failed."""
    try:
        r = requests.get(url, headers={"Origin": PROBE_ORIGIN}, timeout=timeout,
                         hooks=redirect_guard(extra_hosts))
    except requests.RequestException:
        return None
    return {name.lower(): value for name, value in r.headers.items()}

def get_data(url, timeout=5, extra_hosts=()):

    r = requests.get(url, timeout=timeout, hooks=redirect_guard(extra_hosts))
    return {
        "requested_url": url,
        "final_url": r.url,
        "status": r.status_code,
        "redirects": [{"status": h.status_code, "url": h.url} for h in r.history],
        "seconds": r.elapsed.total_seconds(),
        "headers": {name.lower(): value for name, value in r.headers.items()},
        # Read the raw headers: r.headers merges repeated Set-Cookie lines into one string.
        # Redirect responses are included because they can set cookies too.
        "cookies": [
            {"url": response.url, "raw": raw}
            for response in [*r.history, r]
            for raw in response.raw.headers.getlist("Set-Cookie")
        ],
        "cors_probe": probe_cors(r.url, timeout, extra_hosts),
    }

def finding(header, status, value, note):
    return {"header": header, "status": status, "value": value, "note": note}

def check_headers (headers, final_url):
    """Pure function; Headers dict in, list of findings out, No networking, No printing."""
    findings = []
    hsts = headers.get("strict-transport-security")
    if urlparse(final_url).scheme != "https":
        findings.append(finding("strict-transport-security", "skip", None,  "Browsers are not told to insist on https"))
    elif hsts:
        findings.append(finding("strict-transport-security", "ok", hsts, "Browsers are told to use HTTPS only."))
    else:
        findings.append(finding("strict-transport-security", "missing", None,
                                "Browsers are not told to insist on HTTPS."))

    for name, why in SECURITY_HEADERS.items():
        value = headers.get(name)
        if value is None:
            findings.append(finding(name, "missing", None, why))
        elif name == "x-content-type-options" and value.lower() != "nosniff":
            findings.append(finding(name, "warn", value, "Present, but the value should be 'nosniff'."))
        else:
            findings.append(finding(name, "ok", value, why))
    xfo = headers.get("x-frame-options")
    csp = headers.get("content-security-policy", "")
    if xfo or "frame-ancestors" in csp.lower():
        findings.append(finding("x-frame-options", "ok", xfo, "The page is protected against framing."))
    else:
        findings.append(finding("x-frame-options", "missing", None,
                                "No framing protection (X-Frame-Options or CSP frame-ancestors)."))

    for name in LEAKY_HEADERS:
        value = headers.get(name)
        if value:
            findings.append(finding(name, "warn", value, "Reveals server software; consider removing or hiding it."))
        else:
            findings.append(finding(name, "ok", None, "Not disclosed."))

    origin = headers.get("access-control-allow-origin")
    credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
    if origin is None:
        status, note = "ok", "No CORS header, so browsers stop other sites from reading this response."
    elif origin == "*" and credentials:
        status, note = "warn", "Wildcard with credentials is invalid; browsers block credentialed requests."
    elif origin == "*":
        status, note = "warn", "Any site can read this response; fine only for public data."
    elif origin.lower() == "null":
        status, note = "warn", "Trusts the 'null' origin, which sandboxed iframes on any site can send."
    elif credentials:
        status, note = "ok", "This origin can read responses with cookies; make sure you trust it."
    else:
        status, note = "ok", "Only this origin can read the response from another site."
    value = f"{origin} (credentials allowed)" if origin and credentials else origin
    findings.append(finding("access-control-allow-origin", status, value, note))

    return findings

def check_reflected_origin(probe_headers):
    """Pure function; headers from the Origin probe in, list of findings out."""
    header = "cors-origin-reflection"
    if probe_headers is None:
        return [finding(header, "skip", None, "The probe request failed, so reflection was not tested.")]

    origin = probe_headers.get("access-control-allow-origin")
    if origin != PROBE_ORIGIN:
        return [finding(header, "ok", None, "The made-up origin was not echoed back.")]

    if probe_headers.get("access-control-allow-credentials", "").lower() == "true":
        note = "Echoes any origin with credentials: other sites can read logged-in users' data."
    else:
        note = "Echoes any origin: any site can read this response (without cookies)."
    return [finding(header, "warn", origin, note)]

def parse_set_cookie(raw_string):
    """Pure function; one Set-Cookie string in, {name, value, attributes} out.

    Attribute names are lowercased; flags such as Secure map to an empty string.
    """
    pair, *parts = raw_string.split(";")
    name, _, value = pair.partition("=")
    attributes = {}
    for part in parts:
        key, _, attribute_value = part.partition("=")
        if key.strip():
            attributes[key.strip().lower()] = attribute_value.strip()
    return {"name": name.strip(), "value": value.strip(), "attributes": attributes}

def cookie_finding(name, status, value, note, severity=None):
    return {**finding(name, status, value, note), "severity": severity}

def check_cookies(cookies, final_url):
    """Pure function; list of {url, raw} and the final URL in, list of findings out, No networking, No printing."""
    findings = []
    https = urlparse(final_url).scheme == "https"
    for cookie in cookies:
        parsed = parse_set_cookie(cookie["raw"])
        name, attributes = parsed["name"], parsed["attributes"]
        secure = "secure" in attributes
        samesite = attributes.get("samesite")

        if secure:
            findings.append(cookie_finding(name, "ok", "Secure", "Only sent over HTTPS."))
        elif https:
            findings.append(cookie_finding(name, "warn", "Secure", "Can be sent over unencrypted HTTP.", "medium"))
        else:
            findings.append(cookie_finding(name, "skip", "Secure", "Not checked, the site is not on HTTPS."))

        if "httponly" in attributes:
            findings.append(cookie_finding(name, "ok", "HttpOnly", "Hidden from JavaScript."))
        else:
            findings.append(cookie_finding(name, "warn", "HttpOnly",
                                           "JavaScript can read it, so an XSS attack could steal it.", "medium"))

        if not samesite:
            findings.append(cookie_finding(name, "warn", "SameSite",
                                           "Not set, so cross-site behaviour depends on the browser's default.", "low"))
        elif samesite.lower() in ("strict", "lax"):
            findings.append(cookie_finding(name, "ok", f"SameSite={samesite}",
                                           "Limits cross-site sending (helps against CSRF)."))
        elif samesite.lower() == "none" and not secure:
            findings.append(cookie_finding(name, "warn", f"SameSite={samesite}",
                                           "Browsers reject SameSite=None without Secure.", "high"))
        elif samesite.lower() == "none":
            findings.append(cookie_finding(name, "warn", f"SameSite={samesite}",
                                           "Sent with cross-site requests.", "low"))
        else:
            findings.append(cookie_finding(name, "warn", f"SameSite={samesite}", "Unrecognised SameSite value.", "low"))

    return findings

def print_report(data):
    print(f"Requested : {data['requested_url']}")
    print(f"Final URL : {data['final_url']}")
    print(f"Status    : {data['status']}")
    print(f"Time      : {data['seconds']:.2f}s")
    print(f"Redirects : {len(data['redirects'])}")
    for step in data["redirects"]:
        print(f"  {step['status']} from {step['url']}")

def print_findings(findings):
    print("\nSecurity header checks:")
    for f in findings:
        value = f" = {f['value']}" if f["value"] else ""
        print(f"  [{f['status'].upper():7}] {f['header']}{value}")
        print(f"            {f['note']}")

def print_cookie_findings(findings):
    print("\nCookie checks:")
    if not findings:
        print("  No cookies set.")
    for f in findings:
        severity = f" ({f['severity']} severity)" if f["severity"] else ""
        print(f"  [{f['status'].upper():7}] {f['header']}: {f['value']}{severity}")
        print(f"            {f['note']}")

def host_allowed(url, extra_hosts):
    """Safety guard: only scan hosts on the allowlist."""
    try:
        # Read the host from the URL as requests will send it. urlparse alone disagrees
        # with requests on some inputs, such as backslashes, which would fool the check.
        host = urlparse(requests.Request("GET", url).prepare().url).hostname
    except (requests.RequestException, ValueError):
        return False
    return host is not None and host in (DEFAULT_ALLOWED_HOSTS | set(extra_hosts))


def build_report(data, findings):
    counts = {}
    for f in findings:
        counts[f["status"]] = counts.get(f["status"], 0) + 1
    return {
        "tool": "http-inspector",
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": data["requested_url"],
        "result": data,
        "findings": findings,
        "summary": counts,
    }


def exit_code_for(findings, fail_on):
    if fail_on == "none":
        return EXIT_OK
    bad = {"warn"} if fail_on == "warn" else {"warn", "missing"}
    return EXIT_FINDINGS if any(f["status"] in bad for f in findings) else EXIT_OK


def index_findings(findings):
    """Pure function; group findings by the check they came from, so two reports can be matched up."""
    index = {}
    for f in findings:
        if "severity" in f:  # cookie finding: header is the cookie name, value names the attribute
            key = ("cookie", f["header"], str(f["value"]).split("=")[0])
        else:
            key = ("header", f["header"], "")
        index.setdefault(key, []).append((f["status"], f["value"], f.get("severity")))
    # A list per key, because two cookies can share a name (different paths or redirect steps).
    return {key: sorted(results, key=str) for key, results in index.items()}


def compare_reports(old, new):
    """Pure function; two report dicts in, list of changes out."""
    changes = []
    for field in ("final_url", "status", "redirects"):
        before, after = old["result"].get(field), new["result"].get(field)
        if before != after:
            changes.append({"change": "changed", "item": field, "old": before, "new": after})

    old_index, new_index = index_findings(old["findings"]), index_findings(new["findings"])
    for key in sorted(old_index.keys() | new_index.keys()):
        before, after = old_index.get(key), new_index.get(key)
        if before == after:
            continue
        kind, name, attribute = key
        item = f"cookie {name} {attribute}" if kind == "cookie" else f"header {name}"
        change = "added" if before is None else "removed" if after is None else "changed"
        changes.append({"change": change, "item": item, "old": before, "new": after})
    return changes


def describe(side):
    """Text for one side of a change."""
    if not isinstance(side, list) or not side or not all(isinstance(entry, tuple) for entry in side):
        return str(side)
    texts = []
    for status, value, severity in side:
        text = status
        if value:
            text += f" ({value})"
        if severity:
            text += f" [{severity}]"
        texts.append(text)
    return ", ".join(texts)


def print_comparison(changes):
    if not changes:
        print("No changes.")
    for c in changes:
        print(f"[{c['change'].upper():7}] {c['item']}")
        if c["old"] is not None:
            print(f"            old: {describe(c['old'])}")
        if c["new"] is not None:
            print(f"            new: {describe(c['new'])}")


def run_compare(old_path, new_path):
    reports = []
    for path in (old_path, new_path):
        try:
            with open(path, encoding="utf-8") as fh:
                reports.append(json.load(fh))
        except (OSError, ValueError) as e:
            print(f"Could not read {path}: {e}", file=sys.stderr)
            return EXIT_ERROR
    try:
        changes = compare_reports(*reports)
    except (KeyError, TypeError, AttributeError):
        print("Error: both files must be reports written with --json.", file=sys.stderr)
        return EXIT_ERROR
    print_comparison(changes)
    return EXIT_FINDINGS if changes else EXIT_OK


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="Inspect the headers, cookies and redirects of one URL you own."
    )
    p.add_argument("url", nargs="?", help="http:// or https:// address to inspect")
    p.add_argument("--compare", nargs=2, metavar=("OLD", "NEW"),
                   help="show what changed between two --json reports; no scan is made")
    p.add_argument("--timeout", type=float, default=5.0, help="seconds to wait (default 5)")
    p.add_argument("--json", metavar="FILE", help="also write the full report to FILE as JSON")
    p.add_argument("--quiet", action="store_true", help="print only a one-line summary")
    p.add_argument("--fail-on", choices=["any", "warn", "none"], default="any",
                   help="exit 1 on any warn/missing (default), on warn only, or never")
    p.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                   help="add a host you own to the allowlist (repeatable)")
    args = p.parse_args(argv)
    if bool(args.url) == bool(args.compare):
        p.error("give either a URL to scan or --compare OLD NEW")
    return args


def main(argv=None):
    args = parse_args(argv)

    if args.compare:
        return run_compare(*args.compare)

    if urlparse(args.url).scheme not in ("http", "https"):
        print("Error: the URL must start with http:// or https://", file=sys.stderr)
        return EXIT_ERROR
    if not host_allowed(args.url, args.allow_host):
        print(f"Refusing to scan {urlparse(args.url).hostname!r}: not on the allowlist. "
              "Only scan systems you own; add yours with --allow-host.", file=sys.stderr)
        return EXIT_ERROR

    try:
        data = get_data(args.url, timeout=args.timeout, extra_hosts=args.allow_host)
    except requests.RequestException as e:
        print(f"Request failed: {type(e).__name__}: {e}", file=sys.stderr)
        return EXIT_ERROR

    header_findings = check_headers(data["headers"], data["final_url"])
    header_findings += check_reflected_origin(data.get("cors_probe"))
    cookie_findings = check_cookies(data.get("cookies", []), data["final_url"])
    findings = header_findings + cookie_findings
    report = build_report(data, findings)

    if args.json:
        try:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2, sort_keys=True, default=str)
        except OSError as e:
            print(f"Could not write {args.json}: {e}", file=sys.stderr)
            return EXIT_ERROR

    if args.quiet:
        print(f"{data['final_url']} -> {data['status']} | {report['summary']}")
    else:
        print_report(data)
        print_findings(header_findings)
        print_cookie_findings(cookie_findings)

    return exit_code_for(findings, args.fail_on)


if __name__ == "__main__":
    sys.exit(main())