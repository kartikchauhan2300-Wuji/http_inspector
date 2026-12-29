"""Tests that feed fake headers and cookies to the inspector. Nothing here leaves this computer."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import inspector

HTTPS = "https://example.test/"
HTTP = "http://example.test/"

GOOD_HEADERS = {
    "strict-transport-security": "max-age=31536000",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=()",
}


def statuses(findings):
    return {f["header"]: f["status"] for f in findings}


# ---- headers ----

def test_good_headers_are_all_ok():
    assert set(statuses(inspector.check_headers(GOOD_HEADERS, HTTPS)).values()) == {"ok"}


def test_empty_headers_are_reported_missing():
    result = statuses(inspector.check_headers({}, HTTPS))
    for name in ["strict-transport-security", "x-frame-options", *inspector.SECURITY_HEADERS]:
        assert result[name] == "missing"


def test_hsts_is_skipped_on_http():
    assert statuses(inspector.check_headers({}, HTTP))["strict-transport-security"] == "skip"


def test_wrong_nosniff_value_warns():
    result = statuses(inspector.check_headers({"x-content-type-options": "sniff"}, HTTPS))
    assert result["x-content-type-options"] == "warn"


@pytest.mark.parametrize("name", ["server", "x-powered-by"])
def test_leaky_headers_warn(name):
    assert statuses(inspector.check_headers({name: "nginx/1.0"}, HTTPS))[name] == "warn"


@pytest.mark.parametrize("origin, expected", [
    (None, "ok"),
    ("*", "warn"),
    ("null", "warn"),
    ("https://trusted.test", "ok"),
])
def test_cors_header(origin, expected):
    headers = {} if origin is None else {"access-control-allow-origin": origin}
    assert statuses(inspector.check_headers(headers, HTTPS))["access-control-allow-origin"] == expected


@pytest.mark.parametrize("headers, expected", [
    (None, "skip"),
    ({}, "ok"),
    ({"access-control-allow-origin": "*"}, "ok"),
    ({"access-control-allow-origin": inspector.PROBE_ORIGIN}, "warn"),
])
def test_reflected_origin(headers, expected):
    assert inspector.check_reflected_origin(headers)[0]["status"] == expected


# ---- cookies ----

def test_parse_set_cookie():
    parsed = inspector.parse_set_cookie(
        "id=a=b; Expires=Wed, 21 Oct 2027 07:28:00 GMT; SECURE; SameSite=Lax;")
    assert parsed == {
        "name": "id",
        "value": "a=b",
        "attributes": {"expires": "Wed, 21 Oct 2027 07:28:00 GMT", "secure": "", "samesite": "Lax"},
    }


def cookie_results(raw, url=HTTPS):
    """{attribute: (status, severity)} for one fake cookie."""
    findings = inspector.check_cookies([{"url": url, "raw": raw}], url)
    return {f["value"].split("=")[0]: (f["status"], f["severity"]) for f in findings}


def test_safe_cookie_is_all_ok():
    results = cookie_results("s=1; Secure; HttpOnly; SameSite=Strict")
    assert set(results.values()) == {("ok", None)}


def test_bare_cookie():
    assert cookie_results("s=1") == {
        "Secure": ("warn", "medium"),
        "HttpOnly": ("warn", "medium"),
        "SameSite": ("warn", "low"),
    }


def test_missing_secure_is_skipped_on_http():
    assert cookie_results("s=1", HTTP)["Secure"] == ("skip", None)


def test_samesite_none_without_secure_is_high():
    assert cookie_results("s=1; SameSite=None")["SameSite"] == ("warn", "high")


class FakeResponse:
    """Just enough of requests.Response for get_data, with repeated Set-Cookie headers."""

    def __init__(self, url, cookies, history=()):
        self.url = url
        self.status_code = 200
        self.history = list(history)
        self.headers = {}
        self.elapsed = type("Elapsed", (), {"total_seconds": lambda self: 0.1})()
        headers = type("RawHeaders", (), {"getlist": lambda self, name: cookies})()
        self.raw = type("Raw", (), {"headers": headers})()


def test_get_data_keeps_cookies_separate_and_includes_redirects(monkeypatch):
    hop = FakeResponse(HTTPS + "login", ["hop=1"])
    final = FakeResponse(HTTPS, ["a=1", "b=2"], history=[hop])
    monkeypatch.setattr(inspector.requests, "get", lambda *args, **kwargs: final)

    data = inspector.get_data(HTTPS + "login")

    assert [c["raw"] for c in data["cookies"]] == ["hop=1", "a=1", "b=2"]


# ---- compare ----

def fake_report(headers, cookies=(), status=200):
    data = {"requested_url": HTTPS, "final_url": HTTPS, "status": status, "redirects": [], "headers": headers}
    findings = inspector.check_headers(headers, HTTPS)
    findings += inspector.check_cookies([{"url": HTTPS, "raw": raw} for raw in cookies], HTTPS)
    return inspector.build_report(data, findings)


def test_identical_reports_have_no_changes():
    report = fake_report(GOOD_HEADERS, ["s=1; Secure"])
    assert inspector.compare_reports(report, report) == []


def test_compare_finds_header_cookie_and_status_changes():
    old = fake_report(GOOD_HEADERS, ["s=1; Secure; HttpOnly; SameSite=Lax"])
    headers = {k: v for k, v in GOOD_HEADERS.items() if k != "referrer-policy"}
    new = fake_report(headers, ["s=2; Secure; SameSite=Lax", "t=1"], status=500)

    changes = {c["item"]: c["change"] for c in inspector.compare_reports(old, new)}

    assert changes == {
        "status": "changed",
        "header referrer-policy": "changed",
        "cookie s HttpOnly": "changed",
        "cookie t HttpOnly": "added",
        "cookie t SameSite": "added",
        "cookie t Secure": "added",
    }


def write(path, report):
    path.write_text(json.dumps(report), encoding="utf-8")
    return str(path)


def test_compare_option_reads_two_files(tmp_path, capsys):
    old = write(tmp_path / "old.json", fake_report(GOOD_HEADERS, ["s=1"]))
    new = write(tmp_path / "new.json", fake_report(GOOD_HEADERS))

    assert inspector.main(["--compare", old, new]) == inspector.EXIT_FINDINGS
    assert "[REMOVED] cookie s Secure" in capsys.readouterr().out

    assert inspector.main(["--compare", old, old]) == inspector.EXIT_OK
    assert "No changes." in capsys.readouterr().out


@pytest.mark.parametrize("content", ["not json", "[]", "{}"])
def test_compare_rejects_bad_files(tmp_path, content):
    bad = tmp_path / "bad.json"
    bad.write_text(content, encoding="utf-8")
    assert inspector.main(["--compare", str(bad), str(bad)]) == inspector.EXIT_ERROR


# ---- main ----

def test_main_reports_reflection_and_cookie_sections(monkeypatch, tmp_path, capsys):
    url = "http://localhost/"
    data = {
        "requested_url": url, "final_url": url, "status": 200, "redirects": [], "seconds": 0.1,
        "headers": {},
        "cookies": [{"url": url, "raw": "s=1; SameSite=None"}],
        "cors_probe": {"access-control-allow-origin": inspector.PROBE_ORIGIN},
    }
    monkeypatch.setattr(inspector, "get_data", lambda *args, **kwargs: data)
    report_path = tmp_path / "report.json"

    assert inspector.main([url, "--json", str(report_path)]) == inspector.EXIT_FINDINGS

    header_section, cookie_section = capsys.readouterr().out.split("Cookie checks:")
    assert "[WARN   ] cors-origin-reflection" in header_section
    assert "s: SameSite=None (high severity)" in cookie_section
    assert "s: " not in header_section
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    assert "cors-origin-reflection" in [f["header"] for f in saved["findings"]]


# ---- redirects and the allowlist ----

@pytest.fixture
def server(monkeypatch):
    """A local server that redirects /go?<url> to that URL and records every path asked for."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            path, _, target = self.path.partition("?")
            self.send_response(302 if path == "/go" else 200)
            if path == "/go":
                self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    # Only 127.0.0.1 is allowed, so "localhost" stands in for somebody else's host.
    monkeypatch.setattr(inspector, "DEFAULT_ALLOWED_HOSTS", {"127.0.0.1"})
    yield httpd.server_port, seen
    httpd.shutdown()
    httpd.server_close()


def test_redirect_to_unlisted_host_is_not_followed(server, capsys):
    port, seen = server
    url = f"http://127.0.0.1:{port}/go?http://localhost:{port}/secret"

    assert inspector.main([url]) == inspector.EXIT_ERROR
    assert "/secret" not in seen
    assert "blocked" in capsys.readouterr().err


@pytest.mark.parametrize("extra, target", [
    ((), "/next"),
    (("localhost",), "http://localhost:{port}/next"),
])
def test_allowed_redirects_are_followed(server, extra, target):
    port, seen = server
    data = inspector.get_data(f"http://127.0.0.1:{port}/go?" + target.format(port=port), extra_hosts=extra)

    assert data["final_url"].endswith("/next")
    assert len(data["redirects"]) == 1


def test_backslash_cannot_disguise_the_host():
    assert not inspector.host_allowed("http://unlisted.test\\@127.0.0.1/", [])
