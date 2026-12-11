"""Network layer tests against a real local HTTP server (no internet needed)."""
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from recongraph.transforms import common
from recongraph.transforms.common import NetworkError, NotFound, get, get_json, post_json, redact

STATE = {"active": 0, "peak": 0, "hits": {}}
LOCK = threading.Lock()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        with LOCK:
            STATE["active"] += 1
            STATE["peak"] = max(STATE["peak"], STATE["active"])
            n = STATE["hits"][self.path] = STATE["hits"].get(self.path, 0) + 1
        try:
            if self.path.startswith("/slow"):
                time.sleep(0.2)
                return self._send(200, b'{"ok": 1}')
            if self.path.startswith("/ratelimited"):  # 429 once, then OK
                if n == 1:
                    return self._send(429, b"slow down", {"Retry-After": "1"})
                return self._send(200, b'{"ok": 2}')
            if self.path.startswith("/flaky"):  # 502 twice, then OK
                return self._send(502 if n <= 2 else 200, b'{"ok": 3}')
            if self.path.startswith("/html"):
                return self._send(200, b"<html>maintenance</html>")
            if self.path.startswith("/unauth"):
                return self._send(401, b"no")
            self._send(404, b"nope")
        finally:
            with LOCK:
                STATE["active"] -= 1

    def do_POST(self):  # echoes what it got, so post_json can be checked end to end
        import json
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if self.path.startswith("/unauth"):
            return self._send(401, b"no")
        self._send(200, json.dumps({"body": body, "auth": self.headers.get("Auth-Key", ""),
                                    "type": self.headers.get("Content-Type", "")}).encode())

    def _send(self, code, body, headers=None):
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_redact():
    u = redact("https://api.shodan.io/shodan/host/1.2.3.4?key=SECRET123&minify=true")
    assert "SECRET123" not in u and "key=***" in u and "minify=true" in u


def test_per_host_parallel_limit(server, monkeypatch):
    monkeypatch.setitem(common.HOST_PARALLEL, "127.0.0.1", 2)
    common._host_sem.pop("127.0.0.1", None)
    STATE["peak"] = 0
    threads = [threading.Thread(target=get, args=(f"{server}/slow{i}",)) for i in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert STATE["peak"] <= 2
    common._host_sem.pop("127.0.0.1", None)


def test_min_interval(server, monkeypatch):
    monkeypatch.setitem(common.HOST_INTERVAL, "127.0.0.1", 0.3)
    t0 = time.monotonic()
    for i in range(3):
        get(f"{server}/slow-i{i}")
    assert time.monotonic() - t0 >= 0.6  # 3 calls, 2 enforced gaps
    common._host_next.pop("127.0.0.1", None)


def test_retry_after_and_5xx_retry(server):
    t0 = time.monotonic()
    assert get_json(f"{server}/ratelimited") == {"ok": 2}
    assert time.monotonic() - t0 >= 0.9  # honoured Retry-After: 1
    assert get_json(f"{server}/flaky") == {"ok": 3}


def test_readable_errors(server, monkeypatch):
    with pytest.raises(NotFound):
        get(f"{server}/missing")
    with pytest.raises(NetworkError, match="check the API key"):
        get(f"{server}/unauth?key=SECRET")
    with pytest.raises(NetworkError, match="isn't JSON"):
        get_json(f"{server}/html")
    def dns_error(url, **kwargs):
        raise common.requests.ConnectionError(f"NameResolutionError for {url}")

    monkeypatch.setattr(common._session, "request", lambda method, url, **kw: dns_error(url, **kw))
    with pytest.raises(NetworkError, match="can't resolve") as ex:
        get("https://no-such-host.invalid/x?apikey=SECRET", retries=0, timeout=3)
    assert "SECRET" not in str(ex.value)


def test_no_secret_in_any_error(server):
    for path in ("/unauth?key=TOPSECRET", "/missing?token=TOPSECRET"):
        with pytest.raises(NetworkError) as ex:
            get(server + path)
        assert "TOPSECRET" not in str(ex.value)


def test_post_json_form_and_json_bodies(server):
    r = post_json(f"{server}/echo", data={"host": "evil.test"}, headers={"Auth-Key": "K"})
    assert r["body"] == "host=evil.test" and r["auth"] == "K" and "form" in r["type"]
    r = post_json(f"{server}/echo", json={"query": "search_ioc"})
    assert r["body"] == '{"query": "search_ioc"}' and "json" in r["type"]
    with pytest.raises(NetworkError, match="check the API key"):
        post_json(f"{server}/unauth")
