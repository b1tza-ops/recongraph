"""Shared HTTP layer: polite per-host rate limiting, retries, readable errors, secrets never in messages."""
from __future__ import annotations

import re
import threading
import time
from contextlib import contextmanager
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import requests
from requests.adapters import HTTPAdapter

from .. import __version__

TIMEOUT = 15
HEADERS = {"User-Agent": f"ReconGraph/{__version__} (OSINT tool)"}

_session = requests.Session()
_session.headers.update(HEADERS)
_adapter = HTTPAdapter(pool_connections=32, pool_maxsize=32)  # many worker threads share this session
_session.mount("https://", _adapter)
_session.mount("http://", _adapter)

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", re.I)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}")

# ---------------- per-host politeness ----------------
# max parallel requests per host, and minimum seconds between requests (free-tier limits)
HOST_PARALLEL = {"crt.sh": 1, "api.certspotter.com": 1, "ipwho.is": 2, "api.hackertarget.com": 1,
                 "urlscan.io": 2, "web.archive.org": 2, "www.virustotal.com": 1, "api.shodan.io": 1,
                 "api.securitytrails.com": 1, "api.github.com": 1, "otx.alienvault.com": 3, "stat.ripe.net": 4, "rdap.org": 4,
                 "urlhaus-api.abuse.ch": 2, "threatfox-api.abuse.ch": 2, "mb-api.abuse.ch": 2, "api.abuseipdb.com": 1,
                 "api.greynoise.io": 1}
HOST_INTERVAL = {"api.github.com": 6.5,  # code search: 10 requests/minute
                 "www.virustotal.com": 15.5, "api.shodan.io": 1.1, "api.hackertarget.com": 2.0,
                 "urlscan.io": 1.0, "api.securitytrails.com": 0.5, "ipwho.is": 0.25,
                 "api.greynoise.io": 2.0, "api.abuseipdb.com": 1.0}  # free tiers: GreyNoise ~50/day keyless
DEFAULT_PARALLEL = 4  # also applies to the target's own web server
MAX_RETRY_AFTER = 60

_host_lock = threading.Lock()
_host_sem: dict[str, threading.BoundedSemaphore] = {}
_host_next: dict[str, float] = {}


@contextmanager
def limited(host: str):
    """Use around any request to `host` so we never hammer one server."""
    host = (host or "").lower()
    with _host_lock:
        sem = _host_sem.setdefault(host, threading.BoundedSemaphore(HOST_PARALLEL.get(host, DEFAULT_PARALLEL)))
    with sem:
        gap = HOST_INTERVAL.get(host)
        if gap:
            with _host_lock:
                now = time.monotonic()
                start = max(now, _host_next.get(host, 0.0))
                _host_next[host] = start + gap
            if start > now:
                time.sleep(start - now)
        yield


# ---------------- errors ----------------
SECRET_PARAMS = {"key", "apikey", "api_key", "token", "access_token", "secret", "password", "auth"}


def redact(url: str) -> str:
    """Strips secrets from a URL before it can appear in a log or error."""
    try:
        p = urlparse(url)
        q = [(k, "***" if k.lower() in SECRET_PARAMS else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
        return urlunparse(p._replace(query=urlencode(q, safe="*")))
    except ValueError:
        return re.sub(r"(?i)((?:api_?)?key|token|secret)=[^&\s]+", r"\1=***", url)


class NetworkError(RuntimeError):
    pass


class NotFound(NetworkError):
    pass


STATUS_HINTS = {401: "unauthorised — check the API key in Settings", 403: "forbidden (blocked or key lacks access)",
                429: "rate limited by the service — try again later or add an API key",
                500: "server error at the service", 502: "service temporarily unavailable (bad gateway)",
                503: "service temporarily unavailable", 504: "service timed out"}


def _friendly(ex: Exception, url: str) -> NetworkError:
    host = urlparse(url).hostname or url
    if isinstance(ex, requests.Timeout):
        return NetworkError(f"{host} timed out")
    if isinstance(ex, requests.exceptions.SSLError):
        return NetworkError(f"TLS error talking to {host}")
    if isinstance(ex, requests.ConnectionError):
        msg = str(ex)
        if "Name or service not known" in msg or "getaddrinfo" in msg or "NameResolution" in msg:
            return NetworkError(f"can't resolve {host} (DNS / offline?)")
        if "refused" in msg.lower():
            return NetworkError(f"{host} refused the connection")
        return NetworkError(f"can't reach {host} (network error)")
    return NetworkError(f"{host}: {type(ex).__name__}")


def _retry_after(resp: requests.Response, attempt: int) -> float:
    ra = resp.headers.get("Retry-After", "")
    if ra.isdigit():
        return min(float(ra), MAX_RETRY_AFTER)
    return 1.5 * (attempt + 1) * (3 if resp.status_code == 429 else 1)


# ---------------- requests ----------------

def get(url: str, retries: int = 2, **kw) -> requests.Response:
    return _request("GET", url, retries, **kw)


def post_json(url: str, retries: int = 2, **kw):
    """POST (form data or json=...) with the same limits, retries and readable errors as get()."""
    r = _request("POST", url, retries, **kw)
    try:
        return r.json()
    except ValueError:
        raise NetworkError(f"{urlparse(url).hostname} returned something that isn't JSON "
                           f"(maybe a block page or maintenance)") from None


def _request(method: str, url: str, retries: int = 2, **kw) -> requests.Response:
    """GET with per-host limits, retries on 5xx/429/timeouts (honours Retry-After).
    404 raises NotFound; other failures raise NetworkError with a readable, secret-free message."""
    kw.setdefault("timeout", TIMEOUT)
    host = urlparse(url).hostname or ""
    last: Exception | None = None
    for attempt in range(retries + 1):
        wait = 1.5 * (attempt + 1)
        try:
            with limited(host):
                r = _session.request(method, url, **kw)
        except requests.RequestException as ex:
            last = _friendly(ex, url)
        else:
            if r.status_code == 404:
                raise NotFound(f"not found (404) at {host}")
            if r.status_code < 400:
                return r
            last = NetworkError(f"{host}: HTTP {r.status_code} — "
                                f"{STATUS_HINTS.get(r.status_code, r.reason or 'error')}")
            if r.status_code != 429 and r.status_code < 500:
                raise last  # 4xx other than 429 won't fix itself
            wait = _retry_after(r, attempt)
        if attempt < retries:
            time.sleep(wait)
    raise last or NetworkError(f"request to {host} failed")


def get_json(url: str, **kw):
    r = get(url, **kw)
    try:
        return r.json()
    except ValueError:
        host = urlparse(url).hostname
        raise NetworkError(f"{host} returned something that isn't JSON "
                           f"(maybe a block page or maintenance)") from None


def is_domain(s: str) -> bool:
    return bool(DOMAIN_RE.match(s or ""))


def host_of(url: str) -> str:
    if "://" not in url:
        url = "https://" + url
    return (urlparse(url).hostname or "").lower()


def normalise_url(value: str) -> str:
    return value if "://" in value else "https://" + value
