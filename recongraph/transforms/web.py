"""URL / website transforms: headers, technologies, linked domains, emails."""
from html.parser import HTMLParser
from urllib.parse import urljoin

from ..model import Entity, TransformResult, transform
from .common import EMAIL_RE, get, host_of, is_domain, normalise_url

_cache: dict[str, tuple[dict, str, str]] = {}

TECH_HEADERS = {
    "cf-ray": "Cloudflare", "x-vercel-id": "Vercel", "x-amz-cf-id": "Amazon CloudFront",
    "x-shopify-stage": "Shopify", "x-wix-request-id": "Wix", "x-github-request-id": "GitHub Pages",
    "x-drupal-cache": "Drupal", "x-nf-request-id": "Netlify", "x-akamai-transformed": "Akamai",
}
TECH_COOKIES = {"laravel_session": "Laravel", "phpsessid": "PHP", "asp.net_sessionid": "ASP.NET",
                "jsessionid": "Java", "wordpress_": "WordPress", "django": "Django"}
TECH_BODY = {
    "wp-content/": "WordPress", "cdn.shopify.com": "Shopify", "__next_data__": "Next.js",
    "/_next/static": "Next.js", "data-reactroot": "React", "ng-version=": "Angular",
    "data-v-": "Vue.js", "jquery": "jQuery", "googletagmanager.com": "Google Tag Manager",
    "google-analytics.com": "Google Analytics", "static.squarespace.com": "Squarespace",
    "joomla": "Joomla", "drupal-settings-json": "Drupal", "bootstrap.min.css": "Bootstrap",
    "tailwind": "Tailwind CSS", "recaptcha": "reCAPTCHA", "hotjar": "Hotjar",
    "connect.facebook.net": "Meta Pixel", "js.stripe.com": "Stripe", "gatsby": "Gatsby",
    "wix.com": "Wix", "webflow": "Webflow", "hubspot": "HubSpot",
}


def fetch(url: str) -> tuple[dict, str, str]:
    url = normalise_url(url)
    if url not in _cache:
        resp = get(url, allow_redirects=True)
        headers = {k.lower(): v for k, v in resp.headers.items()}
        _cache[url] = (headers, resp.text[:2_000_000], resp.url)
    return _cache[url]


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: list[str] = []
        self.meta: dict[str, str] = {}
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("a", "link") and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("script", "img", "iframe") and a.get("src"):
            self.links.append(a["src"])
        elif tag == "meta" and a.get("name") and a.get("content"):
            self.meta[a["name"].lower()] = a["content"]
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def detect_tech(headers: dict, body: str) -> dict[str, str]:
    """Returns {technology: evidence}."""
    found: dict[str, str] = {}
    for h in ("server", "x-powered-by", "x-generator"):
        if headers.get(h):
            found[headers[h]] = f"{h} header"
    for h, tech in TECH_HEADERS.items():
        if h in headers:
            found.setdefault(tech, f"{h} header")
    cookies = headers.get("set-cookie", "").lower()
    for c, tech in TECH_COOKIES.items():
        if c in cookies:
            found.setdefault(tech, f"{c} cookie")
    low = body.lower()
    for sig, tech in TECH_BODY.items():
        if sig in low:
            found.setdefault(tech, f"page contains '{sig}'")
    p = _LinkParser()
    p.feed(body)
    if p.meta.get("generator"):
        found.setdefault(p.meta["generator"], "meta generator")
    return found


@transform("To HTTP headers", "URL", "Stores status, final URL, title and security headers on the node")
def to_headers(e: Entity) -> TransformResult:
    r = TransformResult()
    headers, body, final = fetch(e.value)
    p = _LinkParser()
    p.feed(body)
    r.props.update(final_url=final, title=p.title.strip()[:200], headers=headers)
    sec = ["strict-transport-security", "content-security-policy", "x-frame-options",
           "x-content-type-options", "referrer-policy", "permissions-policy"]
    r.props["missing_security_headers"] = [h for h in sec if h not in headers]
    if host_of(final) != host_of(e.value):
        r.add("URL", final, "redirects to")
    return r


@transform("To technologies", "URL", "Fingerprint server, frameworks, CMS, analytics")
def to_tech(e: Entity) -> TransformResult:
    r = TransformResult()
    headers, body, _ = fetch(e.value)
    for tech, evidence in detect_tech(headers, body).items():
        r.add("Technology", tech, "uses", evidence=evidence)
    return r


def extract_domains(body: str, base_url: str, limit: int = 60) -> list[str]:
    p = _LinkParser()
    p.feed(body)
    own = host_of(base_url)
    out: list[str] = []
    for link in p.links:
        if link.startswith(("mailto:", "tel:", "javascript:", "#", "data:")):
            continue
        h = host_of(urljoin(base_url, link))
        if h and h != own and is_domain(h) and h not in out:
            out.append(h)
    return out[:limit]


@transform("To linked domains", "URL", "External domains referenced by links, scripts, images")
def to_links(e: Entity) -> TransformResult:
    r = TransformResult()
    _, body, final = fetch(e.value)
    for d in extract_domains(body, final):
        r.add("Domain", d, "links to")
    return r


def extract_emails(body: str) -> list[str]:
    bad_ext = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js")
    seen: list[str] = []
    for m in EMAIL_RE.findall(body):
        m = m.lower().rstrip(".")
        if not m.endswith(bad_ext) and m not in seen:
            seen.append(m)
    return seen


@transform("To emails on page", "URL", "Email addresses published on the page")
def to_emails(e: Entity) -> TransformResult:
    r = TransformResult()
    _, body, _ = fetch(e.value)
    for m in extract_emails(body):
        r.add("Email", m, "lists")
    return r


@transform("To domain", "URL", "The URL's host as a Domain entity")
def url_to_domain(e: Entity) -> TransformResult:
    r = TransformResult()
    r.add("Domain", host_of(e.value), "hosted on")
    return r


@transform("To domain", "Email", "The email's domain")
def email_to_domain(e: Entity) -> TransformResult:
    r = TransformResult()
    r.add("Domain", e.value.split("@")[-1].lower(), "domain")
    return r
