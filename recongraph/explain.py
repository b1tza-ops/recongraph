"""Plain-English explanations of entities and links — "what is this and why does it matter".

Plain text first (for anyone, including clients); a technical line for those who want it.
Used by the desktop app's details panel; kept free of Qt so the report and CLI can use it too.
"""
from __future__ import annotations

import re

# ---------------------------------------------------------------- entity types
TYPES: dict[str, dict[str, str]] = {
    "Domain": {
        "what": "A name people type to reach a website or service, like example.com or mail.example.com.",
        "why": "Every domain and subdomain is a way in. Forgotten ones are often the least protected.",
        "tech": "A DNS name. Its records say where it points: A/AAAA (IP address), MX (mail), NS (who runs its DNS), "
                "CNAME (alias), TXT (verification and email-security policies).",
    },
    "IP": {
        "what": "The numeric internet address of a server — where a website or service actually runs.",
        "why": "Shows which machines are really exposed to the internet and who hosts them.",
        "tech": "An IPv4 or IPv6 address. Its ASN tells you whose network it is on; reverse DNS (PTR) may name it.",
    },
    "URL": {
        "what": "A specific web address on a site — a page, a file or an API endpoint.",
        "why": "Individual pages can expose things the home page doesn't: logins, admin areas, files, APIs.",
        "tech": "scheme://host/path. HTTP status codes say what the server answered (200 OK, 301/302 redirect, "
                "401/403 restricted, 404 not found, 5xx error).",
    },
    "Email": {
        "what": "An email address connected to the target.",
        "why": "Published addresses are what phishing and password-guessing attacks aim at.",
        "tech": "Found on web pages, in WHOIS/RDAP contacts, security.txt or code. Its domain's MX records say "
                "which provider handles it.",
    },
    "ASN": {
        "what": "A network run by one organisation — usually a cloud provider, hosting company or internet provider. "
                "It tells you whose network an IP address lives on.",
        "why": "It reveals who really hosts a server, even when the website doesn't say.",
        "tech": "An Autonomous System Number: the ID a network uses to announce its IP ranges to the rest of the "
                "internet (BGP).",
    },
    "Netblock": {
        "what": "A range of IP addresses that belong together, written like 203.0.113.0/24.",
        "why": "Other servers in the same range may belong to the same organisation.",
        "tech": "A CIDR block from the regional registry (RDAP); /24 is 256 addresses, /16 is 65,536.",
    },
    "Organization": {
        "what": "A company or organisation linked to something in the graph — an IP owner, a certificate holder, "
                "a domain registrant.",
        "why": "Connects technical assets back to who is responsible for them.",
        "tech": "Taken from RDAP/WHOIS, ASN registration or certificate subject fields.",
    },
    "Port": {
        "what": "A numbered 'door' on a server where a particular service listens — 443 for websites, 22 for "
                "remote login and so on.",
        "why": "Every open port is a service someone can try to talk to. Some should never be open to the internet.",
        "tech": "A TCP port that accepted connections, with the banner the service sent back if any.",
    },
    "Technology": {
        "what": "Software a website or server runs, such as a web server, a CMS or an analytics tool.",
        "why": "Known software versions can have known vulnerabilities.",
        "tech": "Fingerprinted from HTTP headers, page content, cookies or service banners.",
    },
    "Registrar": {
        "what": "The company the domain name was bought through.",
        "why": "Useful for spotting related domains and who to contact about abuse.",
        "tech": "The registrar of record from RDAP/WHOIS.",
    },
    "Location": {
        "what": "Roughly where a server is, based on its IP address.",
        "why": "Shows which country or region hosts the data. It's the server's location, not the company's.",
        "tech": "IP geolocation; usually right on country, often only approximate on city.",
    },
    "Certificate": {
        "what": "The site's TLS (HTTPS) certificate — the digital ID that makes the padlock appear in the browser.",
        "why": "Expired or wrong certificates break trust; the other names on a certificate reveal related sites.",
        "tech": "X.509 certificate: issuer, validity dates and Subject Alternative Names (SANs).",
    },
    "Repository": {
        "what": "A public code repository on GitHub.",
        "why": "Public code sometimes contains passwords or keys by mistake.",
        "tech": "Found by GitHub code search for the domain together with credential keywords.",
    },
    "Hash": {
        "what": "A file's fingerprint (hash): a short code that identifies one exact file.",
        "why": "If it matches known malware, any copy of that file anywhere is the same malware.",
        "tech": "MD5 (32 hex characters), SHA-1 (40) or SHA-256 (64). Lookups send only the hash, never the file.",
    },
    "CodeFile": {
        "what": "A file in public code on GitHub that mentions the target.",
        "why": "If it contains a working password or key, anyone on the internet can use it.",
        "tech": "Matched snippets are scanned for secret patterns; matches are masked before they're stored.",
    },
}

# ---------------------------------------------------------------- providers
# Well-known networks (ASN -> name, kind). kind: cloud | cdn | hosting | isp
ASN_PROVIDERS: dict[int, tuple[str, str]] = {
    13335: ("Cloudflare", "cdn"), 209242: ("Cloudflare", "cdn"),
    15169: ("Google", "cloud"), 396982: ("Google Cloud", "cloud"), 19527: ("Google", "cloud"),
    16509: ("Amazon Web Services (AWS)", "cloud"), 14618: ("Amazon Web Services (AWS)", "cloud"),
    8075: ("Microsoft (Azure)", "cloud"), 8068: ("Microsoft", "cloud"),
    54113: ("Fastly", "cdn"), 20940: ("Akamai", "cdn"), 16625: ("Akamai", "cdn"), 32787: ("Akamai", "cdn"),
    63949: ("Akamai (Linode)", "cloud"), 14061: ("DigitalOcean", "hosting"), 24940: ("Hetzner", "hosting"),
    16276: ("OVHcloud", "hosting"), 20473: ("Vultr", "hosting"), 51167: ("Contabo", "hosting"),
    31898: ("Oracle Cloud", "cloud"), 45102: ("Alibaba Cloud", "cloud"), 132203: ("Tencent Cloud", "cloud"),
    36459: ("GitHub", "hosting"), 2635: ("Automattic (WordPress.com)", "hosting"),
    26496: ("GoDaddy", "hosting"), 398101: ("GoDaddy", "hosting"), 46606: ("Bluehost (Newfold Digital)", "hosting"),
    47583: ("Hostinger", "hosting"), 60781: ("Leaseweb", "hosting"), 8560: ("IONOS", "hosting"),
    2856: ("BT", "isp"), 5089: ("Virgin Media", "isp"), 5607: ("Sky Broadband", "isp"), 12576: ("EE", "isp"),
}
KIND_TEXT = {
    "cloud": "a cloud provider, so the server is rented from them",
    "cdn": "a CDN/proxy network that sits in front of websites; the real server is usually hidden behind it",
    "hosting": "a hosting company, so the server is rented from them",
    "isp": "a home/business internet provider",
}
NS_PROVIDERS = [  # (substring of the name-server host, provider)
    ("cloudflare.com", "Cloudflare"), ("awsdns", "Amazon Route 53 (AWS)"), ("azure-dns", "Azure DNS (Microsoft)"),
    ("googledomains.com", "Google"), ("ns-cloud-", "Google Cloud DNS"), ("domaincontrol.com", "GoDaddy"),
    ("registrar-servers.com", "Namecheap"), ("dnsimple", "DNSimple"), ("nsone.net", "NS1"), ("ultradns", "UltraDNS"),
    ("akam.net", "Akamai"), ("digitalocean.com", "DigitalOcean"), ("hetzner", "Hetzner"), ("ovh.net", "OVHcloud"),
    ("wixdns.net", "Wix"), ("squarespacedns", "Squarespace"), ("vercel-dns.com", "Vercel"), ("nsone", "NS1"),
    ("netlify", "Netlify"), ("ui-dns", "IONOS"), ("123-reg", "123 Reg"), ("hostinger", "Hostinger"),
]
MX_PROVIDERS = [
    ("aspmx.l.google.com", "Google Workspace (Gmail)"), ("googlemail.com", "Google Workspace (Gmail)"),
    ("google.com", "Google Workspace (Gmail)"), ("mail.protection.outlook.com", "Microsoft 365 (Outlook)"),
    ("outlook.com", "Microsoft 365 (Outlook)"), ("mimecast", "Mimecast"), ("pphosted.com", "Proofpoint"),
    ("zoho", "Zoho Mail"), ("protonmail.ch", "Proton Mail"), ("mailgun.org", "Mailgun"), ("sendgrid.net", "SendGrid"),
    ("secureserver.net", "GoDaddy email"), ("messagingengine.com", "Fastmail"), ("ionos", "IONOS"),
    ("ovh.net", "OVHcloud"), ("yandex", "Yandex"), ("icloud.com", "iCloud Mail"), ("barracudanetworks", "Barracuda"),
]
PORTS: dict[int, str] = {
    21: "FTP — old, unencrypted file transfer", 22: "SSH — remote command-line login",
    23: "Telnet — very old, unencrypted remote login", 25: "SMTP — email delivery between mail servers",
    53: "DNS", 80: "HTTP — a website without encryption", 110: "POP3 — collecting email",
    143: "IMAP — reading email", 443: "HTTPS — an encrypted website", 445: "SMB — Windows file sharing",
    465: "SMTPS — sending email (encrypted)", 587: "SMTP submission — sending email",
    993: "IMAPS — reading email (encrypted)", 995: "POP3S — collecting email (encrypted)",
    1433: "Microsoft SQL Server database", 1521: "Oracle database", 2375: "Docker control API without encryption",
    3306: "MySQL/MariaDB database", 3389: "RDP — Windows Remote Desktop", 5432: "PostgreSQL database",
    5900: "VNC — remote screen control", 6379: "Redis database", 8080: "HTTP on an alternative port — often an "
    "admin page or test site", 8443: "HTTPS on an alternative port", 9200: "Elasticsearch database",
    11211: "Memcached", 27017: "MongoDB database",
}
RISKY_PORTS = {21, 23, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}
TECH = {
    "nginx": "a popular web server", "apache": "a popular web server", "iis": "Microsoft's web server",
    "cloudflare": "Cloudflare's proxy/CDN in front of the site", "litespeed": "a web server common on shared hosting",
    "wordpress": "the most common website CMS (content management system)", "php": "a server-side programming language",
    "openssh": "the standard SSH (remote login) server", "next.js": "a JavaScript web framework (React)",
    "react": "a JavaScript library for building web pages", "jquery": "an older JavaScript library",
    "shopify": "a hosted online-shop platform", "wix": "a hosted website builder", "squarespace": "a hosted website "
    "builder", "google analytics": "visitor tracking/analytics", "google tag manager": "a tool for adding tracking "
    "scripts", "vercel": "a hosting platform for web apps", "netlify": "a hosting platform for websites",
    "amazon cloudfront": "Amazon's CDN", "akamai": "a CDN", "drupal": "a website CMS", "joomla": "a website CMS",
    "laravel": "a PHP web framework", "django": "a Python web framework", "asp.net": "Microsoft's web framework",
    "bootstrap": "a CSS design framework", "tailwind css": "a CSS design framework", "stripe": "online payments",
    "recaptcha": "Google's bot-protection check", "hubspot": "marketing/CRM software", "gatsby": "a static-site "
    "generator", "webflow": "a hosted website builder", "github pages": "free static hosting from GitHub",
    "meta pixel": "Facebook/Meta visitor tracking", "hotjar": "visitor recording/heatmaps",
}
HTTP_STATUS = {
    200: "the page exists and loaded normally", 204: "the request worked but returned nothing",
    301: "it permanently redirects somewhere else", 302: "it temporarily redirects somewhere else",
    307: "it temporarily redirects somewhere else", 308: "it permanently redirects somewhere else",
    401: "it needs a login", 403: "access is forbidden — it exists but is blocked", 404: "it doesn't exist",
    405: "the address exists but not for this kind of request", 500: "the server hit an error",
    502: "a proxy couldn't reach the real server", 503: "the service is unavailable",
}


def asn_number(value: str) -> int | None:
    m = re.fullmatch(r"(?i)AS(\d+)", (value or "").strip())
    return int(m.group(1)) if m else None


def provider_for_asn(value: str) -> tuple[str, str] | None:
    n = asn_number(value)
    return ASN_PROVIDERS.get(n) if n is not None else None


def _match(host: str, table) -> str | None:
    host = (host or "").lower()
    return next((name for pat, name in table if pat in host), None)


def ns_provider(host: str) -> str | None:
    return _match(host, NS_PROVIDERS)


def mx_provider(host: str) -> str | None:
    return _match(host, MX_PROVIDERS)


def tech_text(name: str) -> str | None:
    low = (name or "").lower()
    return next((txt for key, txt in TECH.items() if low.startswith(key) or f" {key}" in f" {low}"), None)


# ---------------------------------------------------------------- links
def _links(nodes: dict, edges: list) -> tuple[dict, dict]:
    """id -> [(label, other_node)] for outgoing and incoming edges."""
    out, inc = {}, {}
    for e in edges:
        s, t = nodes.get(e.get("source")), nodes.get(e.get("target"))
        if s and t:
            out.setdefault(s["id"], []).append((e.get("label") or "", t))
            inc.setdefault(t["id"], []).append((e.get("label") or "", s))
    return out, inc


def _asn_of_ip(ip_id: str, out: dict) -> dict | None:
    return next((t for lbl, t in out.get(ip_id, []) if t["type"] == "ASN"), None)


def _join(items: list[str]) -> str:
    items = list(dict.fromkeys(items))
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


# ---------------------------------------------------------------- entity explanation
VERDICT_TEXT = {
    "malicious": "Threat feeds list {v} as malicious.",
    "suspicious": "Some threat feeds report {v} as suspicious, but not strongly.",
    "noted": "{v} shows up in threat data, but nothing says it's malicious.",
    "benign service": "{v} is a known, legitimate service — not an attacker.",
    "clean": "None of the threat feeds checked know {v} as malicious.",
}


def threat_facts(v: str, p: dict, etype: str = "") -> list[str]:
    """Plain-English summary of a threat-intel check. Malicious hits are already spelled out in the red flag."""
    verdict = p.get("ti_verdict")
    if not verdict:
        return []
    name = "this file" if etype == "Hash" else v
    text = VERDICT_TEXT.get(verdict, "").format(v=name)
    facts = [text[0].upper() + text[1:] if text else ""]
    if p.get("ti_family"):
        facts.append(f"Malware family: {p['ti_family']}.")
    for h in p.get("ti_hits") or []:
        if h.get("verdict") != "malicious" or not p.get("ti_malicious"):
            facts.append(f"{h.get('source')}: {h.get('detail')}.")
    if p.get("ti_checked"):
        facts.append("Checked: " + ", ".join(p["ti_checked"]) + ".")
    if p.get("ti_skipped"):
        facts.append("Not checked (no key in Settings): " + "; ".join(p["ti_skipped"]) + ".")
    if p.get("ti_errors"):
        facts.append("Couldn't reach: " + "; ".join(p["ti_errors"]) + ".")
    if verdict == "clean":
        facts.append("Clean only means no reports yet — new attacker infrastructure often isn't listed for days.")
    return facts


def explain_entity(node: dict, nodes: list[dict] | None = None, edges: list[dict] | None = None) -> dict:
    """node: {id, type, value, props}. nodes/edges: the surrounding graph (any size; only neighbours are used).
    Returns {"type_title", "what", "why", "tech", "facts": [plain sentences about THIS entity]}."""
    nodes = nodes or [node]
    index = {n["id"]: n for n in nodes}
    index.setdefault(node["id"], node)
    out, inc = _links(index, edges or [])
    t, v, p = node.get("type", ""), node.get("value", ""), node.get("props") or {}
    base = TYPES.get(t, {"what": f"A {t} found during the investigation.", "why": "", "tech": ""})
    facts: list[str] = []
    children = out.get(node["id"], [])
    parents = inc.get(node["id"], [])

    if t == "ASN":
        prov = provider_for_asn(v)
        if prov:
            facts.append(f"{v} is {prov[0]}'s network — {KIND_TEXT[prov[1]]}.")
        elif p.get("org"):
            facts.append(f"{v} is registered to {p['org']}.")
        ips = [n["value"] for lbl, n in parents if n["type"] == "IP"]
        if ips:
            facts.append(f"{_join(ips[:3])}{' and others' if len(ips) > 3 else ''} "
                         f"{'is' if len(ips) == 1 else 'are'} on this network.")

    elif t == "IP":
        asn = _asn_of_ip(node["id"], out)
        prov = provider_for_asn(asn["value"]) if asn else None
        if prov:
            facts.append(f"It is on {prov[0]}'s network ({asn['value']}) — {KIND_TEXT[prov[1]]}.")
        elif asn:
            facts.append(f"It is on network {asn['value']}.")
        names = [n["value"] for lbl, n in parents if n["type"] == "Domain" and lbl in ("A", "AAAA", "resolves to")]
        if names:
            facts.append(f"{_join(names[:3])} {'points' if len(names) == 1 else 'point'} here — "
                         f"this is where {'that site' if len(names) == 1 else 'those sites'} actually run{'s' if len(names) == 1 else ''}.")
        ports = sorted(int(n["props"].get("port") or n["value"].rsplit(":", 1)[-1]) for lbl, n in children
                       if n["type"] == "Port" and n["value"].rsplit(":", 1)[-1].isdigit())
        if ports:
            facts.append(f"Open ports: {', '.join(map(str, ports[:12]))}.")
        loc = next((n["value"] for lbl, n in children if n["type"] == "Location"), None)
        if loc:
            facts.append(f"The server appears to be in {loc}.")

    elif t == "Domain":
        role = p.get("role")
        if role == "mail server":
            prov = mx_provider(v)
            facts.append(f"This is a mail server — it receives email for the domain that points to it"
                         f"{f' (run by {prov})' if prov else ''}.")
        elif role == "name server":
            prov = ns_provider(v)
            facts.append(f"This is a name server — it answers the internet's DNS questions for the domains that use it"
                         f"{f' (run by {prov})' if prov else ''}.")
        if p.get("lookalike_of"):
            facts.append(f"It looks like {p['lookalike_of']} ({p.get('technique', 'a variant')}) but is a different, "
                         f"separately registered domain — the kind of name used for phishing."
                         + (" It can send and receive email." if p.get("mx") else ""))
        base_parent = next((n["value"] for lbl, n in parents if n["type"] == "Domain" and lbl.startswith("subdomain")), None)
        if base_parent:
            facts.append(f"It is a subdomain of {base_parent}.")
        ns = [n["value"] for lbl, n in children if lbl == "NS"]
        ns_provs = sorted({x for x in map(ns_provider, ns) if x})
        if ns_provs:
            facts.append(f"Its DNS is run by {_join(ns_provs)}.")
        mx = [n["value"] for lbl, n in children if lbl == "MX"]
        mx_provs = sorted({x for x in map(mx_provider, mx) if x})
        if mx_provs:
            facts.append(f"Its email is handled by {_join(mx_provs)}.")
        elif mx:
            facts.append(f"Its email goes to {_join(mx[:2])}.")
        ips = [n for lbl, n in children if n["type"] == "IP" and lbl in ("A", "AAAA")]
        hosts = []
        for ip in ips:
            asn = _asn_of_ip(ip["id"], out)
            prov = provider_for_asn(asn["value"]) if asn else None
            if prov:
                hosts.append(prov)
        if hosts:
            facts.append(f"The website is hosted on {_join([h[0] for h in hosts])}.")
            # e.g. DNS at Cloudflare but the site isn't behind Cloudflare's proxy -> real server exposed
            if "Cloudflare" in ns_provs and all(h[0] != "Cloudflare" for h in hosts):
                facts.append("Worth knowing: the DNS is on Cloudflare but the website's address isn't a Cloudflare "
                             "one, so visitors connect straight to the real server — it isn't protected by "
                             "Cloudflare's proxy, and its real IP address is public.")
            elif any(h[1] == "cdn" for h in hosts):
                facts.append("The address belongs to a CDN/proxy, so the real server is hidden behind it.")
        if p.get("email_grade"):
            facts.append({"good": "Email security (SPF/DMARC) is set up well.",
                          "weak": "Email security has a gap — see the flag details.",
                          "poor": "Email security is weak: others could send email pretending to be this domain."}
                         .get(p["email_grade"], ""))

    elif t == "Port":
        num = p.get("port") or (int(v.rsplit(":", 1)[-1]) if v.rsplit(":", 1)[-1].isdigit() else None)
        if num in PORTS:
            facts.append(f"Port {num} is usually {PORTS[num]}.")
        if num in RISKY_PORTS:
            facts.append("Services like this normally shouldn't be reachable from the whole internet.")
        if p.get("banner"):
            facts.append("The service answered with an identifying banner (see the technical detail).")

    elif t == "Technology":
        txt = tech_text(v)
        if txt:
            facts.append(f"{v} is {txt}.")
        if re.search(r"\d+\.\d+", v):
            facts.append("A version number is visible — that makes it easy to check for known vulnerabilities.")

    elif t == "URL":
        status = p.get("http_status") or p.get("status")
        if isinstance(status, int) and status in HTTP_STATUS:
            facts.append(f"The server answered {status}: {HTTP_STATUS[status]}.")
        if p.get("redirect"):
            facts.append(f"It redirects to {p['redirect']}.")
        if p.get("verification") == "unverified":
            facts.append(f"This came from an imported {str(p.get('external_source', 'tool')).upper()} report and "
                         f"hasn't been checked by ReconGraph.")
        if p.get("missing_security_headers"):
            facts.append(f"It is missing {len(p['missing_security_headers'])} recommended security header(s).")

    elif t == "Certificate":
        if p.get("issuer"):
            facts.append(f"Issued by {p['issuer']}.")
        if p.get("not_after"):
            facts.append(f"Valid until {p['not_after']}.")
        sans = p.get("sans") or []
        if len(sans) > 1:
            facts.append(f"It also covers {len(sans) - 1} other name(s) — those are often related sites.")

    elif t == "Email":
        how = {"lists": "published on the website", "security contact": "the published security contact",
               "registrant": "a domain registration contact"}
        lbl = next((lbl for lbl, n in parents), "")
        if lbl in how:
            facts.append(f"It is {how[lbl]}.")
        dom = v.split("@")[-1]
        facts.append(f"It belongs to the domain {dom}.")

    elif t == "Location":
        facts.append("This is where the server is, not necessarily where the organisation is based.")

    elif t == "CodeFile" and p.get("leak"):
        facts.append(f"It appears to contain {p['leak'].split(' in ')[0]}. If real, rotate (change) those credentials.")

    facts += threat_facts(v, p, t)
    from .engine import dismissed, flag_reasons, is_flagged
    flags = flag_reasons(p) if is_flagged(p) else []
    if dismissed(p):
        facts.insert(0, "You marked this as a false positive, so it's left out of flags, the report and the dashboard.")
    return {"type_title": t, "what": base["what"], "why": base["why"], "tech": base["tech"],
            "facts": [f for f in facts if f], "flags": flags}


# ---------------------------------------------------------------- link explanation
def explain_link(label: str, src: dict, tgt: dict) -> dict:
    """What a link between two entities means. Returns {"plain", "tech"}."""
    a, b = src.get("value", "?"), tgt.get("value", "?")
    lbl = (label or "").strip()
    fixed = {
        "A": (f"{a} points to the IPv4 address {b} — that's where it runs.", "DNS A record."),
        "AAAA": (f"{a} points to the IPv6 address {b} — that's where it runs.", "DNS AAAA record."),
        "MX": (f"{b} receives email for {a}.", "DNS MX (mail exchanger) record."),
        "NS": (f"{b} is a name server for {a}: it answers the internet's questions about {a}'s DNS records.",
               "DNS NS record — whoever controls these controls where the domain points."),
        "CNAME": (f"{a} is an alias of {b}: asking for {a} gives you whatever {b} points to.", "DNS CNAME record."),
        "CNAME →": (f"{a} is an alias of {b}.", "End of the CNAME chain."),
        "PTR": (f"The IP {a} names itself {b} (reverse DNS).", "DNS PTR record — set by whoever owns the IP."),
        "announced by": (f"{b} is the network that carries {a} on the internet — usually its hosting provider.",
                         "BGP origin AS for the IP's prefix."),
        "owned by": (f"{a} belongs to {b}.", "Registration data for the IP or network."),
        "located in": (f"The server at {a} appears to be in {b}.", "IP geolocation."),
        "registrar": (f"{a} was registered through {b}.", "Registrar of record (RDAP)."),
        "certificate": (f"{b} is the HTTPS certificate {a} presents.", "Live TLS certificate."),
        "same certificate": (f"{b} is covered by the same HTTPS certificate as {a} — probably related.",
                             "Subject Alternative Name on the same certificate."),
        "website": (f"{b} is the website for {a}.", ""),
        "open port": (f"{a} has port {b.rsplit(':', 1)[-1]} open — a service is listening there.", "TCP port open."),
        "runs": (f"{a} runs {b}.", "From a service banner or fingerprint."),
        "hosts malware URL": (f"{b} is a malware download link hosted on {a}.", "URLhaus report."),
        "served file": (f"Visiting {a} downloaded the file {b} — known malware.", "URLhaus payload record."),
        "distributed from": (f"The malware file {a} has been downloaded from {b}.", "URLhaus payload record."),
        "malware sample (ThreatFox)": (f"The malware file {b} was seen using {a}.", "ThreatFox IOC sample."),
        "talks to (ThreatFox)": (f"The malware {a} connects to {b} — probably its control server.",
                                 "ThreatFox IOC linked to this sample."),
        "uses": (f"{a} uses {b}.", "Fingerprinted from headers or page content."),
        "links to": (f"The page {a} links to {b}.", "Outbound link, script or image on the page."),
        "lists": (f"The page {a} shows the email address {b}.", ""),
        "hosts": (f"The IP {a} also hosts {b} — they share a server.", "Reverse IP lookup."),
        "hosted on": (f"{a} is served from {b}.", ""),
        "resolves to": (f"{a} resolves to {b}.", "DNS lookup."),
        "part of": (f"{a} is inside the IP range {b}.", "RDAP allocation."),
        "announces": (f"The network {a} announces the IP range {b}.", "BGP announcement (RIPEstat)."),
        "held by": (f"The network {a} is held by {b}.", ""),
        "SPF include": (f"{a} allows {b}'s servers to send email on its behalf.", "SPF include: mechanism."),
        "security contact": (f"{b} is the security contact published by {a}.", "security.txt Contact field."),
        "in repo": (f"The file {a} is in the GitHub repository {b}.", ""),
        "secret in code": (f"{b} mentions {a} and appears to contain a password or key.",
                           "Secret pattern matched in a GitHub code-search snippet (masked)."),
        "mentioned in code": (f"{b} is public code that mentions {a}.", "GitHub code search."),
        "redirects to": (f"{a} sends visitors on to {b}.", "HTTP redirect."),
    }
    if lbl in fixed:
        plain, tech = fixed[lbl]
    elif lbl.startswith("subdomain"):
        plain, tech = f"{b} is a subdomain of {a}.", f"Source: {lbl}."
    elif lbl.startswith("lookalike"):
        plain = f"{b} looks like {a} but is a different domain — possibly used for phishing."
        tech = f"Technique: {lbl[lbl.find('(') + 1:-1] if '(' in lbl else 'variant'}."
    elif lbl.startswith(("exposed", "found")):
        plain, tech = f"{b} on {a} is reachable and may expose something sensitive.", lbl
    elif lbl.startswith("observed in"):
        plain, tech = f"{b} was listed in an imported report for {a} (not checked by ReconGraph).", lbl
    elif "archived" in lbl:
        plain, tech = f"{b} was seen in the Internet Archive's history of {a}.", "Wayback Machine."
    elif "(OTX)" in lbl or "(urlscan)" in lbl or "(VT)" in lbl or "historic" in lbl:
        plain, tech = f"{a} and {b} were seen together in a threat-intelligence or scan history.", lbl
    else:
        plain, tech = f"{a} → {b}: {lbl or 'linked'}.", ""
    return {"plain": plain, "tech": tech}


SHARED = {"IP": "the same server (IP address)", "ASN": "the same network provider", "Netblock": "the same IP range",
          "Certificate": "the same HTTPS certificate", "Organization": "the same organisation",
          "Registrar": "the same registrar", "Email": "the same email address", "Technology": "the same technology",
          "Location": "the same location", "Domain": "the same domain"}


def explain_path(nodes: list[dict], edges: list[dict]) -> dict:
    """How two entities connect, step by step.

    nodes: the path's entities in order (first = start, last = end).
    edges: one per step, each {label, source, target} with source/target ids (links can point either way).
    Returns {"summary", "steps": [plain sentence per step]}.
    """
    by_id = {n.get("id"): n for n in nodes}
    steps = [explain_link(e.get("label", ""), by_id.get(e.get("source"), {}), by_id.get(e.get("target"), {}))["plain"]
             for e in edges]
    a, b = nodes[0].get("value", "?"), nodes[-1].get("value", "?")
    hops = len(edges)
    if hops == 0:
        return {"summary": f"{a} is the same entity.", "steps": []}
    if hops == 1:
        return {"summary": f"{a} and {b} are directly linked.", "steps": steps}
    if hops == 2:
        mid = nodes[1]
        # both ends point at the middle one -> it's what they share
        if edges[0].get("target") == mid.get("id") and edges[1].get("target") == mid.get("id"):
            what = SHARED.get(mid.get("type"), f"the same {mid.get('type', 'entity')}")
            return {"summary": f"{a} and {b} share {what}: {mid.get('value')}. That's what ties them together.",
                    "steps": steps}
        if edges[0].get("source") == mid.get("id") and edges[1].get("source") == mid.get("id"):
            return {"summary": f"{a} and {b} were both found from {mid.get('value')}.", "steps": steps}
    via = ", ".join(str(n.get("value")) for n in nodes[1:-1][:4]) + (" …" if hops > 5 else "")
    return {"summary": f"{a} connects to {b} in {hops} steps, via {via}.", "steps": steps}
