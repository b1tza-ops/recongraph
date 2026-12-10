"""Lookalike / typosquat domain detection (dnstwist-style). Only queries DNS for the *variants*,
never touches the target itself."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import dns.exception
import dns.resolver

from ..model import Entity, TransformResult, transform

MULTI_TLDS = {"co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "com.au", "net.au", "org.au",
              "co.nz", "co.za", "com.br", "com.mx", "co.jp", "co.in", "com.tr", "com.ro", "co.il", "com.sg"}
ALT_TLDS = ["com", "net", "org", "co", "io", "info", "biz", "co.uk", "uk", "eu", "app", "online", "site",
            "shop", "store", "xyz", "top", "live", "ro", "de"]
KEYBOARD = {
    "q": "12wa", "w": "23qase", "e": "34wsdr", "r": "45edft", "t": "56rfgy", "y": "67tghu", "u": "78yhji",
    "i": "89ujko", "o": "90iklp", "p": "0ol", "a": "qwsz", "s": "weadzx", "d": "erfcxs", "f": "rtgvcd",
    "g": "tyhbvf", "h": "yujnbg", "j": "uikmnh", "k": "iolmj", "l": "opk", "z": "asx", "x": "zsdc",
    "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
    "1": "2q", "2": "13wq", "3": "24ew", "4": "35re", "5": "46tr", "6": "57yt", "7": "68uy", "8": "79iu",
    "9": "80oi", "0": "9po",
}
# ASCII-only visual confusables (what actually gets registered for phishing)
HOMOGLYPHS = {"o": ["0"], "0": ["o"], "l": ["1", "i"], "i": ["l", "1"], "1": ["l", "i"], "m": ["rn"],
              "w": ["vv"], "d": ["cl"], "s": ["5"], "e": ["3"], "a": ["4"], "b": ["6"], "g": ["9", "q"],
              "q": ["g"], "u": ["v"], "v": ["u"], "n": ["m", "r"], "rn": ["m"], "vv": ["w"], "cl": ["d"]}
AFFIXES = ["login", "secure", "account", "support", "help", "verify", "my", "online", "portal", "mail", "pay"]
VALID = set("abcdefghijklmnopqrstuvwxyz0123456789-")


def split_domain(domain: str) -> tuple[str, str]:
    """('mail.example.co.uk') -> ('example', 'co.uk') — subdomains are dropped."""
    parts = domain.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_TLDS:
        return parts[-3], ".".join(parts[-2:])
    if len(parts) >= 2:
        return parts[-2], parts[-1]
    return parts[0], ""


def _ok(label: str) -> bool:
    return 1 <= len(label) <= 63 and set(label) <= VALID and not label.startswith("-") and not label.endswith("-")


def variants(domain: str) -> dict[str, str]:
    """Returns {variant_domain: technique}."""
    name, tld = split_domain(domain)
    out: dict[str, str] = {}

    def add(label: str, kind: str, t: str = tld):
        d = f"{label}.{t}"
        if _ok(label) and d != f"{name}.{tld}" and d not in out:
            out[d] = kind

    n = len(name)
    for i in range(n):
        add(name[:i] + name[i + 1:], "omission")                              # exmple
        add(name[:i] + name[i] + name[i:], "repetition")                      # exxample
        if i < n - 1 and name[i] != name[i + 1]:
            add(name[:i] + name[i + 1] + name[i] + name[i + 2:], "transposition")  # exmaple
        for k in KEYBOARD.get(name[i], ""):
            add(name[:i] + k + name[i + 1:], "replacement")                   # exanple
            add(name[:i] + k + name[i:], "insertion")                          # exaqmple
        if 0 < i < n:
            add(name[:i] + "-" + name[i:], "hyphenation")                     # exa-mple
        for b in range(8):                                                    # bit flips
            c = chr(ord(name[i]) ^ (1 << b))
            if c in VALID and c != "-":
                add(name[:i] + c + name[i + 1:], "bitsquatting")
    for src, dsts in HOMOGLYPHS.items():
        start = name.find(src)
        while start != -1:
            for d in dsts:
                add(name[:start] + d + name[start + len(src):], "homoglyph")   # examp1e, rnicrosoft
            start = name.find(src, start + 1)
    vowels = "aeiou"
    for i, ch in enumerate(name):
        if ch in vowels:
            for v in vowels:
                if v != ch:
                    add(name[:i] + v + name[i + 1:], "vowel-swap")
    for a in AFFIXES:
        add(f"{name}-{a}", "affix")
        add(f"{a}-{name}", "affix")
        add(f"{name}{a}", "affix")
    if not name.startswith("www"):
        add("www" + name, "www-join")
    for t in ALT_TLDS:
        if t != tld:
            add(name, "tld-swap", t)
    if tld and "." not in tld:
        add(name + tld, "tld-join", "com")                                    # examplecom.com
    return out


_res = dns.resolver.Resolver()
_res.lifetime = 4
_res.timeout = 2


def lookup(domain: str) -> dict | None:
    """Registered? Returns {ips, mx, ns} or None if nothing resolves."""
    info: dict = {}
    for rtype, key in (("A", "ips"), ("MX", "mx"), ("NS", "ns")):
        try:
            ans = _res.resolve(domain, rtype)
            info[key] = sorted({a.to_text().rstrip(".").split()[-1] for a in ans})
        except dns.resolver.NXDOMAIN:
            return None
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            continue
        except dns.exception.DNSException:
            continue
    return info or None


@transform("To lookalike domains", "Domain",
           "Typo/homoglyph/TLD variants that are registered — possible phishing or brand abuse (DNS only)")
def lookalikes(e: Entity, max_variants: int = 1500) -> TransformResult:
    r = TransformResult()
    cands = variants(e.value)
    items = list(cands.items())[:max_variants]
    with ThreadPoolExecutor(max_workers=40) as pool:
        results = list(pool.map(lambda kv: (kv[0], kv[1], lookup(kv[0])), items))
    registered = [(d, kind, info) for d, kind, info in results if info]
    r.props["lookalikes_checked"] = len(items)
    r.props["lookalikes_registered"] = len(registered)
    order = {"homoglyph": 0, "omission": 1, "transposition": 1, "replacement": 2, "affix": 2}
    for d, kind, info in sorted(registered, key=lambda x: (not x[2].get("mx"), order.get(x[1], 3), x[0])):
        props = {"lookalike_of": e.value, "technique": kind, "ips": info.get("ips"), "mx": info.get("mx")}
        if info.get("mx"):
            props["phishing_risk"] = f"lookalike of {e.value} ({kind}) that can send/receive email"
        r.add("Domain", d, f"lookalike ({kind})", **props)
    return r
