"""Leaked secrets on GitHub: public code that mentions the target domain next to credential keywords.
Needs a GitHub token (any classic or fine-grained token with public read access — no scopes needed).
Matched secrets are masked before they're stored, so the graph/report never holds a usable credential."""
from __future__ import annotations

import re

from .. import config
from ..model import Entity, TransformResult, transform
from .common import NetworkError, get_json

# keywords searched together with the domain (GitHub allows ~10 code searches/minute)
QUERIES = ["password", "api_key OR apikey OR api-key", "secret OR token", "filename:.env",
           "smtp OR mail_password", "jdbc OR mysql OR postgres OR mongodb", "BEGIN RSA PRIVATE KEY"]

SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "high"),
    ("AWS secret key", re.compile(r"(?i)aws.{0,20}secret.{0,20}['\"=: ]\s*([A-Za-z0-9/+=]{40})"), "high"),
    ("Private key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY"), "high"),
    ("GitHub token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{50,}"), "high"),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), "high"),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "medium"),
    ("Stripe live key", re.compile(r"\b(sk|rk)_live_[0-9a-zA-Z]{20,}"), "high"),
    ("SendGrid key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"), "high"),
    ("Connection string with password", re.compile(r"\b[a-z+]{3,12}://[^\s:/@'\"]{1,64}:[^\s@'\"]{3,64}@[^\s'\"]+"), "high"),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "medium"),
    # matches PASSWORD=, DB_PASSWORD=, mail_pass:, "apiKey": ... (prefixed names are what .env files use)
    ("Password assignment", re.compile(
        r"(?i)[\w-]*(pass(word)?|passwd|pwd|secret|api_?key|token)[\w-]*['\"]?\s*[:=]\s*['\"]?(?P<val>[^\s'\"<>{}$,()]{6,})"),
     "medium"),
]
PLACEHOLDERS = re.compile(r"(?i)^(x+|\*+|changeme|password|secret|example|your[_-]?\w*|<[^>]+>|\$\{?\w+\}?|"
                          r"null|none|true|false|test|dummy|placeholder|redacted|xxx+)$")


REFERENCE = re.compile(r"^([A-Za-z_]\w*(\.[A-Za-z_]\w*)+|[A-Z][A-Z0-9_]{2,}|(process\.)?env\b.*)$")


def is_reference(value: str) -> bool:
    """settings.DB_PASSWORD, DB_PASSWORD, process.env.X — code pointing at a secret, not the secret itself."""
    return bool(REFERENCE.match(value or ""))


def mask(s: str) -> str:
    s = s.strip()
    if len(s) <= 8:
        return s[:1] + "•" * (len(s) - 1)
    return s[:4] + "•" * min(len(s) - 6, 24) + s[-2:]


def find_secrets(text: str) -> tuple[list[dict], str]:
    """Returns ([{type, severity, masked}], text with every match masked)."""
    found, masked_text = [], text
    for name, rx, sev in SECRET_PATTERNS:
        for m in rx.finditer(text):
            value = m.group("val") if "val" in rx.groupindex else m.group(0)
            if name == "Password assignment" and (PLACEHOLDERS.match(value or "") or is_reference(value)
                                                  or text[m.end():m.end() + 1] == "("):
                continue
            if any(f["raw"] == value for f in found):
                continue
            found.append({"type": name, "severity": sev, "masked": mask(value), "raw": value})
    for f in found:
        masked_text = masked_text.replace(f.pop("raw"), f["masked"])
    return found, masked_text


def _search(q: str) -> dict:
    return get_json("https://api.github.com/search/code", params={"q": q, "per_page": 30}, timeout=30,
                    headers={"Authorization": f"Bearer {config.key('github')}",
                             "Accept": "application/vnd.github.text-match+json",
                             "X-GitHub-Api-Version": "2022-11-28"})


def collect(domain: str, search=_search) -> dict[str, dict]:
    """Runs the keyword searches; returns {file_key: {...}} merged across queries."""
    files: dict[str, dict] = {}
    for kw in QUERIES:
        try:
            data = search(f'"{domain}" {kw}')
        except NetworkError as ex:
            if "HTTP 422" in str(ex):  # GitHub rejects some query shapes; skip that keyword
                continue
            raise
        for item in data.get("items", []):
            repo = item.get("repository", {}).get("full_name", "")
            key = f"{repo}/{item.get('path', '')}"
            f = files.setdefault(key, {"repo": repo, "path": item.get("path"), "url": item.get("html_url"),
                                       "queries": [], "fragments": []})
            f["queries"].append(kw)
            for tm in item.get("text_matches", []):
                frag = tm.get("fragment", "")
                if frag and frag not in f["fragments"]:
                    f["fragments"].append(frag)
    return files


@transform("GitHub: leaked secrets", "Domain",
           "Public code on GitHub mentioning the domain with passwords, keys, tokens, .env files (secrets masked)",
           "github")
def github_leaks(e: Entity, search=_search) -> TransformResult:
    r = TransformResult()
    files = collect(e.value, search)
    leaks = 0
    for key, f in sorted(files.items()):
        secrets, snippets = [], []
        for frag in f["fragments"]:
            s, masked = find_secrets(frag)
            secrets += [x for x in s if x not in secrets]
            snippets.append(masked[:400])
        props = {"repo": f["repo"], "path": f["path"], "url": f["url"], "matched_queries": f["queries"],
                 "snippets": snippets[:3]}
        if secrets:
            leaks += 1
            props["secrets"] = secrets
            worst = "high" if any(s["severity"] == "high" for s in secrets) else "medium"
            props["leak"] = (f"{len(secrets)} possible secret(s) ({', '.join(sorted({s['type'] for s in secrets}))}) "
                             f"in {f['repo']}/{f['path']}")
            props["severity"] = worst
        cf = r.add("CodeFile", key, "secret in code" if secrets else "mentioned in code", **props)
        repo = r.add("Repository", f["repo"], None, url=f"https://github.com/{f['repo']}")
        if cf and repo:
            r.link(cf, repo, "in repo")
    r.props["github_files"] = len(files)
    r.props["github_possible_leaks"] = leaks
    return r
