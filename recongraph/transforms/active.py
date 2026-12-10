"""Active transforms — these send traffic to the target. They respect the scope in Settings.
Only run them against systems you own or are authorised to test."""
from __future__ import annotations

import re
import socket
import ssl
import uuid
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse

from ..model import Entity, TransformResult, transform
from .common import _session, limited, normalise_url

# ---------------- TCP port scan ----------------

TOP_PORTS = [21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 636,
             873, 993, 995, 1080, 1433, 1521, 1723, 1883, 2049, 2082, 2083, 2086, 2087, 2222, 2375, 2376,
             3000, 3128, 3306, 3389, 4443, 4848, 5000, 5060, 5432, 5601, 5672, 5900, 5985, 5986, 6379,
             6443, 7001, 7443, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9092, 9100, 9200,
             9300, 9443, 10000, 11211, 15672, 25565, 27017, 50000]
SERVICES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
            111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap", 389: "ldap", 443: "https",
            445: "smb", 465: "smtps", 587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s",
            1433: "mssql", 1521: "oracle", 1883: "mqtt", 2049: "nfs", 2375: "docker (no TLS!)",
            2376: "docker", 3306: "mysql", 3389: "rdp", 5432: "postgres", 5601: "kibana", 5672: "amqp",
            5900: "vnc", 5985: "winrm", 5986: "winrm-https", 6379: "redis", 6443: "kubernetes-api",
            8080: "http-alt", 8443: "https-alt", 9092: "kafka", 9200: "elasticsearch", 11211: "memcached",
            15672: "rabbitmq-mgmt", 25565: "minecraft", 27017: "mongodb"}
# exposed on the internet these are usually a finding in themselves
RISKY = {23, 135, 139, 445, 1433, 1521, 2049, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}
HTTP_PORTS = {80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090, 10000}
TLS_HTTP_PORTS = {443, 2083, 2087, 4443, 5986, 6443, 7443, 8443, 9443}

BANNER_TECH = [
    (re.compile(r"SSH-[\d.]+-OpenSSH_([\w.]+)"), "OpenSSH {}"),
    (re.compile(r"SSH-[\d.]+-dropbear_([\w.]+)"), "Dropbear SSH {}"),
    (re.compile(r"(?i)^220[- ].*?(vsftpd [\d.]+)"), "{}"),
    (re.compile(r"(?i)^220[- ].*?(ProFTPD [\d.]+)"), "{}"),
    (re.compile(r"(?i)^220[- ].*?(Postfix)"), "{}"),
    (re.compile(r"(?i)^220[- ].*?(Exim [\d.]+)"), "{}"),
    (re.compile(r"(?i)^220[- ].*?(Microsoft ESMTP)"), "{}"),
    (re.compile(r"(?im)^server:\s*(.+?)\s*$"), "{}"),
    (re.compile(r"(?i)mysql_native_password|^.\x00\x00\x00\n([\d.]+)"), "MySQL {}"),
    (re.compile(r"^-ERR.*(?i:redis)|^\$\d+\r\n# Server"), "Redis"),
]


def service_from_banner(port: int, banner: str) -> str:
    b = banner.lstrip()
    if b.startswith("SSH-"):
        return "ssh"
    if b.startswith("HTTP/"):
        return "https" if port in TLS_HTTP_PORTS else "http"
    if b.startswith("220") and "ftp" in b.lower():
        return "ftp"
    if b.startswith("220") and "smtp" in b.lower():
        return "smtp"
    if b.startswith(("+OK", "-ERR")) and port not in (110, 995):
        return "redis" if "redis" in b.lower() or port == 6379 else SERVICES.get(port, "unknown")
    return SERVICES.get(port, "unknown")


def tech_from_banner(banner: str) -> str | None:
    for rx, fmt in BANNER_TECH:
        m = rx.search(banner)
        if m:
            arg = next((g for g in m.groups() if g), "") if m.groups() else ""
            return fmt.format(arg).strip()
    return None


def probe(host: str, port: int, timeout: float = 1.5) -> dict | None:
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return None
    banner = ""
    try:
        sock.settimeout(2.0)
        if port in TLS_HTTP_PORTS:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
        elif port in HTTP_PORTS:
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
        elif port == 6379:
            sock.sendall(b"INFO server\r\n")
        banner = sock.recv(1024).decode("latin-1", "replace")
    except (OSError, ssl.SSLError):
        pass
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return {"port": port, "banner": banner.strip()[:400]}


@transform("Scan ports (TCP, top 75) ⚡", "IP",
           "ACTIVE: connects to the 75 most interesting ports and grabs banners", active=True)
def port_scan(e: Entity) -> TransformResult:
    r = TransformResult()
    with ThreadPoolExecutor(max_workers=40) as pool:
        found = [x for x in pool.map(lambda p: probe(e.value, p), TOP_PORTS) if x]
    r.props["portscan_open"] = sorted(x["port"] for x in found)
    risky = []
    for x in sorted(found, key=lambda x: x["port"]):
        p = x["port"]
        tech = tech_from_banner(x["banner"]) if x["banner"] else None
        props = {"port": p, "service": service_from_banner(p, x["banner"]), "banner": x["banner"] or None,
                 "source": "active scan"}
        if p in RISKY:
            props["exposure"] = f"{SERVICES.get(p, p)} exposed to the internet"
            risky.append(p)
        r.add("Port", f"{e.value}:{p}", "open port", **props)
        if tech:
            r.add("Technology", tech, "runs", evidence=f"banner on port {p}")
    if risky:
        r.props["risky_ports"] = risky
    return r


# ---------------- exposed sensitive files ----------------
# (path, validator(body_text, raw_bytes, content_type) -> bool, description, severity)

def _not_html(t, ct):
    return "html" not in ct and "<html" not in t[:500].lower()


SENSITIVE = [
    (".git/HEAD", lambda t, b, ct: t.startswith("ref: refs/") or re.fullmatch(r"[0-9a-f]{40}\s*", t or "") is not None,
     "Git repository exposed — full source code can be downloaded", "high"),
    (".git/config", lambda t, b, ct: "[core]" in t and _not_html(t, ct), "Git config exposed", "high"),
    (".env", lambda t, b, ct: _not_html(t, ct) and re.search(r"(?m)^[A-Z][A-Z0-9_]+=", t) is not None,
     "Environment file exposed — often contains passwords and API keys", "high"),
    (".env.production", lambda t, b, ct: _not_html(t, ct) and re.search(r"(?m)^[A-Z][A-Z0-9_]+=", t) is not None,
     "Production environment file exposed", "high"),
    ("wp-config.php.bak", lambda t, b, ct: "DB_PASSWORD" in t, "WordPress config backup exposed (DB credentials)", "high"),
    ("wp-config.php~", lambda t, b, ct: "DB_PASSWORD" in t, "WordPress config backup exposed (DB credentials)", "high"),
    ("config.php.bak", lambda t, b, ct: "<?php" in t and _not_html(t, ct), "PHP config backup exposed", "high"),
    (".htpasswd", lambda t, b, ct: re.search(r"(?m)^[^:\s]+:\$?[\w./$]{10,}", t) is not None and _not_html(t, ct),
     "htpasswd file exposed (password hashes)", "high"),
    (".svn/entries", lambda t, b, ct: _not_html(t, ct) and (t[:3].strip().isdigit() or "svn" in t[:200]),
     "Subversion metadata exposed", "medium"),
    (".DS_Store", lambda t, b, ct: b[:8] == b"\x00\x00\x00\x01Bud1", "macOS .DS_Store exposed (lists files)", "low"),
    ("backup.zip", lambda t, b, ct: b[:2] == b"PK", "Backup archive downloadable", "high"),
    ("backup.sql", lambda t, b, ct: _not_html(t, ct) and re.search(r"(?i)(CREATE TABLE|INSERT INTO)", t) is not None,
     "SQL dump downloadable", "high"),
    ("dump.sql", lambda t, b, ct: _not_html(t, ct) and re.search(r"(?i)(CREATE TABLE|INSERT INTO)", t) is not None,
     "SQL dump downloadable", "high"),
    ("database.sql", lambda t, b, ct: _not_html(t, ct) and re.search(r"(?i)(CREATE TABLE|INSERT INTO)", t) is not None,
     "SQL dump downloadable", "high"),
    ("phpinfo.php", lambda t, b, ct: "phpinfo()" in t or ("PHP Version" in t and "<title>phpinfo" in t),
     "phpinfo() page exposed (server internals)", "medium"),
    ("info.php", lambda t, b, ct: "phpinfo()" in t, "phpinfo() page exposed", "medium"),
    ("server-status", lambda t, b, ct: "Apache Server Status" in t, "Apache server-status exposed (live requests)", "medium"),
    ("server-info", lambda t, b, ct: "Apache Server Information" in t, "Apache server-info exposed", "medium"),
    ("actuator/env", lambda t, b, ct: "propertySources" in t or "activeProfiles" in t,
     "Spring Boot actuator /env exposed (config, secrets)", "high"),
    ("actuator/heapdump", lambda t, b, ct: b[:4] in (b"JAVA", b"\x1f\x8b\x08\x00") or "octet-stream" in ct,
     "Spring Boot heap dump downloadable (memory incl. secrets)", "high"),
    ("swagger.json", lambda t, b, ct: '"swagger"' in t or '"openapi"' in t, "API specification public", "low"),
    ("openapi.json", lambda t, b, ct: '"openapi"' in t, "API specification public", "low"),
    ("v2/api-docs", lambda t, b, ct: '"swagger"' in t, "API specification public", "low"),
    ("debug.log", lambda t, b, ct: _not_html(t, ct) and re.search(r"(?i)(PHP (Fatal|Warning|Notice)|stack trace)", t) is not None,
     "Debug log exposed", "medium"),
    ("wp-content/debug.log", lambda t, b, ct: _not_html(t, ct) and "PHP " in t, "WordPress debug log exposed", "medium"),
    ("storage/logs/laravel.log", lambda t, b, ct: _not_html(t, ct) and ("local.ERROR" in t or "production.ERROR" in t),
     "Laravel log exposed (stack traces, sometimes secrets)", "high"),
    ("composer.json", lambda t, b, ct: '"require"' in t and _not_html(t, ct), "composer.json public (dependency versions)", "low"),
    ("package.json", lambda t, b, ct: '"dependencies"' in t and _not_html(t, ct), "package.json public (dependency versions)", "low"),
    ("docker-compose.yml", lambda t, b, ct: "services:" in t and _not_html(t, ct), "docker-compose.yml exposed", "medium"),
    ("id_rsa", lambda t, b, ct: "PRIVATE KEY" in t, "SSH private key exposed", "high"),
    ("crossdomain.xml", lambda t, b, ct: 'domain="*"' in t, "crossdomain.xml allows any domain", "low"),
]


def _get(url: str):
    try:
        with limited(urlparse(url).hostname):
            resp = _session.get(url, timeout=10, allow_redirects=False, stream=True)
        raw = resp.raw.read(300_000, decode_content=True) or b""
        resp.close()
        return resp.status_code, raw, resp.headers.get("content-type", "").lower()
    except Exception:
        return None, b"", ""


def check_one(base: str, path: str, validator) -> bool:
    status, raw, ct = _get(urljoin(base, path))
    if status != 200 or not raw:
        return False
    text = raw.decode("utf-8", "replace")
    try:
        return bool(validator(text, raw, ct))
    except Exception:
        return False


@transform("Check exposed files ⚡", "URL",
           "ACTIVE: probes ~30 well-known sensitive paths (.git, .env, backups, phpinfo, actuator…)", active=True)
def exposed_files(e: Entity) -> TransformResult:
    r = TransformResult()
    u = urlparse(normalise_url(e.value))
    path = u.path or "/"
    if not path.endswith("/"):
        path = path.rsplit("/", 1)[0] + "/"
    base = f"{u.scheme}://{u.netloc}{path}"
    # soft-404 guard: if a random path returns 200 with the same body, results can't be trusted
    status, raw, _ = _get(urljoin(base, f"rg-{uuid.uuid4().hex[:12]}.txt"))
    r.props["soft_404"] = status == 200
    with ThreadPoolExecutor(max_workers=8) as pool:
        hits = list(pool.map(lambda s: (s, check_one(base, s[0], s[1])), SENSITIVE))
    found = []
    for (path, _, desc, sev), ok in hits:
        if ok:
            url = urljoin(base, path)
            found.append({"path": path, "severity": sev, "finding": desc})
            r.add("URL", url, f"exposed ({sev})", exposure=desc, severity=sev)
    r.props["exposed_files"] = found
    r.props["exposed_checked"] = len(SENSITIVE)
    return r
