"""Plain-English explanations."""
from recongraph.explain import (TYPES, explain_entity, explain_link, mx_provider, ns_provider,
                                provider_for_asn)
from recongraph.model import ENTITY_TYPES


def n(t, v, **props):
    prefix = "URL:" if t == "URL" else f"{t}:"
    return {"id": prefix + (v if t == "URL" else v.lower()), "type": t, "value": v, "props": props}


def e(src, tgt, label):
    return {"source": src["id"], "target": tgt["id"], "label": label}


# the graph from the worldoftyrants.com screenshot: Cloudflare DNS, site on Google Cloud
DOM = n("Domain", "worldoftyrants.com")
NS = n("Domain", "zainab.ns.cloudflare.com", role="name server")
IP = n("IP", "34.39.97.70")
ASN = n("ASN", "AS396982")
LOC = n("Location", "London, England, United Kingdom")
MX = n("Domain", "aspmx.l.google.com", role="mail server")
NODES = [DOM, NS, IP, ASN, LOC, MX]
EDGES = [e(DOM, NS, "NS"), e(DOM, IP, "A"), e(IP, ASN, "announced by"), e(IP, LOC, "located in"), e(DOM, MX, "MX")]


def test_every_entity_type_has_an_explanation():
    assert set(ENTITY_TYPES) <= set(TYPES)
    assert all(t["what"] and t["why"] and t["tech"] for t in TYPES.values())


def test_asn_names_the_provider():
    x = explain_entity(ASN, NODES, EDGES)
    assert "Google Cloud's network" in x["facts"][0] and "cloud provider" in x["facts"][0]
    assert any("34.39.97.70" in f for f in x["facts"])


def test_ip_says_who_hosts_it_and_what_points_there():
    facts = " ".join(explain_entity(IP, NODES, EDGES)["facts"])
    assert "Google Cloud" in facts and "worldoftyrants.com points here" in facts and "London" in facts


def test_domain_spots_cloudflare_dns_without_cloudflare_proxy():
    facts = " ".join(explain_entity(DOM, NODES, EDGES)["facts"])
    assert "DNS is run by Cloudflare" in facts
    assert "email is handled by Google Workspace" in facts
    assert "hosted on Google Cloud" in facts
    assert "isn't protected by Cloudflare's proxy" in facts


def test_domain_behind_cloudflare_proxy_is_not_misreported():
    ip, asn = n("IP", "104.16.1.1"), n("ASN", "AS13335")
    facts = " ".join(explain_entity(DOM, [DOM, NS, ip, asn], [e(DOM, NS, "NS"), e(DOM, ip, "A"),
                                                                e(ip, asn, "announced by")])["facts"])
    assert "isn't protected" not in facts and "real server is hidden" in facts


def test_roles_ports_tech_urls():
    assert "name server" in explain_entity(NS)["facts"][0] and "Cloudflare" in explain_entity(NS)["facts"][0]
    assert "receives email" in explain_entity(MX)["facts"][0]
    rdp = " ".join(explain_entity(n("Port", "1.2.3.4:3389", port=3389))["facts"])
    assert "Remote Desktop" in rdp and "shouldn't be reachable" in rdp
    assert "web server" in " ".join(explain_entity(n("Technology", "nginx/1.24.0"))["facts"])
    assert "version number" in " ".join(explain_entity(n("Technology", "nginx/1.24.0"))["facts"])
    url = explain_entity(n("URL", "https://a.test/admin", http_status=403, verification="unverified",
                           external_source="ffuf"))
    assert "forbidden" in url["facts"][0] and "FFUF report" in " ".join(url["facts"])


def test_lookalike_and_flags():
    x = explain_entity(n("Domain", "w0rldoftyrants.com", lookalike_of="worldoftyrants.com", technique="homoglyph",
                         mx=["mx.bad.test"], phishing_risk="lookalike with mail"))
    assert "phishing" in x["facts"][0] and "send and receive email" in x["facts"][0]
    assert x["flags"]


def test_unknown_things_degrade_gracefully():
    x = explain_entity(n("Alien", "x"))
    assert x["what"] and x["facts"] == []
    assert explain_entity(n("ASN", "AS4242424242"))["facts"] == []
    assert explain_link("some new label", DOM, IP)["plain"].startswith("worldoftyrants.com → 34.39.97.70")


def test_links():
    assert "points to the IPv4 address 34.39.97.70" in explain_link("A", DOM, IP)["plain"]
    assert "name server" in explain_link("NS", DOM, NS)["plain"]
    assert "hosting provider" in explain_link("announced by", IP, ASN)["plain"]
    assert "subdomain" in explain_link("subdomain (OTX)", DOM, n("Domain", "dev.worldoftyrants.com"))["plain"]
    assert "phishing" in explain_link("lookalike (homoglyph)", DOM, n("Domain", "w0rld.com"))["plain"]


def test_provider_tables():
    assert provider_for_asn("as13335")[0] == "Cloudflare" and provider_for_asn("AS15169")[0] == "Google"
    assert ns_provider("ns-123.awsdns-45.com").startswith("Amazon Route 53")
    assert mx_provider("acme-com.mail.protection.outlook.com").startswith("Microsoft 365")
    assert ns_provider("ns1.unknown.test") is None


def test_cloudflare_name_servers_are_recognised():
    from recongraph.explain import ns_provider
    assert ns_provider("kim.ns.cloudflare.com") == "Cloudflare"
    assert ns_provider("ns1.cloudflare.com") == "Cloudflare"
