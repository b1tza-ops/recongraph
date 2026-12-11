"""Builds a self-contained HTML report from a saved graph."""
from collections import defaultdict
from datetime import datetime
from html import escape

ORDER = ["Domain", "IP", "URL", "Hash", "Email", "CodeFile", "Repository", "Certificate", "Port", "Technology", "ASN",
         "Netblock", "Organization", "Registrar", "Location"]
HIGHLIGHT_KEYS = ("tags", "http_status", "redirect", "external_source", "verification", "leak", "url", "exposure", "severity", "phishing_risk", "technique", "service", "banner", "risky_ports",
                  "takeover_risk", "email_grade", "email_issues", "dmarc_policy", "cname_chain", "vulns", "missing_security_headers", "tls_error", "tls_expires", "vt_malicious", "ti_verdict", "ti_family",
                  "spf", "dmarc", "registration", "expiration", "title", "notes", "product", "role")


def _fmt(v) -> str:
    if isinstance(v, list):
        return ", ".join(map(str, v))
    if isinstance(v, dict):
        return ", ".join(f"{k}: {x}" for k, x in v.items())
    return str(v)


def build(graph: dict, png_data_url: str = "") -> str:
    from .engine import flatten
    from .timeline import events
    notes = graph.get("notes") if isinstance(graph.get("notes"), str) else ""
    expiries = [e for e in events(graph) if "expired" in e and (e["expired"] or e["soon"])]
    graph = flatten(graph)  # include entities hidden inside collapsed "+N" groups
    nodes = [e["data"] for e in graph.get("elements", {}).get("nodes", [])]
    edges = [e["data"] for e in graph.get("elements", {}).get("edges", [])]
    by_id = {n["id"]: n for n in nodes}
    links = defaultdict(list)
    for e in edges:
        if e["source"] in by_id and e["target"] in by_id:
            links[e["source"]].append(f'{e["label"]} → {by_id[e["target"]]["value"]}')
            links[e["target"]].append(f'{by_id[e["source"]]["value"]} → {e["label"]}')
    groups = defaultdict(list)
    for n in nodes:
        groups[n["type"]].append(n)

    from .engine import dismissed, tags_of
    findings = []
    dismissed_count = 0
    for n in nodes:
        p = n.get("props") or {}
        if dismissed(p):  # the user marked it a false positive
            dismissed_count += 1
            continue
        if p.get("vulns"):
            findings.append((n, f"Known CVEs: {_fmt(p['vulns'])}"))
        for f in p.get("exposed_files") or []:
            findings.append((n, f"Exposed file [{f['severity']}]: {f['path']} — {f['finding']}"))
        if p.get("risky_ports"):
            findings.append((n, "Risky services exposed on ports " + ", ".join(map(str, p["risky_ports"]))))
        if p.get("phishing_risk"):
            findings.append((n, f"Lookalike domain: {p['phishing_risk']}"))
        if p.get("leak"):
            findings.append((n, f"Leaked secret [{p.get('severity')}]: {p['leak']} — {p.get('url', '')}"))
        if p.get("axfr_vulnerable"):
            findings.append((n, "Zone transfer (AXFR) allowed — all DNS records leak"))
        if p.get("takeover_risk"):
            findings.append((n, f"Subdomain takeover: {p['takeover_risk']}"))
        for issue in p.get("email_issues") or []:
            findings.append((n, f"Email: {issue}"))
        if p.get("tls_error"):
            findings.append((n, f"TLS problem: {p['tls_error']}"))
        if p.get("vt_malicious"):
            findings.append((n, f"VirusTotal: {p['vt_malicious']} engines flag as malicious"))
        if p.get("ti_malicious"):
            from .engine import threat_summary
            findings.append((n, "Threat intel: " + threat_summary(p)))
        if p.get("missing_security_headers"):
            findings.append((n, "Missing headers: " + _fmt(p["missing_security_headers"])))
        if n["type"] == "Domain" and p.get("txt") is not None and not p.get("dmarc") \
                and p.get("email_issues") is None:
            findings.append((n, "No DMARC record"))
        if n["type"] == "Port":
            findings.append((n, f"Open port{(' — ' + p['product']) if p.get('product') else ''}"))

    out = [f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>ReconGraph report</title>
<style>body{{font:14px/1.5 system-ui,sans-serif;max-width:1100px;margin:30px auto;padding:0 20px;color:#1e293b}}
h1{{margin-bottom:0}} .muted{{color:#64748b}} table{{border-collapse:collapse;width:100%;margin:8px 0 24px}}
th,td{{border:1px solid #e2e8f0;padding:6px 8px;text-align:left;vertical-align:top;font-size:13px}}
th{{background:#f1f5f9}} img{{max-width:100%;border:1px solid #e2e8f0;border-radius:6px;background:#0f1218}}
.f td:first-child{{white-space:nowrap}} code{{font-size:12px}}
.notes{{white-space:pre-wrap;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:10px 12px}}</style></head><body>
<h1>ReconGraph report</h1><p class="muted">Generated {datetime.now():%d %b %Y %H:%M} ·
{len(nodes)} entities · {len(edges)} links</p>"""]
    if png_data_url:
        out.append(f'<img src="{escape(png_data_url)}" alt="graph">')
    out.append("<h2>Summary</h2><table><tr>" +
               "".join(f"<th>{escape(t)}</th>" for t in ORDER if groups.get(t)) + "</tr><tr>" +
               "".join(f"<td>{len(groups[t])}</td>" for t in ORDER if groups.get(t)) + "</tr></table>")
    if notes.strip():
        out.append(f'<h2>Case notes</h2><div class="notes">{escape(notes.strip())}</div>')
    if expiries:
        out.append('<h2>Key dates</h2><table class="f"><tr><th>Date</th><th>What</th></tr>')
        out += [f"<tr><td>{escape(e['when'][:10])}</td><td>{escape(e['text'])}"
                f"{' — <b>already expired</b>' if e['expired'] else ' — <b>within 30 days</b>'}</td></tr>"
                for e in expiries]
        out.append("</table>")
    tag_counts: dict[str, int] = {}
    for n in nodes:
        for t in tags_of(n.get("props") or {}):
            tag_counts[t] = tag_counts.get(t, 0) + 1
    if tag_counts:
        out.append("<p class=\"muted\">Tags: " + escape(", ".join(f"{t} ({c})" for t, c in sorted(tag_counts.items())))
                   + (f" — {dismissed_count} item(s) marked false positive are left out of the points of interest"
                      if dismissed_count else "") + "</p>")
    if findings:
        out.append('<h2>Points of interest</h2><table class="f"><tr><th>Entity</th><th>Note</th></tr>')
        out += [f"<tr><td>{escape(n['value'])}</td><td>{escape(msg)}</td></tr>" for n, msg in findings]
        out.append("</table>")
    for t in ORDER + sorted(set(groups) - set(ORDER)):
        if not groups.get(t):
            continue
        out.append(f"<h2>{escape(t)} ({len(groups[t])})</h2><table><tr><th>Value</th><th>Details</th>"
                   "<th>Links</th></tr>")
        for n in sorted(groups[t], key=lambda x: x["value"]):
            p = n.get("props") or {}
            det = "<br>".join(f"<b>{escape(k)}</b>: {escape(_fmt(p[k]))[:400]}"
                              for k in HIGHLIGHT_KEYS if p.get(k) not in (None, "", []))
            shot = p.get("screenshot")
            if shot and shot.startswith("data:image"):
                det = f'<img src="{escape(shot)}" style="max-width:240px;max-height:150px">' + ("<br>" + det if det else "")
            lk = "<br>".join(escape(x) for x in links[n["id"]][:15])
            out.append(f"<tr><td><code>{escape(n['value'])}</code></td><td>{det}</td><td>{lk}</td></tr>")
        out.append("</table>")
    out.append('<p class="muted" style="margin-top:40px;text-align:center">Generated with ReconGraph by b1tza · '
               'github.com/b1tza-ops/recongraph</p>')
    out.append("</body></html>")
    return "\n".join(out)
