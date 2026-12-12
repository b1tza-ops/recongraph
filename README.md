<p align="center">
  <img src="assets/logo_full.svg" alt="ReconGraph — OSINT link analysis, by b1tza" width="560">
</p>

<p align="center">
  <a href="https://github.com/b1tza-ops/recongraph/actions/workflows/ci.yml"><img src="https://github.com/b1tza-ops/recongraph/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT licence">
</p>

<!-- [![CI](https://github.com/b1tza-ops/recongraph/actions/workflows/ci.yml/badge.svg)](https://github.com/b1tza-ops/recongraph/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green) -->

*by **b1tza***

A Maltego-style OSINT link-analysis desktop app and CLI. Add an entity, run transforms on it,
and build up a graph of related infrastructure.

## Download (no Python needed)

Grab the latest build from the [**Releases**](https://github.com/b1tza-ops/recongraph/releases) page:

- **Windows** — download `ReconGraph-windows.zip`, unzip, run `ReconGraph.exe`.
- **Linux** — download `ReconGraph-linux.tar.gz`, extract, run `./ReconGraph`.

No install, no Python. The command-line tool is included in the same folder (`recongraph-cli`).

## Install from source

```bash
./install.sh
```
This creates/updates `.venv`, adds the **`recongraph`** (app) and **`recongraph-cli`** commands to
`~/.local/bin`, and puts **ReconGraph** in your applications menu. In a VM it launches with `--disable-gpu`
automatically. Re-run it after updating. `./uninstall.sh` removes the launchers (your data stays).

Without installing: `source .venv/bin/activate && python -m recongraph`.

Tests: `pytest -q` (unit + network tests, offline) and `QT_QPA_PLATFORM=offscreen python tests/gui_regression.py`
(drives the real app end to end with fake data; exits non-zero if anything breaks).

## Command line (no GUI)

```bash
recongraph-cli scan example.com                      # footprint (auto-picked for a domain)
recongraph-cli scan example.com -m footprint -m security -o example.json --report example.html
recongraph-cli scan -f targets.txt -m security --csv findings.csv
recongraph-cli scan example.com -m lookalikes           # phishing / typosquat domains
recongraph-cli scan https://example.com -m exposure     # ⚡ exposed files + robots (needs scope or confirm)
recongraph-cli scan 203.0.113.10 -m portscan            # ⚡ TCP port scan (asks first if no scope; -y to skip)
cat ips.txt | recongraph-cli scan                    # IPs get the "ip" machine
recongraph-cli transforms Domain                     # list transforms (+ which API keys are set)
recongraph-cli run "Check email security" example.com   # one transform → JSON
recongraph-cli diff old.json new.json
```
Graph files from the CLI open in the app (they're laid out automatically), and the reverse works too.

### External reports and defensive triage

Use **External tools** to inspect tool availability and import saved FFUF or Gobuster reports. Open
**Dashboard** to review findings, recommended fixes, and import history. The CLI also supports
synthetic report replay and defensive AI analysis. [External tools and assessment guide](docs/external-tools.md)

### Monitoring (cron)

`monitor` scans fresh (no cache), compares against the last run, prints what changed and updates the state
file. The previous run is kept as `*.prev.json`.

```bash
recongraph-cli monitor example.com --state ~/recon/example.json --report ~/recon/example.html
```
Weekly, Mondays 07:00 (`crontab -e`). `--fail-on-change` exits with code 3 when something changed, so `||` only fires then:
```
0 7 * * 1  ~/.local/bin/recongraph-cli monitor example.com --state ~/recon/example.json -q --fail-on-change > ~/recon/last.txt || notify-send "ReconGraph" "example.com changed"
```

## Use

- Type a value and press Enter. **Auto** detects domain / IP / CIDR / URL / email / ASN.
  **Paste a whole list** (one per line, or comma separated) and every entry is added at once.
  **File ▾ → Import list** loads a .txt/.csv of targets.
- **Right-click** a node for transforms and ⚙ machines, or use the right panel.
  Select several nodes of the same type and the panel runs the transform on all of them.
- **⚙ Machines** chain several transforms together:
  - **Footprint** (Domain): DNS + WHOIS + TLS + subdomains, then resolves every subdomain, then profiles every IP.
  - **Security sweep** (Domain): email-security check, plus a subdomain-takeover check on the domain and every subdomain (subdomains are found first if needed). Risky names get selected for you.
  - **IP profile**: PTR, ASN/location, ports, WHOIS.
  - **Website profile** (URL): headers, tech, certificate, emails, linked domains.
- **Ctrl+K command palette**: type a few letters to run any transform, machine, layout, export or selection on the current selection.
- **Results cache**: repeat lookups (12 h) come from `~/.cache/recongraph`, so they're instant and don't use API quota. **Shift+click** a transform (or Shift+Enter in the palette) to fetch fresh. Clear it from File ▾.
- **Compare with saved…** (File ▾): diff the current graph against an older save. New entities glow green, and the log lists what's new, what's gone and what's newly flagged. Use "New since compare" in the Entities tab to list them. Good for re-scanning a target weekly.
- **Path finder**: select two entities and click **Find how they connect** (or right-click, or Ctrl+K). The route
  lights up and the panel explains it step by step in plain English. For example: "a.com and b.com share the same
  server (IP address): 1.2.3.4". **Another route** shows up to 3 different routes. Entities you've marked false
  positive are avoided when there's another way round. Press Esc to clear.
- **Entities tab** (right panel): a searchable, sortable list of everything on the graph, with filters by type and "flagged only". Click a row to jump to that node.
- **Layout** picker: organic, rings (from targets), by degree, tree, grid, circle. *Organic* switches to *rings*
  automatically above 500 entities. That keeps big investigations fast: 1,800 entities lay out in about 1 s.
- **■ Stop** (appears while work is running, or `Ctrl+.`) cancels queued jobs and stops running machines at their
  next step. The counter shows progress as *done/total*. A job stuck for 3 minutes is released automatically.
- **Autosave** every 20 s and on close (`~/.local/share/recongraph/autosave.json`). On start you're offered your last session back.
- **Plain-English explanations**: select anything and the panel says what it is and why it matters, using
  what's around it. For example, an ASN becomes *"Google Cloud's network, a cloud provider"*. A domain shows
  who runs its DNS, its email and its hosting, and points out things like *"DNS is on Cloudflare but the site
  isn't behind Cloudflare's proxy, so its real IP address is public"*. Click a **link** to have the relationship
  explained (what an A, NS or MX record means). Raw data is one click away under *Technical detail*.
- **Everyday shortcuts**: **Ctrl+F** finds an entity (Enter jumps match to match, opening groups if needed).
  **Ctrl+C** copies the selected values, and **Ctrl+V** on the graph adds a pasted list. **Ctrl+Shift+Z** or
  **Ctrl+Y** redoes. **Drag a file onto the window** to open an investigation, add a target list, or import an
  ffuf/Gobuster report (you only enter the target). Press **?** for every shortcut.
- **Hover** any node for a one-line explanation. The panel shows each entity's **Source**: which transform,
  import or person added it, and when.
- **Projects home screen** (⌂ Projects): a card for each recent project with its entities, links, flagged items,
  targets and the start of its case notes. Click a card to open it; ✕ removes it from the list without touching the
  file. When you start the app, you land here, with **Continue your last session** if there's unsaved work.
- **Case notes** (Notes tab): notes for the whole project, such as scope, what you've checked and next steps. They're
  saved in the project file (the CLI and monitors keep them too) and appear at the top of the HTML report.
- **Timeline** (Timeline tab): every dated event, with what you found and when, domain registration and expiry, and
  certificates issued and expiring. Upcoming events come first; anything expiring within 30 days or already
  expired is marked. Everything from one source (a transform run, an imported list) is grouped into one line, and you can filter by event type.
  Click an event to show it on the graph. Expiring and expired dates are also listed in the report's **Key dates**.
- **Projects**: the buttons at the top left are **New project**, **Open**, **Save**, **Save as** and **Delete project**.
  The window title shows the open project (with • for unsaved changes). Ctrl+S saves to it directly,
  Ctrl+Shift+S saves as, and File ▾ lists recent files. **Delete project** asks first, moves the file to the bin
  (Trash) and closes the graph; Undo brings the graph back if you change your mind, so you can save it again.
- **Tags**: mark entities ✓ *reviewed*, ★ *interesting*, ✗ *false positive* or ◎ *in scope* (keys **1–4**, the chips
  in the panel, right-click or Ctrl+K), or type your own. Tags show next to the name and filter the Entities tab.
  A **false positive** is dismissed everywhere: it fades, loses its red flag, and is left out of the report,
  the dashboard, CSV flags and monitor alerts.
- **Icons**: every entity type has its own icon (globe = domain, server = IP, envelope = email…). Press **?** in the toolbar for the legend.
- **Red border** = something worth a look (CVEs, TLS error, VirusTotal detections, known-malicious in threat feeds, possible takeover, poor email security).
  **Yellow glow** = has your notes.
- **Notes** box in the panel. **Link** joins two selected nodes manually (dashed edge).
- **Undo** (`Ctrl+Z`) covers adds, deletes, transform results, links and notes.
- **File ▾**: open/save, import list, new investigation, and exports as **HTML report** (graph image, points of interest, every entity), **CSV** (one row per entity with notes, flags and links) or **PNG**.
- **⚙ (toolbar)**: API keys. You can also use env vars `RECONGRAPH_SHODAN_KEY` / `RECONGRAPH_VIRUSTOTAL_KEY`.
- Keys: `Del` delete · `L` layout · `F` fit · `Ctrl+A` select all · `Ctrl+Z` undo · `Ctrl+S` save · `Ctrl+O` open ·
  `Ctrl+K` palette · `Ctrl+.` stop · `Esc` clear highlights.

## Leaked secrets on GitHub 🔑

**GitHub: leaked secrets** (on a Domain) searches public code for the domain together with credential keywords:
password, API keys, tokens, `.env` files, database connection strings and private keys. Each matching file becomes
a *CodeFile* node linked to its *Repository*. Files whose snippet contains a real-looking secret (AWS/GitHub/Slack/Stripe
keys, connection strings with passwords, `DB_PASSWORD=...` and so on) are flagged with a severity.

- It needs a GitHub token: create one at github.com → Settings → Developer settings → Personal access tokens (no
  scopes needed) and paste it into ⚙ Settings.
- Secrets are **masked** before they're stored (`Tr0u••••••yz`), so your graph, saves and reports never contain a
  usable credential. Open the file on GitHub to see the full match.
- Placeholders (`changeme`, `${API_KEY}`) and references (`settings.DB_PASSWORD`, `getenv(...)`) are ignored.
- GitHub allows about 10 code searches a minute, so one domain takes roughly 45 seconds.

## Threat intel 🛡️

**Threat intel check** (on IPs, domains, URLs and file hashes) asks whether something is *known* to be malicious.
It records what every source said, and the explanation lists what was checked, what wasn't (no key) and what
couldn't be reached.

- **Free, no key (IPs):** Spamhaus DROP (ranges run by criminals or hijacked), the Tor exit-node list and
  GreyNoise (is it a mass internet scanner, a known business service, or malicious?).
- **Free key from [auth.abuse.ch](https://auth.abuse.ch):** URLhaus (malware download URLs), ThreatFox (C2
  servers and other indicators) and MalwareBazaar (known malware files). One key covers all three. Add an
  [AbuseIPDB](https://www.abuseipdb.com) key for crowd-reported IP abuse.
- Known-malicious results get the red flag, appear in the report's findings and the dashboard, and the date
  each was first reported goes on the timeline. Malware URLs on a host, files served by a URL, and a malware
  sample's control servers are added to the graph already flagged.
- **Hash** is an entity type: paste an MD5, SHA-1 or SHA-256 and it's recognised. Only the hash is ever sent,
  never a file.
- "Clean" means no reports *yet*: new attacker infrastructure often isn't listed for a few days.

## Grouping large result sets

When a transform adds many same-type children to one node (more than 25 by default), they collapse into a single
**+N** group node, so a domain with 300 subdomains stays readable. The group shows the count and how many members are
flagged (red border if any).

- **Double-click** a group to expand it; double-click behaviour and the context menu also offer expand/collapse.
- **Right-click** any node → **⊟ Group N … children** to collapse manually, or a group → **Expand**.
- Grouped members are hidden from the graph and the Entities list but still counted ("… · N grouped") and saved with
  the investigation.
- The threshold is in ⚙ Settings (*Auto-group result sets bigger than*).

## Website screenshots

Right-click a **URL** node → **📷 Take screenshot** (or the command palette) to render the page and store a
thumbnail. The node turns into the thumbnail, the full preview shows in the Details panel, and screenshots appear
in the HTML report. They're saved with the investigation, so a screenshot taken today still shows next week.

Rendering uses an offscreen browser in the app, so it needs the desktop app (not the CLI) and a working display.

## Monitoring (in the app)

The **Monitors** tab (right panel) re-scans an investigation on a schedule and notifies you when something changes
— no cron needed.

- **+ Monitor this investigation** pre-fills the current graph's root entities as targets. Pick which machines to
  run (Footprint and Security sweep by default) and how often (hourly to weekly).
- Each run scans fresh, diffs against the previous run, and records what's new, gone or newly flagged. A changed run
  raises a desktop notification (system tray, or `notify-send` on Linux) and is highlighted in the list.
- **▶** runs a monitor now, **⏸** pauses it, **⇲** loads its latest graph, **🗑** deletes it. Each monitor's state
  lives in `~/.local/share/recongraph/monitors/`.
- Monitors run while the app is open. For unattended monitoring on a server, use the CLI `monitor` command with cron
  (see above) instead.
- Scheduling an **active ⚡** machine (it sends traffic to the target on every run) asks for confirmation first, and
  still respects your Scope.

## Active transforms ⚡ and scope

Transforms marked **⚡** send traffic straight to the target: port scan, exposed-file check, zone transfer.
Everything else only queries public data sources.

- Set a **Scope** in ⚙ Settings: domains (subdomains included), IPs and CIDRs, one per line. Active transforms
  then *refuse* any target outside it, so a stray click can't scan the wrong host.
- With an empty scope the app asks for confirmation the first time you run an active transform each session.
- "Run all free transforms" and the CLI's `all` never include active transforms.
- CLI: `recongraph-cli scope example.com 203.0.113.0/24`, `recongraph-cli scope --clear`, or the env var
  `RECONGRAPH_SCOPE=example.com,10.0.0.0/8`.

Only run active transforms on systems you own or are authorised to test.

## Transforms

| Entity | Free | 🔑 With key |
|---|---|---|
| IP | **Threat intel check**: Spamhaus DROP (criminal ranges), Tor exit list, GreyNoise (scanners) | **Threat intel check** + URLhaus, ThreatFox (abuse.ch), AbuseIPDB |
| Domain / URL | | **Threat intel check**: URLhaus malware URLs, ThreatFox IOCs (free abuse.ch key) |
| Hash | | **Threat intel check**: MalwareBazaar, URLhaus payloads, ThreatFox (free abuse.ch key) |
| Domain | **lookalike domains (typo/homoglyph/TLD variants that are registered, flags ones with mail servers)** · OTX passive DNS + threat pulses · URLScan scans** · IPs · MX · NS · CNAME · **zone transfer (AXFR) check** · TXT/SPF/DMARC · **email security check** · **subdomain takeover check** · subdomains (crt.sh → CertSpotter fallback) · WHOIS (RDAP) · TLS cert · Wayback archived URLs · website | VirusTotal subdomains / passive DNS / reputation · SecurityTrails subdomains |
| IP | **⚡ port scan (top 75 TCP ports + banners, flags exposed DBs/RDP/SMB/Redis…)** · OTX passive DNS + threat pulses · netblock (CIDR) · PTR · ASN & location · ports/CVEs (Shodan InternetDB) · WHOIS · co-hosted domains (HackerTarget, ~50/day) | Shodan host details · VirusTotal passive DNS / reputation |
| URL | **⚡ exposed files (.git, .env, SQL dumps, backups, phpinfo, Spring actuator, keys… ~30 checks, each content-verified)** · robots.txt paths + sitemaps + security.txt contacts · headers + missing security headers · technologies · TLS cert · linked domains · emails · domain · IPs | |
| ASN | announced prefixes · owner (RIPEstat) | |
| Netblock | WHOIS (RDAP) | |
| Email | domain | |

Values are normalised, so the same thing typed differently is one entity: `https://A.com/` = `https://a.com`,
`Example.com.` = `example.com`, IPv6 forms, `10.0.0.5/24` → `10.0.0.0/24`, unicode domains → punycode.

Networking is polite and robust. Each service has its own parallel limit and minimum interval (for example
VirusTotal's free 4/min), `Retry-After` is honoured, errors are readable ("rate limited — add an API key"), and API keys
never appear in error messages or logs.

Clear errors instead of silent empty results: a misspelt domain shows **NXDOMAIN — does
not exist**, and an unregistered domain shows **not registered**. Flaky APIs (crt.sh) are retried.

**Email security check**: grades SPF (missing, multiple records, `+all`/`?all`, more than 10 DNS lookups), DMARC (missing, `p=none`, `pct` below 100), DKIM on 18 common selectors, and MTA-STS.
**Takeover check**: follows the CNAME chain and flags targets that don't resolve or that show a known
"unclaimed" page for about 25 services (GitHub Pages, Heroku, S3, Azure, Shopify, Fastly…). These are *possible*
risks: confirm by hand before you report one.

Almost everything is passive. The exceptions: URL, TLS and takeover transforms make normal
web requests to the site, and the AXFR check asks the target's own name servers for a zone copy.
That is a standard check, but it is active, so only run it on authorised targets.

## Your own transforms (plugins)

Put `.py` files in `~/.config/recongraph/transforms/` and they load at startup (load errors show in the log).
There's a `_example.py` in that folder; files starting with `_` are skipped, so rename it to try it.

## Adding a transform

```python
from ..model import Entity, TransformResult, transform

@transform("To something", "Domain", "What it does", needs_key=None)  # or "shodan"
def to_something(e: Entity) -> TransformResult:
    r = TransformResult()
    r.add("IP", "1.2.3.4", "edge label", any_prop="value")
    r.props["note"] = "stored on the input node"
    return r
```
Import new modules in `recongraph/transforms/__init__.py`. To add a new API key, add it to `KEYS` in `config.py`.
⚙ Machines are defined once, as data, in `MACHINE_SPECS` in `recongraph/engine.py`. The CLI and the app both run
those definitions, and a test checks that every transform a machine names exists.

OTX and URLScan work without keys. Adding their (free) keys in ⚙ Settings raises their rate limits.

Only investigate targets you own or are authorised to assess.

## Licence

MIT. See [LICENSE](LICENSE). Bundled Cytoscape.js and fCoSE libraries are MIT-licensed (see `recongraph/web/vendor/`).
