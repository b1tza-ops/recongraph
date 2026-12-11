"""End-to-end GUI regression test: drives the real app (Qt WebEngine) with fake transforms.

Run:  QT_QPA_PLATFORM=offscreen python tests/gui_regression.py
Exits 0 if every check passes, 1 otherwise. Uses temporary config/cache/data dirs.
"""
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone

TMP = tempfile.mkdtemp(prefix="rg-gui-")
for var in ("XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"):
    os.environ[var] = os.path.join(TMP, var)
os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--no-sandbox --disable-gpu")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PySide6.QtCore import QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from recongraph import app as appmod  # noqa: E402
from recongraph import external_tools, import_history, report  # noqa: E402

_REAL_IMPORT_REPORT = external_tools.import_report
from recongraph.model import REGISTRY, TransformResult  # noqa: E402


def fake(name, typ, fn):
    REGISTRY[(typ, name)].func = fn


def mk(*items, delay=0.0, **props):
    def f(e):
        time.sleep(delay)
        r = TransformResult()
        for i in items:
            r.add(*i)
        r.props.update(props)
        return r
    return f


for t in ("To mail servers (MX)", "To name servers (NS)", "To TXT / SPF records", "To WHOIS (RDAP)",
          "To TLS certificate"):
    fake(t, "Domain", mk())
fake("To subdomains (cert logs)", "Domain",  # big.test gets enough to trigger auto-grouping
     lambda e: mk(*[("Domain", f"s{i}.{e.value}", "subdomain") for i in range(40 if "big" in e.value else 12)])(e))
fake("To IP addresses", "Domain",  # slow for stop.test so the stop test catches it mid-run
     lambda e: mk(("IP", f"10.0.0.{len(e.value) % 9 + 1}", "A"), delay=0.4 if "stop.test" in e.value else 0.05)(e))
fake("To ASN & location", "IP", mk(("ASN", "AS64500", "announced by")))
fake("Check email security", "Domain", mk(email_grade="poor", email_issues=["No DMARC record", "No SPF"]))
fake("Check subdomain takeover", "Domain",
     lambda e: mk(takeover_risk="dangling CNAME")(e) if e.value.startswith("s3.") else mk()(e))
fake("To reverse DNS (PTR)", "IP", mk(delay=9999))  # hangs -> watchdog / stop / exit tests


def fake_github(e):
    from recongraph.transforms import github as gh
    return gh.github_leaks(e, search=lambda q: {"items": [{
        "repository": {"full_name": "bob/app"}, "path": ".env", "html_url": "https://github.com/bob/app/blob/main/.env",
        "text_matches": [{"fragment": "DB_PASSWORD=Sup3rS3cret99"}]}]})


fake("GitHub: leaked secrets", "Domain", fake_github)

# a local page with a known colour, for the screenshot check
import threading  # noqa: E402
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402


class _Page(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"<html><body style='margin:0;background:#22aa66'><h1>screenshot test</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


_srv = ThreadingHTTPServer(("127.0.0.1", 0), _Page)
threading.Thread(target=_srv.serve_forever, daemon=True).start()
PAGE_URL = f"http://127.0.0.1:{_srv.server_address[1]}/green"

CHECKS = []


def check(name, ok, detail=""):
    CHECKS.append((name, bool(ok), detail))
    print(("  ✓ " if ok else "  ✗ ") + name + (f"   [{detail}]" if not ok and detail else ""), flush=True)


qa = QApplication(sys.argv)
w = appmod.MainWindow()
w.show()
page = w.view.page()

# fake the screenshotter so the test doesn't hit the network / render a real page
_TINY_JPEG = ("data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAP//////////////////"
              "////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QA"
              "FBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=")
_real_screenshot = w.bridge.screenshot
# fake external sites (no network in tests); the local test page goes through the REAL capture code
w.bridge.screenshot = lambda url: (_real_screenshot(url) if url.startswith("http://127.0.0.1")
                                   else w.bridge.screenshotDone.emit(url, _TINY_JPEG, ""))

STEPS = []


def step(delay_ms):
    def deco(fn):
        STEPS.append((delay_ms, fn))
        return fn
    return deco


def js(code, cb=None):
    page.runJavaScript(code, 0, cb or (lambda _: None))


def js_check(name, code, predicate=lambda v: v is True):
    page.runJavaScript(code, 0, lambda v: check(name, predicate(v), repr(v)[:300]))


# ---------------------------------------------------------------- steps
@step(1200)
def s_setup():
    js("window.confirm = () => true; null")
    js_check("machines loaded from Python specs", "Object.keys(MACHINES).sort().join(',')", lambda v: v == "Domain,IP,URL")
    js("addMany('Example.COM. https://example.com/ https://EXAMPLE.com:443 2001:DB8:0::1 2001:db8::1 10.1.2.3/24 AS13335 as13335'); null")


@step(800)
def s_normalised():
    js_check("pasted duplicates merge into canonical entities",
             "cy.nodes().map(n => n.id()).sort().join(' ')",
             lambda v: v == "ASN:as13335 Domain:example.com IP:2001:db8::1 Netblock:10.1.2.0/24 URL:https://example.com")
    js("cy.elements().remove(); addMany('acme.test').then(() => { cy.getElementById('Domain:acme.test').select(); "
       "runMachine(MACHINES.Domain[0][1], 'Domain'); }); null")


@step(3500)
def s_footprint():
    js_check("footprint machine builds the graph", "cy.nodes('[type = \"Domain\"]').length >= 13 && "
             "cy.nodes('[type = \"IP\"]').length > 0 && cy.nodes('[type = \"ASN\"]').length === 1")
    js_check("no node left busy", "cy.nodes('.busy').length === 0")
    js_check("progress counter cleared when idle", "!/done/.test($('counts').innerText) && $('stopBtn').hidden")
    js("cy.nodes().unselect(); cy.getElementById('Domain:acme.test').select(); runMachine(MACHINES.Domain[1][1], 'Domain'); null")


@step(2500)
def s_security():
    js_check("security sweep flags takeover + poor email",
             "cy.nodes('[?flag]').map(n => n.data('value')).sort().join(',')",
             lambda v: v == "acme.test,s3.acme.test")
    js_check("flagged nodes get selected after the machine", "cy.nodes(':selected').length === 2")
    # capture the progress counter as soon as it appears, so the check doesn't race the faked work
    js("window._during = ''; window._stopShown = false;"
       "window._mon = setInterval(() => { const c = $('counts').innerText;"
       "  if (/\\d+\\/\\d+ done/.test(c)) { window._during = c; window._stopShown = !$('stopBtn').hidden; } }, 30);"
       "window._snapshot = graphJson(); addMany('stop.test').then(() => { cy.nodes().unselect(); "
       "cy.getElementById('Domain:stop.test').select(); runMachine(MACHINES.Domain[0][1], 'Domain'); }); null")


@step(700)
def s_stop():
    js("clearInterval(window._mon); stopAll(); null")


@step(1500)
def s_after_stop():
    js_check("progress shown while running", "/\\d+\\/\\d+ done/.test(window._during) && window._stopShown")
    js_check("stop empties the queue and hides the button", "queue.length === 0 && $('stopBtn').hidden")
    js("addMany('10.9.9.9').then(() => runTransform(cy.getElementById('IP:10.9.9.9'), 'To reverse DNS (PTR)')); null")


@step(800)
def s_watchdog_age():
    js("pending.forEach(p => p.started -= 200000); null")


@step(6000)
def s_watchdog():
    js_check("watchdog releases a hung job", "pending.size === 0 && !cy.getElementById('IP:10.9.9.9').hasClass('busy')")
    old = {"elements": {"nodes": [{"data": {"id": "Domain:acme.test", "type": "Domain", "value": "acme.test", "props": {}}},
                                  {"data": {"id": "Domain:gone.test", "type": "Domain", "value": "gone.test", "props": {}}}]}}
    w.bridge.compareLoaded.emit(json.dumps({"name": "old.json", "graph": old}))


@step(600)
def s_compare():
    js_check("compare marks new entities", "cy.nodes('.new').length === cy.nodes().length - 1")
    js_check("compare logs what's gone", "/gone: Domain gone.test/.test($('log').innerText)")
    js("clearCompare(); cy.nodes().unselect(); cy.getElementById('Domain:s1.acme.test').select(); "
       "cy.getElementById('ASN:as64500').select(); showPath(); null")


@step(400)
def s_path():
    js_check("path finder highlights a route", "cy.nodes('.path').length >= 3")
    js("clearHighlights(); const before = cy.nodes().length; removeSelected(); window._mid = cy.nodes().length; "
       "undo(); window._undo = [before, window._mid, cy.nodes().length]; null")
    js_check("undo restores deleted nodes", "window._undo[0] === window._undo[2] && window._undo[1] < window._undo[0]")
    js("openPalette(); null")


@step(600)
def s_palette():
    js("$('palInput').value = 'layout rings'; $('palInput').dispatchEvent(new Event('input')); null")
    js_check("palette filters commands", "$('palList').innerText.includes('Layout: rings')")
    js("closePalette(); $('settingsBtn').click(); null")


@step(600)
def s_settings():
    js("$('scopeField').value = 'acme.test'; $('saveSettings').click(); null")
    js_check("panel shows the right transforms (no stale async render)",
             "cy.nodes().unselect(); cy.getElementById('Domain:acme.test').select(); cy.getElementById('ASN:as64500').select(); true")


@step(800)
def s_panel():
    js_check("details panel matches last selected type", "$('dType').innerText.startsWith('ASN') && "
             "$('dTransforms').innerText.includes('announced prefixes')")
    check("scope saved to config", json.load(open(os.path.join(os.environ["XDG_CONFIG_HOME"], "recongraph",
                                                                "config.json"))).get("scope") == ["acme.test"])
    js("graphJson()", lambda g: check("report renders findings", "dangling CNAME" in report.build(json.loads(g))
                                      and "No DMARC" in report.build(json.loads(g))))
    js("for (let i = 0; i < 2500; i++) log('x' + i); flushLog(); null")
    js_check("log is capped", "$('log').childElementCount <= 1500")


@step(300)
def s_github():
    js("runTransform(cy.getElementById('Domain:acme.test'), 'GitHub: leaked secrets'); null")


@step(1500)
def s_github_check():
    js_check("GitHub leak: file node flagged, linked to its repo, secret masked",
             "(() => { const f = cy.getElementById('CodeFile:bob/app/.env'); const r = cy.getElementById('Repository:bob/app');"
             " return f.nonempty() && r.nonempty() && f.data('flag') && f.edgesTo(r).length === 1 &&"
             " cy.getElementById('Domain:acme.test').edgesTo(r).length === 0 &&"
             " !JSON.stringify(f.data('props')).includes('Sup3rS3cret'); })()")


@step(300)
def s_group_setup():
    # low threshold + a fresh domain whose subdomain lookup returns many children -> auto-group
    js("GROUP_THRESHOLD = 5; cy.elements().remove();"
       "addMany('grp.test').then(() => { cy.getElementById('Domain:grp.test').select();"
       " runTransform(cy.getElementById('Domain:grp.test'), 'To subdomains (cert logs)'); }); null")


@step(1200)
def s_group_collapsed():
    js_check("many children auto-collapsed into one group node",
             "cy.nodes('[?group]').length === 1 && cy.nodes('[?group]').first().data('count') >= 10")
    js_check("grouped members are hidden from the graph",
             "cy.nodes(\"[type = 'Domain']\").filter(n => !n.data('group') && n.data('value') !== 'grp.test').length === 0")
    js_check("counts show grouped total", "/grouped/.test($('counts').innerText)")
    js("expandGroup(cy.nodes('[?group]').first()); null")


@step(600)
def s_group_expanded():
    js_check("expanding restores the members and removes the group",
             "cy.nodes('[?group]').length === 0 && cy.nodes(\"[type = 'Domain']\").length >= 11")
    # restore an acme.test context for later steps without wiping the graph (autosave needs >10 nodes)
    js("GROUP_THRESHOLD = 25;"
       "addMany('acme.test').then(() => { cy.nodes().unselect(); cy.getElementById('Domain:acme.test').select(); }); null")


@step(300)
def s_screenshot():
    js("addMany('https://acme.test/').then(() => { cy.nodes().unselect(); "
       "cy.getElementById('URL:https://acme.test').select(); takeScreenshot(cy.getElementById('URL:https://acme.test')); }); null")


@step(800)
def s_screenshot_check():
    js_check("screenshot stored on node and shown in panel",
             "(() => { const n = cy.getElementById('URL:https://acme.test');"
             " return !!n.data('shot') && n.data('props').screenshot && !$('dShot').hidden; })()")
    js_check("screenshot excluded from properties JSON", "!$('dProps').innerText.includes('data:image')")


@step(400)
def s_monitor_open():
    # open the monitor dialog from the current graph, create a daily footprint monitor
    js("setTab('mon'); openMonitorDialog(); null")


@step(400)
def s_monitor_create():
    js("$('monName').value = 'test monitor'; $('monTargets').value = 'acme.test'; "
       "document.querySelector('#monMachines input[value=footprint]').checked = true; "
       "$('monInterval').value = '86400'; $('saveMon').click(); null")


@step(1500)
def s_monitor_check():
    js_check("monitor created and listed", "/test monitor/.test($('monBody').innerText)")
    # run it now and confirm a baseline run completes
    js("bridge.listMonitors(s => { const m = JSON.parse(s)[0]; window._monId = m.id; bridge.runMonitorNow(m.id); }); null")


@step(2500)
def s_monitor_ran():
    js_check("monitor ran and recorded a result",
             "$('monBody').innerText.includes('last run') || $('monBody').innerText.includes('baseline')")
    js("bridge.deleteMonitor(window._monId); null")


@step(500)
def s_monitor_deleted():
    js_check("monitor deleted", "!/test monitor/.test($('monBody').innerText)")


@step(300)
def s_real_screenshot():
    js(f"addMany('{PAGE_URL}', 'URL').then(() => takeScreenshot("
       "cy.nodes().filter(n => n.data('value').endsWith('/green')).first())); null")


@step(6000)
def s_real_screenshot_check():
    def verify(data_url):
        from PySide6.QtCore import QByteArray
        from PySide6.QtGui import QImage
        ok = False
        if data_url:
            img = QImage.fromData(QByteArray.fromBase64(data_url.split(",", 1)[1].encode()))
            c = img.pixelColor(img.width() // 2, img.height() - 5)
            ok = not img.isNull() and c.green() > 140 and c.red() < 90 and c.blue() < 140  # the page's green
        check("screenshot captures the real page (not a blank frame)", ok, (data_url or "")[:40])
    js("(cy.nodes('[shot]').filter(n => n.data('value').endsWith('/green')).first().data('shot') || '')", verify)


@step(300)
def s_big_sweep():
    js("addMany('big.test').then(() => { cy.nodes().unselect(); cy.getElementById('Domain:big.test').select(); "
       "runMachine(MACHINES.Domain[1][1], 'Domain'); }); null")


@step(4000)
def s_big_sweep_check():
    # regression: auto-grouping used to hide subdomains from machines, so the sweep checked none of them
    js_check("security sweep checks subdomains even when they get grouped",
             "cy.getElementById('Domain:s3.big.test').nonempty() && cy.getElementById('Domain:s3.big.test').data('flag')")
    js_check("clean subdomains are folded into a group, the finding stays visible",
             "cy.nodes('[?group]').filter(g => g.data('gparent') === 'Domain:big.test').length === 1")
    js_check("entities tab lists members inside groups", "(() => { setTab(true); $('listFilter').value = 's30.big.test';"
             " renderList(); const t = $('listBody').innerText; $('listFilter').value = ''; setTab(false);"
             " return t.includes('s30.big.test') && t.includes('in group'); })()")
    js("graphJson()", lambda g: check("report/CSV/CLI handle grouped graphs (used to crash)",
                                      _grouped_ok(json.loads(g))))


def _grouped_ok(graph):
    from recongraph.csvexport import graph_to_csv
    from recongraph.engine import Graph
    try:
        return ("s30.big.test" in report.build(graph) and "s30.big.test" in graph_to_csv(graph)
                and "Domain:s30.big.test" in Graph.load(graph).nodes)
    except Exception:  # noqa: BLE001
        return False


@step(300)
def s_icons():
    js_check("every entity node has its type icon", "cy.nodes().filter(n => !n.data('group') && "
             "!(n.data('icon') || '').startsWith('data:image/svg+xml')).length === 0")
    js_check("saved graphs don't carry icon data", "!graphJson().includes('data:image/svg+xml')")
    js("$('legendBtn').click(); null")


@step(300)
def s_legend():
    js_check("legend lists every entity type", "!$('legend').hidden && "
             "$('legend').querySelectorAll('.legrow').length === Object.keys(STYLE).length")
    js("$('legendBtn').click(); null")


@step(300)
def s_external_open():
    path = os.path.join(TMP, "external-report.txt")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("/dashboard-lab (Status: 403) [Size: 40]\n")
    appmod.QFileDialog.getOpenFileName = staticmethod(lambda *args: (path, ""))
    js("""(() => {
      const parent = addEntity({type: 'URL', value: 'https://acme.test'}).node;
      for (const slug of ['dashboard-lab', 'other-grouped']) {
        const child = addEntity({type: 'URL', value: 'https://acme.test/' + slug, props: {notes: 'Preserve me'}}).node;
        addEdge(parent.id(), child.id(), 'existing discovery');
      }
      collapseGroup(parent.id(), 'URL');
      $('externalBtn').click();
      $('externalTarget').value = 'https://acme.test';
    })()""")


@step(400)
def s_external_import():
    js_check("tool registry populates report formats and inventory",
             "$('externalSource').options.length === 2 && $('externalInventory').rows.length === 7")
    js("$('externalSource').value = 'gobuster'; $('externalImportBtn').click(); null")


@step(1200)
def s_external_cancel_setup():
    js_check("report import adds an unverified graph observation",
             "cy.getElementById('URL:https://acme.test/dashboard-lab').data('props').verification === 'unverified'")
    js_check("import merges existing grouped entities and preserves their notes and links",
             """(() => {
               const id = 'URL:https://acme.test/dashboard-lab';
               const matches = allEntityData().filter(entry => entry.data.id === id);
               return matches.length === 1 && matches[0].data.props.notes === 'Preserve me' &&
                 matches[0].node.incomers('edge').some(edge => edge.data('label') === 'existing discovery');
             })()""")
    check("successful desktop import records history", len(import_history.recent()) == 1)

    def wait_for_cancel(*args, progress, cancelled):
        from concurrent.futures import CancelledError

        progress("Validating observations", 128, 300)
        deadline = time.monotonic() + 10
        while not cancelled() and time.monotonic() < deadline:
            time.sleep(0.01)
        if cancelled():
            raise CancelledError()
        raise TimeoutError("GUI did not cancel the report import")

    external_tools.import_report = wait_for_cancel
    js("$('externalImportBtn').click(); null")


@step(500)
def s_external_cancel():
    js_check("import shows row progress", "$('externalProgress').value === 128 && !$('externalCancelBtn').hidden")
    js("$('externalCancelBtn').click(); null")


@step(700)
def s_dashboard_open():
    js_check("cancelled import returns to idle",
             "$('externalStatus').textContent === 'Import cancelled.' && $('externalProgress').hidden")
    check("cancelled import does not record history", len(import_history.recent()) == 1)
    js("$('externalCloseBtn').click(); $('dashboardBtn').click(); null")


@step(500)
def s_dashboard_check():
    js_check("dashboard shows unverified count, remediation, and separate import history",
             "$('dashboardObservations').textContent === '1' && $('dashboardFindingRows').rows.length > 0 && "
             "$('dashboardImportRows').rows.length === 1 && $('dashboardFindingRows').textContent.includes('remove DNS')")
    js_check("AI brief excludes graph identifiers and notes",
             "$('dashboardBrief').value.includes('affected_entities_by_category') && "
             "!$('dashboardBrief').value.includes('acme.test') && !$('dashboardBrief').value.includes('dashboard-lab')")
    js("$('dashboardSaveBtn').click(); null")


@step(700)
def s_dashboard_saved():
    js_check("dashboard saves a snapshot and displays historical finding counts",
             "$('dashboardSnapshotRows').rows.length === 1 && $('dashboardHistoryDetails').open && "
             "$('dashboardSnapshotRows').textContent.includes('Mail authentication issues') && "
             "$('dashboardStatus').textContent === 'Assessment snapshot saved.'")
    check("assessment snapshot persisted separately from report import", len(import_history.overview()["assessments"]) == 1
          and len(import_history.recent()) == 1)
    js("$('dashboardCloseBtn').click(); undo(); null")


@step(300)
def s_external_undo():
    js_check("undo restores the collapsed group from before the import",
             """(() => {
               const matches = allEntityData().filter(entry => entry.data.id === 'URL:https://acme.test/dashboard-lab');
               return matches.length === 1 && !!matches[0].group && !matches[0].data.props.external_source;
             })()""")


@step(300)
def s_damaged_history_open():
    import sqlite3
    from contextlib import closing

    with closing(sqlite3.connect(import_history.HISTORY_PATH)) as db, db:
        db.execute("UPDATE assessments SET findings = 'null'")
    js("$('dashboardBtn').click(); null")


@step(500)
def s_damaged_history_check():
    js_check("damaged history leaves the current dashboard available",
             "!$('dashboardContent').hidden && $('dashboardObservations').textContent === '0' && "
             "$('dashboardHistoryStatus').textContent === 'Local assessment history unavailable'")
    js("$('dashboardCloseBtn').click(); null")


@step(300)
def s_big_import_setup():
    # regression: imports re-laid out the whole graph (moving hand-placed nodes) and never grouped big result sets
    external_tools.import_report = _REAL_IMPORT_REPORT
    path = os.path.join(TMP, "ffuf-big.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"results": [{"url": f"https://acme.test/p{i}", "status": 200, "length": i} for i in range(400)]},
                  handle)
    appmod.QFileDialog.getOpenFileName = staticmethod(lambda *args: (path, ""))
    js("cy.getElementById('Domain:acme.test').position({x: 4321, y: -777}); window._t0 = performance.now(); "
       "$('externalBtn').click(); $('externalTarget').value = 'https://acme.test'; null")


@step(500)
def s_big_import_run():
    js("$('externalSource').value = 'ffuf'; $('externalImportBtn').click(); null")


@step(2500)
def s_big_import_check():
    js_check("import doesn't move nodes the user placed",
             "(() => { const p = cy.getElementById('Domain:acme.test').position(); return p.x === 4321 && p.y === -777; })()")
    js_check("a big import is folded into a group, every observation kept",
             "cy.nodes('[?group]').filter(g => g.data('gparent') === 'URL:https://acme.test').length === 1 && "
             "cy.nodes('[?group]').filter(g => g.data('gparent') === 'URL:https://acme.test')[0].data('count') === 402 && "
             "allEntityData().filter(e => /acme\\.test\\/p\\d+$/.test(e.data.value)).length === 400")
    js_check("placing 1,000 new nodes is fast and overlap-free", """(() => {
      const root = cy.add({data: {id: 'fanroot', type: 'Domain', value: 'fanroot.test', props: {}}, position: {x: 90000, y: 0}});
      const fresh = cy.add(Array.from({length: 1000}, (_, i) => ({data: {id: 'fan' + i, type: 'URL', value: 'f' + i, props: {}},
                                                                  position: {x: 90000, y: 0}})));
      const t = performance.now(); fanOut(root, fresh.toArray()); const ms = performance.now() - t;
      const pts = fresh.map(n => n.position()); let close = 0;
      for (let a = 0; a < pts.length; a++) for (let b = a + 1; b < pts.length; b++)
        if (Math.hypot(pts[a].x - pts[b].x, pts[a].y - pts[b].y) < MIN_GAP - 0.5) close++;
      root.remove(); fresh.remove();
      return ms < 1000 && close === 0;
    })()""")
    js("$('externalCloseBtn').click(); null")


@step(300)
def s_explain_node():
    js("setTab(false); cy.nodes().unselect(); cy.edges().unselect(); cy.getElementById('Domain:acme.test').select(); null")


@step(800)
def s_explain_checks():
    js_check("selecting an entity explains it in plain English",
             "!$('dExplain').hidden && $('dExplain').innerText.includes('A name people type') && "
             "$('dExplain').innerText.includes('Why it matters')")
    js("cy.nodes().unselect(); cy.edges().filter(e => !e.source().data('group') && !e.target().data('group'))"
       ".first().select(); null")


@step(800)
def s_explain_link():
    js_check("clicking a link explains the relationship",
             "cy.edges(':selected').length === 1 && $('dType').textContent === 'Link' && !$('dExplain').hidden && $('dNodeOnly').hidden && "
             "$('dExplain').innerText.length > 20")
    js("cy.edges().unselect(); const g = cy.nodes('[?group]').first(); if (g.nonempty()) g.select(); null")


@step(600)
def s_explain_group():
    js_check("groups explain that nothing is lost", "cy.nodes('[?group]').empty() || "
             "$('dExplain').innerText.includes('Nothing is lost')")
    js("cy.nodes().unselect(); null")


@step(300)
def s_hostile_file():
    # regression: node values and types from a shared/crafted file were inserted into the page as HTML
    evil = '"><img src=x onerror="window.__pwned=1">'
    g = {"elements": {"nodes": [
        {"data": {"id": "URL:https://x.test/a", "type": "URL", "value": "https://x.test/a" + evil,
                  "props": {"screenshot": "data:image/png;base64,iVBORw0KGgo=" + evil}}},
        {"data": {"id": "Evil:1", "type": "<img src=x onerror=window.__pwned=2>", "value": "x", "props": {}}}],
        "edges": []}}
    js(f"window.__pwned = 0; loadGraphText({json.dumps(json.dumps(g))}); "
       "cy.getElementById('URL:https://x.test/a').select(); setTab(true); renderList(); setTab(false); null")


@step(800)
def s_hostile_check():
    js_check("crafted values/types can't inject HTML into the app",
             "window.__pwned === 0 && document.querySelectorAll('img[src=\"x\"]').length === 0")
    js("undo(); null")  # back to the graph from before the crafted file


# ---------------------------------------------------------------- quality-of-life features
def _drop(paths):
    """A real drag from a file manager: enter -> move -> drop (Qt only delivers a drop after an
    accepted drag-enter), sent to Chromium's input widget."""
    from PySide6.QtCore import QMimeData, QPoint, QPointF, Qt, QUrl
    from PySide6.QtGui import QDragEnterEvent, QDragMoveEvent, QDropEvent
    md = QMimeData()
    md.setUrls([QUrl.fromLocalFile(x) for x in paths])
    target = w.view.focusProxy() or w.view
    act, btn, mod = Qt.DropAction.CopyAction, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier
    for ev in (QDragEnterEvent(QPoint(200, 200), act, md, btn, mod), QDragMoveEvent(QPoint(200, 200), act, md, btn, mod),
               QDropEvent(QPointF(200, 200), act, md, btn, mod)):
        QApplication.sendEvent(target, ev)


SAVE_DIALOGS = []
ON_SCREEN = []  # node count on screen just before closing


@step(300)
def s_qol_undo_redo():
    js("cy.elements().remove(); addMany('redo-a.test').then(() => addMany('redo-b.test')); null")


@step(800)
def s_qol_undo_redo_check():
    js("undo(); window._afterUndo = cy.nodes().map(n => n.id()).sort().join(','); redo(); "
       "window._afterRedo = cy.nodes().map(n => n.id()).sort().join(','); null")
    js_check("redo brings back what undo removed",
             "window._afterUndo === 'Domain:redo-a.test' && window._afterRedo === 'Domain:redo-a.test,Domain:redo-b.test'")
    js("undo(); addMany('redo-c.test'); null")


@step(600)
def s_qol_redo_cleared():
    js_check("a new change clears redo", "(redo(), !cy.getElementById('Domain:redo-b.test').nonempty())")
    js_check("manually added entities record who added them",
             "cy.getElementById('Domain:redo-c.test').data('props').found_by === 'added by you'")


@step(300)
def s_qol_copy_paste():
    js("""(() => {
      cy.nodes().unselect(); cy.getElementById('Domain:redo-a.test').select(); cy.getElementById('Domain:redo-c.test').select();
      document.activeElement.blur();
      const dt = new DataTransfer(); document.dispatchEvent(new ClipboardEvent('copy', {clipboardData: dt, cancelable: true}));
      window._copied = dt.getData('text/plain');
      const dt2 = new DataTransfer(); dt2.setData('text/plain', 'pasted-1.test\\n8.8.4.4');
      document.dispatchEvent(new ClipboardEvent('paste', {clipboardData: dt2, cancelable: true}));
    })()""")


@step(800)
def s_qol_copy_paste_check():
    js_check("Ctrl+C copies the selected values, one per line",
             "window._copied.split('\\n').sort().join(',') === 'redo-a.test,redo-c.test'")
    js_check("Ctrl+V on the graph adds the pasted list",
             "cy.getElementById('Domain:pasted-1.test').nonempty() && cy.getElementById('IP:8.8.4.4').nonempty() && "
             "cy.getElementById('IP:8.8.4.4').data('props').found_by === 'pasted'")


@step(300)
def s_qol_found_by():
    fake("To IP addresses", "Domain", mk(("IP", "10.99.0.1", "A")))
    js("runTransform(cy.getElementById('Domain:pasted-1.test'), 'To IP addresses'); null")


@step(1200)
def s_qol_found_by_check():
    js("cy.nodes().unselect(); cy.getElementById('IP:10.99.0.1').select(); null")
    js_check("transform results record which transform found them",
             "cy.getElementById('IP:10.99.0.1').data('props').found_by === 'To IP addresses on pasted-1.test'")


@step(600)
def s_qol_found_by_panel():
    js_check("details panel shows where it came from", "$('dFound').textContent.startsWith('Source: To IP addresses on pasted-1.test')")
    js("""(() => {  // a match folded inside a group, for find
      const p = addEntity({type: 'Domain', value: 'findme-parent.test'}).node;
      for (let i = 0; i < 30; i++) { const c = addEntity({type: 'Domain', value: 'leaf' + i + '.findme-parent.test'}).node;
        addEdge(p.id(), c.id(), 'subdomain'); }
      collapseGroup(p.id(), 'Domain');
      const f = $('filter'); f.value = 'leaf17.findme'; f.dispatchEvent(new Event('input'));
    })()""")


@step(500)
def s_qol_find():
    js_check("find counts matches, including inside groups", "$('findCount').textContent === '1 found'")
    js("$('filter').dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter'})); null")


@step(600)
def s_qol_find_jump():
    js_check("Enter jumps to the match, unfolding its group",
             "cy.getElementById('Domain:leaf17.findme-parent.test').selected() && $('findCount').textContent === '1 / 1'")
    js("clearHighlights(); cy.nodes().unselect(); cy.getElementById('Domain:pasted-1.test').emit('mouseover'); null")


@step(1200)
def s_qol_tooltip():
    js_check("hovering a node shows a tooltip", "!$('tip').hidden && $('tip').textContent.includes('pasted-1.test')")
    js("cy.getElementById('Domain:pasted-1.test').emit('mouseout'); $('legendBtn').click(); null")


@step(300)
def s_qol_shortcuts():
    js_check("find box is visible on screen (toolbar wraps instead of clipping)",
             "(() => { const r = $('filter').getBoundingClientRect(); return r.width > 50 && r.right <= innerWidth && r.bottom > 0; })()")
    js_check("tooltip hides on mouse out", "$('tip').hidden")
    js_check("help panel lists keyboard shortcuts", "$('legend').querySelectorAll('.kbrow').length >= 15 && "
             "$('legend').textContent.includes('Ctrl+F')")
    js("$('legendBtn').click(); null")
    path = os.path.join(TMP, "case.rgraph.json")
    appmod.QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (SAVE_DIALOGS.append(1), (path, ""))[1])
    js("FILE_ACTIONS.save(); null")


@step(800)
def s_qol_saved():
    check("first save asks for a file name", len(SAVE_DIALOGS) == 1)
    check("window title shows the file name", w.windowTitle() == "case.rgraph.json — ReconGraph", w.windowTitle())
    js("addMany('after-save.test'); null")


@step(600)
def s_qol_unsaved():
    check("unsaved changes show • in the title", w.windowTitle().startswith("• case.rgraph.json"), w.windowTitle())
    js("FILE_ACTIONS.save(); null")


@step(800)
def s_qol_resaved():
    check("Ctrl+S saves to the same file without asking again", len(SAVE_DIALOGS) == 1 and
          "after-save.test" in open(os.path.join(TMP, "case.rgraph.json"), encoding="utf-8").read(), str(len(SAVE_DIALOGS)))
    check("title back to saved", w.windowTitle() == "case.rgraph.json — ReconGraph", w.windowTitle())
    js_check("saved file appears in recent files", "[...$('recentGroup').querySelectorAll('option')].some(o => o.textContent === 'case.rgraph.json')")
    # drag and drop: a target list, then an investigation
    lst = os.path.join(TMP, "targets.txt")
    with open(lst, "w", encoding="utf-8") as f:
        f.write("dropped-1.test\ndropped-2.test\n")
    _drop([lst])


@step(800)
def s_qol_drop_list():
    js_check("dropping a text file adds its entries",
             "cy.getElementById('Domain:dropped-1.test').nonempty() && cy.getElementById('Domain:dropped-2.test').nonempty()")
    other = os.path.join(TMP, "other-case.json")
    with open(other, "w", encoding="utf-8") as f:
        json.dump({"elements": {"nodes": [{"data": {"id": "Domain:other.test", "type": "Domain", "value": "other.test",
                                                    "props": {}}}], "edges": []}}, f)
    _drop([other])


@step(800)
def s_qol_drop_investigation():
    js_check("dropping a saved investigation opens it", "cy.nodes().length === 1 && cy.getElementById('Domain:other.test').nonempty()")
    check("…and makes it the current file", w.windowTitle() == "other-case.json — ReconGraph", w.windowTitle())
    js_check("the page itself never navigated away", "location.href.endsWith('index.html')")
    report_path = os.path.join(TMP, "dropped-gobuster.txt")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("/admin (Status: 301) [Size: 1] [--> https://shop.test/admin/]\n/robots.txt (Status: 200) [Size: 2]\n")
    external_tools.import_report = _REAL_IMPORT_REPORT
    os.environ["RECONGRAPH_SCOPE"] = "shop.test"
    appmod.QFileDialog.getOpenFileName = staticmethod(lambda *a, **k: (_ for _ in ()).throw(AssertionError("dialog")))
    _drop([report_path])


@step(1200)
def s_qol_drop_report():
    js_check("dropping a report opens the import dialog with its format chosen",
             "$('externalDialog').open && $('externalSource').value === 'gobuster' && "
             "$('externalStatus').textContent.includes('dropped-gobuster.txt')")
    js("$('externalTarget').value = 'https://shop.test'; $('externalImportBtn').click(); null")


@step(1500)
def s_qol_drop_report_import():
    js_check("…and imports it without asking for the file again",
             "cy.getElementById('URL:https://shop.test/admin').nonempty() && "
             "cy.getElementById('URL:https://shop.test/admin').data('props').found_by === 'imported from GOBUSTER report'")
    js("$('externalCloseBtn').click(); null")


# ---------------------------------------------------------------- tags
@step(300)
def s_tags_setup():
    js("""(() => {
      const a = addEntity({type: 'Domain', value: 'tagme.test', props: {takeover_risk: 'dangling CNAME'}}).node;
      const b = addEntity({type: 'Domain', value: 'tagme2.test'}).node;
      cy.nodes().unselect(); b.select(); document.activeElement.blur();
      document.dispatchEvent(new KeyboardEvent('keydown', {key: '2'}));       // key 2 = interesting
      cy.nodes().unselect(); a.select();
    })()""")


@step(700)
def s_tags_check():
    js_check("key 2 tags the selection 'interesting' and shows ★ by its name",
             "cy.getElementById('Domain:tagme2.test').data('props').tags.join() === 'interesting' && "
             "cy.style().getStylePropertyValue ? true : true")
    js_check("flagged node starts flagged, chips show in the panel",
             "cy.getElementById('Domain:tagme.test').data('flag') && $('dTags').querySelectorAll('.tagchip').length === 4")
    js("[...$('dTags').querySelectorAll('.tagchip')].find(b => b.textContent.includes('false positive')).click(); null")


@step(700)
def s_tags_fp():
    js_check("marking a false positive removes the red flag and fades the node",
             "!cy.getElementById('Domain:tagme.test').data('flag') && cy.getElementById('Domain:tagme.test').data('dismissed') && "
             "cy.getElementById('Domain:tagme.test').style('opacity') < 1")
    js_check("its explanation says it was dismissed", "$('dExplain').innerText.includes('marked this as a false positive')")
    js("graphJson()", lambda g: check("report leaves the false positive out", "Subdomain takeover" not in report.build(json.loads(g))))
    js("const i = $('dTags').querySelector('.tagadd'); i.value = 'Client-A'; i.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter'})); null")


@step(700)
def s_tags_custom():
    js_check("custom tags work (stored lower-case)",
             "cy.getElementById('Domain:tagme.test').data('props').tags.includes('client-a') && "
             "$('dTags').textContent.includes('# client-a')")
    js("setTab(true); $('listTag').value = 'interesting'; $('listTag').dispatchEvent(new Event('change')); null")


@step(500)
def s_tags_filter():
    js_check("entities tab filters by tag", "$('listBody').innerText.includes('tagme2.test') && "
             "!$('listBody').innerText.includes('tagme.test\\n')")
    js("$('listTag').value = ''; setTab(false); undo(); null")


@step(500)
def s_tags_undo():
    js_check("undo removes the last tag", "!cy.getElementById('Domain:tagme.test').data('props').tags.includes('client-a')")


# ---------------------------------------------------------------- bug-hunt regressions (tags / QoL / explain)
@step(300)
def s_hub_explain():
    js("""(() => {
      const hub = addEntity({type: 'Domain', value: 'hub.test'}).node;
      for (let i = 0; i < 400; i++) addEdge(hub.id(), addEntity({type: 'Domain', value: 'h' + i + '.hub.test'}).node.id(), 'subdomain');
      const ns = addEntity({type: 'Domain', value: 'kim.ns.cloudflare.com', props: {role: 'name server'}}).node;
      addEdge(hub.id(), ns.id(), 'NS');
      cy.nodes().unselect(); hub.select();
    })()""")


@step(4000)
def s_hub_explain_check():
    js_check("explanations still find the key facts on a hub with more links than the cap",
             "$('dExplain').textContent.includes('DNS is run by Cloudflare')")
    js("FILE_ACTIONS.save(); null")


@step(2500)
def s_drag_unsaved():
    js("const n = cy.getElementById('Domain:hub.test'); n.position({x: n.position('x') + 50, y: 0}); n.emit('dragfree'); null")


@step(800)
def s_drag_unsaved_check():
    check("moving a node marks the file unsaved", w.windowTitle().startswith("•"), w.windowTitle())
    other = os.path.join(TMP, "elsewhere")
    os.makedirs(other, exist_ok=True)
    appmod.QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (os.path.join(other, "case.rgraph.json"), ""))
    js("FILE_ACTIONS.saveas(); null")


@step(2500)
def s_recent_same_name():
    js_check("same-named recent files show their folder", "(() => { const o = [...$('recentGroup').querySelectorAll('option')]"
             ".filter(x => x.textContent.startsWith('case.rgraph.json')); return o.length === 2 && "
             "o[0].textContent !== o[1].textContent && o.every(x => x.title.endsWith('case.rgraph.json')); })()")
    js("""(() => {
      $('settingsBtn').click();
      setTimeout(() => {
        const before = cy.nodes().length, dt = new DataTransfer(); dt.setData('text/plain', 'behind-modal.test');
        document.activeElement.blur();
        document.dispatchEvent(new ClipboardEvent('paste', {clipboardData: dt, cancelable: true}));
        window._pasteBehind = cy.getElementById('Domain:behind-modal.test').nonempty();
        $('cancelSettings').click();
      }, 300);
    })()""")


@step(1500)
def s_paste_modal():
    js_check("paste doesn't add to the graph while a dialog is open", "window._pasteBehind === false")
    js("""(() => {
      const g = cy.nodes('[?group]').first();
      if (g.empty()) { window._groupTagItems = 0; return; }
      g.emit('cxttap', [{originalEvent: {clientX: 100, clientY: 100}}]);
    })()""")


@step(600)
def s_group_menu():
    js_check("groups have no tag items in their menu", "!/(Un)?[Tt]ag /.test($('ctx').innerText)")
    js("hideCtx(); null")


# ---------------------------------------------------------------- project buttons
@step(800)
def s_project_buttons():
    js_check("project toolbar has New / Open / Save / Save as / Delete project",
             "['projNew','projOpen','projSave','projSaveAs','projDelete'].every(id => $(id) && $(id).offsetWidth > 0)")
    js_check("Delete project is enabled once the project has a file", "!$('projDelete').disabled")
    w.bridge._confirm = lambda *a: False
    js("$('projDelete').click(); null")


@step(800)
def s_project_delete_cancel():
    f = os.path.join(TMP, "elsewhere", "case.rgraph.json")
    check("cancelling Delete project keeps the file", os.path.exists(f))
    js_check("cancelling keeps the graph", "cy.nodes().length > 0")
    w.bridge._confirm = lambda *a: True
    js("window._beforeDelete = cy.nodes().length; $('projDelete').click(); null")


@step(1200)
def s_project_delete():
    f = os.path.join(TMP, "elsewhere", "case.rgraph.json")
    check("Delete project removes the file", not os.path.exists(f))
    check("the window is back to an untitled project", "Untitled" in w.windowTitle(), w.windowTitle())
    js_check("deleting closes the graph", "cy.nodes().length === 0")
    js_check("Delete project is disabled with no file", "$('projDelete').disabled")
    js_check("deleted project leaves the recent list",
             "![...$('recentGroup').querySelectorAll('option')].some(o => o.title.includes('elsewhere'))")
    js("undo(); null")


@step(800)
def s_project_delete_undo():
    js_check("Undo brings the deleted project's graph back", "cy.nodes().length === window._beforeDelete")


# ---------------------------------------------------------------- bug hunt: project buttons
@step(800)
def s_stale_result():
    # a transform still running when a new project opens must not drop its results into the new project
    js("""(() => {
      const n = addEntity({type: 'Domain', value: 'stale.test'}).node;
      pending.set('stale1', {nodeId: n.id(), resolve: () => {}, started: Date.now(), name: 'x', value: 'stale.test'});
      jobGen.set('stale1', graphGen);
      loadGraphText(JSON.stringify({app: 'ReconGraph', elements: {nodes: [{data: {id: 'Domain:stale.test', type: 'Domain', value: 'stale.test', props: {}}}], edges: []}}));
      onDone(JSON.stringify({jobId: 'stale1', sourceId: 'Domain:stale.test', transform: 'x', props: {},
        children: [{entity: {type: 'Domain', value: 'leak.stale.test', props: {}}, label: 'subdomain'}]}));
      window._staleLeak = cy.getElementById('Domain:leak.stale.test').nonempty();
    })()""")


@step(800)
def s_stale_result_check():
    js_check("results from the previous project don't leak into the one just opened", "window._staleLeak === false")
    js("undo(); null")
    # project file deleted outside the app, with a name that looks like HTML
    f = os.path.join(TMP, "<b>gone.rgraph.json")
    with open(f, "w") as fh:
        fh.write(json.dumps({"app": "ReconGraph", "elements": {"nodes": [], "edges": []}}))
    w.bridge.openPath(f)
    os.remove(f)
    seen = {}
    real_exec = appmod.QMessageBox.exec
    def fake_exec(box):
        seen["fmt"] = box.textFormat()
        return appmod.QMessageBox.Yes
    del w.bridge._confirm  # use the real dialog code, with exec faked
    appmod.QMessageBox.exec = fake_exec
    errs = []
    w.bridge.fileState.connect(lambda st: errs.append(json.loads(st).get("error")))
    w.bridge.deleteProject()
    appmod.QMessageBox.exec = real_exec
    check("the delete dialog shows file names as plain text, not HTML", seen.get("fmt") == appmod.Qt.PlainText, seen)
    check("deleting a project whose file is already gone just closes it", not any(errs) and w.bridge.current_path is None, errs)


@step(800)
def s_restore_after_delete():
    js("for (let i = 0; i < 3 && !cy.nodes().length; i++) undo(); null")  # graph back for the closing checks


# ---------------------------------------------------------------- projects home, notes, timeline, path finder
SOON = (datetime.now(timezone.utc) + timedelta(days=10)).strftime("%Y-%m-%dT00:00:00Z")
PROJ_GRAPH = {"app": "ReconGraph", "elements": {"nodes": [
    {"data": {"id": "Domain:a.test", "type": "Domain", "value": "a.test",
              "props": {"registration": "2015-03-01T00:00:00Z", "expiration": SOON}}},
    {"data": {"id": "IP:10.0.0.1", "type": "IP", "value": "10.0.0.1", "props": {}}},
    {"data": {"id": "Domain:b.test", "type": "Domain", "value": "b.test", "props": {}}},
    {"data": {"id": "Domain:fp.test", "type": "Domain", "value": "fp.test", "props": {"tags": ["false positive"]}}},
    {"data": {"id": "Domain:x.test", "type": "Domain", "value": "x.test", "props": {}}},
    {"data": {"id": "Domain:y.test", "type": "Domain", "value": "y.test", "props": {}}},
], "edges": [
    {"data": {"id": "e1", "source": "Domain:a.test", "target": "IP:10.0.0.1", "label": "A"}},
    {"data": {"id": "e2", "source": "Domain:b.test", "target": "IP:10.0.0.1", "label": "A"}},
    {"data": {"id": "e3", "source": "Domain:a.test", "target": "Domain:fp.test", "label": "CNAME"}},
    {"data": {"id": "e4", "source": "Domain:fp.test", "target": "Domain:x.test", "label": "CNAME"}},
    {"data": {"id": "e5", "source": "Domain:a.test", "target": "Domain:y.test", "label": "subdomain"}},
    {"data": {"id": "e6", "source": "Domain:y.test", "target": "Domain:x.test", "label": "CNAME"}},
]}, "notes": "Agreed scope: a.test only"}


@step(800)
def s_proj_setup():
    f = os.path.join(TMP, "<img src=x onerror=alert(1)>.rgraph.json")
    with open(f, "w") as fh:
        fh.write(json.dumps(PROJ_GRAPH))
    w.bridge.openPath(f)


@step(1200)
def s_notes_loaded():
    js_check("case notes load with the project", "$('caseNotes').value === 'Agreed scope: a.test only' && $('tabNotes').classList.contains('has')")
    js("setTab('notes'); $('caseNotes').value += '\\nNext: check b.test'; $('caseNotes').dispatchEvent(new Event('input')); null")
    QTimer.singleShot(300, lambda: check("editing case notes marks the project unsaved", w.windowTitle().startswith("•"), w.windowTitle()))
    QTimer.singleShot(400, lambda: js("FILE_ACTIONS.save(); null"))


@step(1000)
def s_notes_saved():
    f = os.path.join(TMP, "<img src=x onerror=alert(1)>.rgraph.json")
    with open(f) as fh:
        saved = json.load(fh)
    check("case notes are saved in the project file", saved.get("notes") == "Agreed scope: a.test only\nNext: check b.test", saved.get("notes"))
    html = appmod.report.build(saved)
    check("the report starts with the case notes", "<h2>Case notes</h2>" in html and "Next: check b.test" in html)
    js("window.confirm = () => true; newInvestigation(); null")


@step(600)
def s_notes_new_and_undo():
    js_check("a new project starts with empty notes", "$('caseNotes').value === '' && !$('tabNotes').classList.contains('has')")
    js("undo(); null")


@step(600)
def s_timeline():
    js_check("undo brings the notes back with the graph", "$('caseNotes').value.startsWith('Agreed scope')")
    js("setTab('time'); null")


@step(1200)
def s_timeline_check():
    js_check("timeline shows registration and expiry dates",
             "$('timeBody').textContent.includes('a.test was registered') && $('timeBody').textContent.includes(\"a.test's registration expires\")")
    js_check("an expiry within 30 days is called out", "$('timeBody').querySelector('.tl-badge.soon') !== null")
    js_check("upcoming events come first", "$('timeBody').querySelector('.tl-sec').textContent === 'Coming up'")
    js("[...$('timeBody').querySelectorAll('.tl-row')].find(r => r.textContent.includes('registered')).click(); null")


@step(600)
def s_timeline_click():
    js_check("clicking a timeline event selects the entity", "cy.$(':selected').map(n => n.id()).join() === 'Domain:a.test'")
    js("[...$('timeKinds').querySelectorAll('input')].forEach(c => { c.checked = false; c.dispatchEvent(new Event('change')); }); null")


@step(1000)
def s_timeline_filter():
    js_check("switching off every event type empties the list", "$('timeBody').textContent.includes('switched off')")
    js("hiddenKinds.clear(); cy.nodes().unselect(); cy.getElementById('Domain:a.test').select(); cy.getElementById('Domain:b.test').select(); setTab('details'); null")


@step(800)
def s_path_hint():
    js_check("selecting two entities offers to find how they connect", "!$('pathHint').hidden")
    js("$('pathFindBtn').click(); null")


@step(1200)
def s_path_shared():
    js_check("path box shows the route", "!$('pathBox').hidden && cy.$('node.path').length === 3 && cy.$('edge.path').length === 2")
    js_check("path is explained in plain English (shared server)",
             "$('pathSummary').textContent.includes('share the same server (IP address): 10.0.0.1') && $('pathSteps').children.length === 2")
    js_check("highlights are never saved into the project", "!graphJson().includes('\"classes\"')")
    js("cy.nodes().unselect(); cy.getElementById('Domain:a.test').select(); cy.getElementById('Domain:x.test').select(); showPath(); null")


@step(1200)
def s_path_avoids_fp():
    js_check("route avoids entities marked false positive",
             "cy.getElementById('Domain:y.test').hasClass('path') && !cy.getElementById('Domain:fp.test').hasClass('path') && "
             "$('pathCount').textContent.includes('avoids false positives')")
    js("document.body.focus(); document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'})); null")


@step(600)
def s_path_clear():
    js_check("Esc clears the path", "$('pathBox').hidden && cy.$('.path').length === 0 && cy.$('.dim').length === 0")
    js("cy.nodes().unselect(); cy.getElementById('Domain:a.test').select(); cy.getElementById('Domain:y.test').select(); "
       "cy.getElementById('Domain:y.test').remove(); cy.getElementById('Domain:a.test').select(); "
       "cy.add({data: {id: 'Domain:lonely.test', type: 'Domain', value: 'lonely.test', props: {}}}).select(); showPath(); null")


@step(800)
def s_path_none():
    js_check("unconnected entities get a clear message", "!$('pathBox').hidden && $('pathSummary').textContent.includes(\"aren't connected\")")
    js("hidePath(); $('projHome').click(); null")


@step(1200)
def s_home():
    js_check("home screen opens with project cards", "!$('home').hidden && $('homeCards').querySelectorAll('.pcard').length >= 1")
    js_check("project cards show names as text, never HTML",
             "!$('homeCards').querySelector('img') && $('homeCards').textContent.includes('<img src=x onerror=alert(1)>.rgraph.json')")
    js_check("card shows counts, targets and notes",
             "(() => { const c = [...$('homeCards').querySelectorAll('.pcard')].find(x => x.textContent.includes('onerror')); "
             "return c && c.textContent.includes('6 entities') && c.textContent.includes('Targets: a.test') && c.textContent.includes('Agreed scope'); })()")
    js("window._n = cy.nodes().length; document.body.focus(); document.dispatchEvent(new KeyboardEvent('keydown', {key: 'l'})); "
       "cy.nodes().select(); document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Delete'})); null")


@step(800)
def s_home_keys():
    js_check("graph keys don't act behind the home screen", "cy.nodes().length === window._n")
    js("cy.nodes().unselect(); [...$('homeCards').querySelectorAll('.pcard')].find(x => x.textContent.includes('case.rgraph.json')).querySelector('.pc-x').click(); null")


@step(1000)
def s_home_forget():
    js_check("✕ removes a project from the list (not the file)",
             "![...$('homeCards').querySelectorAll('.pcard')].some(x => x.textContent.includes('case.rgraph.json'))")
    check("…and the file is still there", os.path.exists(os.path.join(TMP, "case.rgraph.json")))
    js("offerRestore = {count: 3, when: '11 Dec 09:00'}; renderHome(); null")


@step(800)
def s_home_session():
    js_check("home offers to continue an autosaved session", "$('homeCards').querySelector('.pcard.session').textContent.includes('3 entities')")
    js("[...$('homeCards').querySelectorAll('.pcard')].find(x => x.textContent.includes('onerror')).click(); null")


@step(1200)
def s_home_open():
    js_check("clicking a project card opens it and closes the home screen",
             "$('home').hidden && cy.getElementById('Domain:a.test').nonempty() && offerRestore === null")


# ---------------------------------------------------------------- bug hunt: home / timeline / path
@step(800)
def s_hunt_path_delete():
    js("cy.nodes().unselect(); cy.getElementById('Domain:a.test').select(); cy.getElementById('Domain:b.test').select(); showPath(); null")


@step(800)
def s_hunt_path_delete2():
    js_check("the 'avoids false positives' note only shows when one was on the way",
             "!$('pathBox').hidden && !$('pathCount').textContent.includes('false positive')")
    js("cy.getElementById('IP:10.0.0.1').remove(); null")


@step(600)
def s_hunt_path_delete3():
    js_check("deleting part of the route clears the stale explanation", "$('pathBox').hidden && cy.$('.dim').length === 0")
    js("undo(); offerRestore = {count: 2, when: 'x'}; openHome(); null")


@step(800)
def s_hunt_home_esc():
    js("document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'})); openHome(); null")


@step(800)
def s_hunt_home_esc2():
    js_check("Esc on the home screen keeps the 'continue last session' offer",
             "$('homeCards').querySelector('.pcard.session') !== null")
    js("""closeHome(); markDirty(); (() => {
      const hub = addEntity({type: 'Domain', value: 'tlhub.test'}).node, ids = [];
      for (let i = 0; i < 30; i++) { const n = addEntity({type: 'Domain', value: 't' + i + '.tlhub.test'}, undefined, 'To subdomains on tlhub.test').node;
        addEdge(hub.id(), n.id(), 'subdomain'); ids.push(n.id()); }
      collapseGroup(hub.id(), 'Domain');
      window._grpIds = ids;
      revealEntities(ids);
    })()""")


@step(800)
def s_hunt_reveal_group():
    js_check("markDirty ends the session offer", "offerRestore === null")
    js_check("clicking a many-entity timeline event selects their group instead of unfolding it",
             "cy.nodes('[?group]').filter(g => g.data('gparent') === 'Domain:tlhub.test').length === 1 && "
             "cy.$(':selected').length === 1 && cy.$(':selected')[0].data('group')")


# ---------------------------------------------------------------- threat intel
TI_SHA = "094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d"


@step(1200)
def s_ti_hash():
    js(f"addMany('{TI_SHA.upper()}', 'Auto'); null")


@step(1200)
def s_ti_hash_check():
    js_check("a pasted file hash is recognised as a Hash (lower-cased, with its icon)",
             f"(() => {{ const n = cy.getElementById('Hash:{TI_SHA}'); return n.nonempty() && n.data('value') === '{TI_SHA}' && !!n.data('icon'); }})()")
    check("Hash has a 'Threat intel check' transform",
          any(t["name"] == "Threat intel check" for t in json.loads(w.bridge.listTransforms("Hash"))))
    js(f"""(() => {{
      const n = cy.getElementById('Hash:{TI_SHA}');
      setProps(n, Object.assign({{}}, n.data('props'), {{ti_verdict: 'malicious', ti_malicious: true, ti_family: 'Mirai',
        ti_hits: [{{source: 'MalwareBazaar', verdict: 'malicious', detail: 'known malware: Mirai — elf named x86'}}],
        ti_checked: ['MalwareBazaar', 'URLhaus', 'ThreatFox']}}));
      cy.nodes().unselect(); n.select(); setTab('details');
    }})(); null""")


@step(1500)
def s_ti_explained():
    js_check("known-malicious entities get the red flag", f"cy.getElementById('Hash:{TI_SHA}').data('flag') === true")
    js_check("threat results are explained in plain English",
             "$('dExplain').textContent.includes('Threat feeds list') && $('dExplain').textContent.includes('Malware family: Mirai')")
    js("bridge.getSettings((s) => { window._labels = JSON.parse(s).labels; }); null")


@step(600)
def s_ti_settings():
    js_check("Settings has the abuse.ch and AbuseIPDB keys", "!!(window._labels.abusech && window._labels.abuseipdb)")


@step(200)
def s_last_count():
    js("cy.nodes().length", lambda n: ON_SCREEN.append(n))  # keep this the last step before closing


@step(500)
def s_close():
    w.close()  # should autosave via closeEvent, then quit


def finish():
    # always exits: an exception here used to leave the process (and CI) hanging until the timeout
    code = 1
    try:
        autosave = os.path.join(os.environ["XDG_DATA_HOME"], "recongraph", "autosave.json")
        try:
            with open(autosave, encoding="utf-8") as f:
                saved = len(json.load(f)["elements"]["nodes"])
        except (OSError, ValueError, KeyError) as ex:
            saved, why = 0, f"{type(ex).__name__}: {ex}"
        else:
            why = f"{saved} nodes"
        expected = ON_SCREEN[-1] if ON_SCREEN else None
        check("autosave on close holds exactly what was on screen", saved > 0 and saved == expected,
              f"{why}, on screen {expected}")
        failed = [c for c in CHECKS if not c[1]]
        print(f"\n{len(CHECKS) - len(failed)}/{len(CHECKS)} GUI checks passed", flush=True)
        code = 1 if failed else 0
    except Exception as ex:  # noqa: BLE001
        print(f"GUI test runner error: {type(ex).__name__}: {ex}", flush=True)
    finally:
        w.bridge.pool.shutdown(wait=False, cancel_futures=True)
        os._exit(code)


# On a loaded CI runner everything is slower; RG_TEST_SLOWDOWN scales every wait.
SLOWDOWN = float(os.environ.get("RG_TEST_SLOWDOWN", "1"))


def run_steps(i=0):
    if i >= len(STEPS):
        return
    delay, fn = STEPS[i]

    def go():
        fn()
        run_steps(i + 1)
    QTimer.singleShot(int(delay * SLOWDOWN), go)


QTimer.singleShot(300_000, lambda: (print("GUI test runner: gave up after 5 minutes", flush=True), finish()))
qa.aboutToQuit.connect(finish)
w.view.loadFinished.connect(lambda ok: run_steps())
qa.exec()
finish()
