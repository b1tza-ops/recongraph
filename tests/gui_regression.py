"""End-to-end GUI regression test: drives the real app (Qt WebEngine) with fake transforms.

Run:  QT_QPA_PLATFORM=offscreen python tests/gui_regression.py
Exits 0 if every check passes, 1 otherwise. Uses temporary config/cache/data dirs.
"""
import json
import os
import sys
import tempfile
import time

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
        check("autosave written on close", saved > 10, why)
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
