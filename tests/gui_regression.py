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
from recongraph import report  # noqa: E402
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
fake("To subdomains (cert logs)", "Domain",
     lambda e: mk(*[("Domain", f"s{i}.{e.value}", "subdomain") for i in range(12)])(e))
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
w.bridge.screenshot = lambda url: w.bridge.screenshotDone.emit(url, _TINY_JPEG, "")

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


@step(500)
def s_close():
    w.close()  # should autosave via closeEvent, then quit


def finish():
    autosave = os.path.join(os.environ["XDG_DATA_HOME"], "recongraph", "autosave.json")
    check("autosave written on close", os.path.exists(autosave) and
          len(json.load(open(autosave))["elements"]["nodes"]) > 10)
    failed = [c for c in CHECKS if not c[1]]
    print(f"\n{len(CHECKS) - len(failed)}/{len(CHECKS)} GUI checks passed", flush=True)
    w.bridge.pool.shutdown(wait=False, cancel_futures=True)
    os._exit(1 if failed else 0)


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


qa.aboutToQuit.connect(finish)
w.view.loadFinished.connect(lambda ok: run_steps())
qa.exec()
finish()
