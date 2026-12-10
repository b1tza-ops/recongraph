"""Monitoring: scheduled re-scan, diff, history, manager lifecycle (no network)."""
import time

import pytest

from recongraph import cache, monitor as mon_mod
from recongraph.model import REGISTRY, TransformResult


@pytest.fixture
def isolate(tmp_path, monkeypatch):
    monkeypatch.setattr(mon_mod, "MONITORS_DIR", tmp_path / "monitors")
    monkeypatch.setattr(cache, "CACHE_PATH", tmp_path / "c.sqlite")
    monkeypatch.setattr(cache, "_conn", None)
    monkeypatch.setattr(mon_mod, "MIN_INTERVAL", 1)  # let tests use short intervals
    yield tmp_path


def fake_transforms(monkeypatch, subs=("www",)):
    def mk(*items, **props):
        def f(e):
            r = TransformResult()
            for i in items:
                r.add(*i)
            r.props.update(props)
            return r
        return f
    for t in ("To mail servers (MX)", "To name servers (NS)", "To TXT / SPF records", "To WHOIS (RDAP)",
              "To TLS certificate", "To IP addresses"):
        if (("Domain", t)) in REGISTRY:
            monkeypatch.setattr(REGISTRY[("Domain", t)], "func", mk())
    monkeypatch.setattr(REGISTRY[("Domain", "To subdomains (cert logs)")], "func",
                        lambda e: mk(*[("Domain", f"{s}.{e.value}", "subdomain") for s in subs])(e))
    monkeypatch.setattr(REGISTRY[("Domain", "To IP addresses")], "func", mk(("IP", "10.0.0.1", "A")))
    monkeypatch.setattr(REGISTRY[("IP", "To ASN & location")], "func", mk(("ASN", "AS1", "x")))
    monkeypatch.setattr(REGISTRY[("Domain", "Check email security")], "func", mk(email_grade="good", email_issues=[]))
    monkeypatch.setattr(REGISTRY[("Domain", "Check subdomain takeover")],
                        "func", lambda e: mk(takeover_risk="dangling")(e) if e.value.startswith("new.") else mk()(e))


def test_run_baseline_then_change(isolate, monkeypatch):
    fake_transforms(monkeypatch, subs=("www",))
    mgr = mon_mod.MonitorManager()
    m = mgr.create("acme", [{"type": "Domain", "value": "acme.test"}], ["footprint"], 3600)
    r1 = m.run_once()
    assert r1.get("baseline") and m.state_path.exists()
    # second run, nothing new
    r2 = m.run_once()
    assert not r2["changed"] and r2["added"] == 0
    # now a new subdomain appears with a flag
    fake_transforms(monkeypatch, subs=("www", "new"))
    m.machines = ["footprint", "security"]
    r3 = m.run_once()
    assert r3["changed"] and r3["added"] >= 1
    assert any("new.acme.test" in d for d in r3["details"])
    assert len(m.history) == 3 and m.state_path.with_suffix(".prev.json").exists()


def test_persistence_and_reload(isolate, monkeypatch):
    fake_transforms(monkeypatch)
    mgr = mon_mod.MonitorManager()
    m = mgr.create("persist", [{"type": "Domain", "value": "x.test"}], ["footprint"], 7200)
    m.run_once()
    mgr2 = mon_mod.MonitorManager()  # fresh load from disk
    assert m.id in mgr2.monitors
    loaded = mgr2.monitors[m.id]
    assert loaded.name == "persist" and loaded.interval == 7200 and len(loaded.history) == 1


def test_update_delete(isolate, monkeypatch):
    fake_transforms(monkeypatch)
    mgr = mon_mod.MonitorManager()
    m = mgr.create("m", [{"type": "Domain", "value": "x.test"}], ["footprint"], 3600)
    mgr.update(m.id, name="renamed", enabled=False, interval=10)
    assert mgr.monitors[m.id].name == "renamed" and not mgr.monitors[m.id].enabled
    assert mgr.monitors[m.id].interval == 10
    sp = m.state_path
    m.run_once()
    assert sp.exists()
    mgr.delete(m.id)
    assert m.id not in mgr.monitors and not m.def_path.exists() and not sp.exists()


def test_min_interval_enforced(isolate, monkeypatch):
    monkeypatch.setattr(mon_mod, "MIN_INTERVAL", 300)
    mgr = mon_mod.MonitorManager()
    m = mgr.create("m", [{"type": "Domain", "value": "x.test"}], ["footprint"], 5)
    assert m.interval == 300


def test_scheduler_fires(isolate, monkeypatch):
    fake_transforms(monkeypatch)
    results = []
    mgr = mon_mod.MonitorManager(on_result=lambda mid, res: results.append((mid, res)))
    m = mgr.create("sched", [{"type": "Domain", "value": "x.test"}], ["footprint"], 300)
    m.next_run = time.time() - 1  # due now
    m.save()
    monkeypatch.setattr(mgr._stop, "wait", lambda t: False)  # don't actually sleep 20s
    # run one loop iteration manually
    now = time.time()
    due = [mm for mm in mgr.monitors.values() if mm.enabled and not mm.running and mm.next_run <= now]
    assert m in due
    mgr._run(m)
    assert results and results[0][0] == m.id and results[0][1].get("baseline")


def test_run_error_does_not_crash(isolate, monkeypatch):
    def boom(e):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(REGISTRY[("Domain", "To IP addresses")], "func", boom)
    for t in ("To mail servers (MX)", "To name servers (NS)", "To TXT / SPF records", "To WHOIS (RDAP)",
              "To TLS certificate", "To subdomains (cert logs)"):
        monkeypatch.setattr(REGISTRY[("Domain", t)], "func", lambda e: TransformResult())
    results = []
    mgr = mon_mod.MonitorManager(on_result=lambda mid, res: results.append(res))
    m = mgr.create("err", [{"type": "Domain", "value": "x.test"}], ["footprint"], 300)
    mgr._run(m)  # engine catches per-transform errors, so this still produces a baseline
    assert results and not m.running
