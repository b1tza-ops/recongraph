"""ReconGraph command line — scan, monitor and diff without the GUI.

  recongraph-cli scan example.com 1.2.3.4 -m footprint -m security -o out.json --report out.html
  recongraph-cli monitor example.com --state ~/recon/example.json --report ~/recon/latest.html
  recongraph-cli diff old.json new.json
  recongraph-cli transforms Domain
  recongraph-cli run "To IP addresses" example.com
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

from . import __version__, report
from .engine import MACHINE_SPECS, MACHINES, Engine, Graph, diff, flag_reasons, is_flagged
from .model import ENTITY_TYPES, REGISTRY, Entity, guess_type, invalid_reason, run_transform, transforms_for

TTY = sys.stdout.isatty()


def c(text: str, color: str) -> str:
    codes = {"red": 31, "green": 32, "yellow": 33, "blue": 34, "grey": 90, "bold": 1}
    return f"\033[{codes[color]}m{text}\033[0m" if TTY else text


def read_targets(args) -> list[str]:
    targets = list(args.targets or [])
    if getattr(args, "file", None):
        targets += [x.strip() for x in Path(args.file).read_text().split() if x.strip()]
    if not targets and not sys.stdin.isatty():
        targets += [x.strip() for x in sys.stdin.read().split() if x.strip()]
    if not targets:
        sys.exit("No targets given (args, -f FILE, or stdin)")
    return list(dict.fromkeys(targets))


def default_machines(etype: str) -> list[str]:
    return {"Domain": ["footprint"], "IP": ["ip"], "URL": ["site"]}.get(etype, ["all"])


def scan(targets: list[str], machines: list[str] | None, use_cache: bool, quiet: bool,
         graph: Graph | None = None) -> Engine:
    def ev(level, msg):
        if not quiet:
            print(c("  ✗ " + msg, "red") if level == "error" else c("  · " + msg, "grey"), file=sys.stderr)
    eng = Engine(graph, use_cache=use_cache, on_event=ev)
    valid = [t for t in targets if not invalid_reason(guess_type(t), Entity(guess_type(t), t).value)]
    if not valid:
        for t in targets:
            print(c(f"  {t!r}: {invalid_reason(guess_type(t), Entity(guess_type(t), t).value)}", "yellow"), file=sys.stderr)
        sys.exit("recongraph-cli: no valid targets to scan")
    for t in targets:
        etype = guess_type(t)
        why = invalid_reason(etype, Entity(etype, t).value)
        if why:
            print(c(f"  skipping {t!r}: {why}", "yellow"), file=sys.stderr)
            continue
        nid = eng.g.add(etype, t)
        value = eng.g.nodes[nid]["value"]
        for m in machines or default_machines(etype):
            if m == "all":
                print(c(f"▶ all transforms → {value}", "blue"), file=sys.stderr)
                eng.all_free(nid)
                continue
            want, fn = MACHINES[m]
            if want != etype:
                print(c(f"  (skipping {m}: needs a {want}, {value} is a {etype})", "yellow"), file=sys.stderr)
                continue
            print(c(f"▶ {m} → {value}", "blue"), file=sys.stderr)
            fn(eng, nid)
    return eng


def summarise(g: Graph) -> None:
    counts: dict[str, int] = {}
    for n in g.nodes.values():
        counts[n["type"]] = counts.get(n["type"], 0) + 1
    print(c("\nEntities: ", "bold") + ", ".join(f"{v} {k}" for k, v in sorted(counts.items(), key=lambda x: -x[1])))
    flagged = [n for n in g.nodes.values() if is_flagged(n["props"])]
    if flagged:
        print(c(f"\n⚑ {len(flagged)} flagged:", "red"))
        for n in flagged:
            for reason in flag_reasons(n["props"]):
                print(f"  {c(n['value'], 'bold')}  {reason}")
    else:
        print(c("\nNothing flagged.", "green"))


def write_outputs(g: Graph, args) -> None:
    if getattr(args, "output", None):
        g.save(args.output)
        print(c(f"Saved graph → {args.output}  (open it in the app)", "green"))
    if getattr(args, "report", None):
        Path(args.report).write_text(report.build(g.to_json()), encoding="utf-8")
        print(c(f"Saved report → {args.report}", "green"))
    if getattr(args, "csv", None):
        from .csvexport import graph_to_csv
        Path(args.csv).write_text(graph_to_csv(g.to_json()), encoding="utf-8", newline="")
        print(c(f"Saved CSV → {args.csv}", "green"))


def print_diff(d: dict, title: str) -> bool:
    changed = bool(d["added"] or d["gone"] or d["newly_flagged"])
    print(c(f"\n=== {title} ===", "bold"))
    if not changed:
        print(c("No changes.", "green"))
        return False
    if d["added"]:
        print(c(f"+ {len(d['added'])} new:", "yellow"))
        for n in sorted(d["added"], key=lambda x: (x["type"], x["value"]))[:200]:
            print(f"  + {n['type']:<12} {n['value']}")
    if d["gone"]:
        print(c(f"- {len(d['gone'])} gone:", "grey"))
        for n in sorted(d["gone"], key=lambda x: (x["type"], x["value"]))[:200]:
            print(f"  - {n['type']:<12} {n['value']}")
    if d["newly_flagged"]:
        print(c(f"⚑ {len(d['newly_flagged'])} newly flagged:", "red"))
        for n in d["newly_flagged"]:
            print(f"  ⚑ {n['value']}: " + "; ".join(flag_reasons(n["props"])))
    return True


# ---------------- commands ----------------

ACTIVE_MACHINES = {k for k, v in MACHINE_SPECS.items() if v.get("active")}


def confirm_active(machines, assume_yes: bool) -> None:
    from . import config
    if not ACTIVE_MACHINES & set(machines or []) or config.scope() or assume_yes:
        return
    msg = ("Active machines (" + ", ".join(sorted(ACTIVE_MACHINES & set(machines))) +
           ") send traffic directly to the targets and no scope is set.\n"
           "Only continue for systems you own or are authorised to test.")
    if not sys.stdin.isatty():
        sys.exit(msg + "\nRefusing in a non-interactive run: set a scope (recongraph-cli scope …) or pass --yes.")
    if input(c(msg, "yellow") + "\nContinue? [y/N] ").strip().lower() != "y":
        sys.exit("Aborted.")


def cmd_scan(args):
    t0 = time.time()
    confirm_active(args.machine, args.yes)
    eng = scan(read_targets(args), args.machine, not args.no_cache, args.quiet)
    summarise(eng.g)
    if eng.errors:
        print(c(f"\n{len(eng.errors)} transform error(s) (see above)", "yellow"))
    print(c(f"Done in {time.time() - t0:.1f}s", "grey"))
    write_outputs(eng.g, args)


def cmd_monitor(args):
    confirm_active(args.machine, args.yes)
    state = Path(args.state).expanduser()
    state.parent.mkdir(parents=True, exist_ok=True)  # fail now, not after a long scan
    if not os.access(state.parent, os.W_OK):
        raise PermissionError(13, "Permission denied", str(state.parent))
    old = Graph.load(state) if state.exists() else None
    eng = scan(read_targets(args), args.machine or ["footprint", "security"], use_cache=False, quiet=args.quiet)
    changed = False
    if old is None:
        print(c(f"\nFirst run — baseline saved to {state}", "green"))
        summarise(eng.g)
    else:
        changed = print_diff(diff(old, eng.g), f"Changes since {datetime.fromtimestamp(state.stat().st_mtime):%d %b %Y %H:%M}")
        state.replace(state.with_suffix(".prev.json"))
    state.parent.mkdir(parents=True, exist_ok=True)
    eng.g.save(state)
    write_outputs(eng.g, args)
    if changed and args.fail_on_change:
        sys.exit(3)


def cmd_diff(args):
    changed = print_diff(diff(Graph.load(args.old), Graph.load(args.new)), f"{args.old} → {args.new}")
    if changed and args.fail_on_change:
        sys.exit(3)


def cmd_scope(args):
    from . import config
    if args.clear:
        config.save({**config.load(), "scope": []})
    elif args.entries:
        config.save({**config.load(), "scope": args.entries})
    s = config.scope()
    print("Scope: " + (", ".join(s) if s else c("(empty — active transforms are not restricted)", "yellow")))


def cmd_transforms(args):
    from . import config
    types = [args.type] if args.type else ENTITY_TYPES
    for t in types:
        ts = transforms_for(t)
        if not ts:
            continue
        print(c(t, "bold"))
        for x in ts:
            key = "" if not x.needs_key else (c(" [key set]", "green") if config.has_key(x.needs_key)
                                              else c(f" [needs {x.needs_key} key]", "yellow"))
            act = c(" [active, scoped]", "red") if x.active else ""
            print(f"  {x.name:<36} {c(x.description, 'grey')}{key}{act}")
    print(c("\nMachines: " + ", ".join(f"{k} ({v[0]})" for k, v in MACHINES.items()) + ", all", "grey"))


def cmd_run(args):
    etype = args.type or guess_type(args.target)
    if (etype, args.transform) not in REGISTRY:
        sys.exit(f"No transform '{args.transform}' for {etype}. Try: recongraph-cli transforms {etype}")
    try:
        res = run_transform(args.transform, Entity(etype, args.target))
    except (RuntimeError, ValueError, KeyError) as ex:  # network errors, out of scope, missing API key…
        sys.exit(f"recongraph-cli: {args.transform} failed: {ex}")
    print(json.dumps({"props": res.props, "results": [
        {"type": e.type, "value": e.value, "link": lbl, "props": e.props} for e, lbl in res.children]},
        indent=2, default=str))


def cmd_external_inventory(args):
    from .external_tools import installed_tools, tool_inventory
    print(json.dumps(tool_inventory() if args.details else installed_tools(), indent=2))


def cmd_external_history(args):
    from . import import_history
    if args.clear:
        import_history.clear()
    print(json.dumps(import_history.recent(args.limit), indent=2))


def cmd_assessment(args):
    from . import assessment, import_history
    import sqlite3

    try:
        graph = json.loads(Path(args.graph).read_text(encoding="utf-8"))
        summary = assessment.summarize(graph)
    except (ValueError, TypeError, KeyError, AttributeError) as ex:
        sys.exit(f"recongraph-cli: unable to assess graph: {ex}")
    if args.local_model is not None:
        from .local_analysis import analyze

        try:
            print(analyze(summary, args.local_model))
        except ValueError as ex:
            sys.exit(f"recongraph-cli: {ex}")
    elif args.brief:
        print(assessment.analysis_brief(summary))
    else:
        payload = {"assessment": summary}
        if args.save:
            try:
                import_history.record_assessment(summary)
            except (OSError, sqlite3.Error):
                sys.exit("recongraph-cli: unable to save assessment snapshot")
            payload["saved"] = True
        try:
            payload["history"] = import_history.overview()
        except (OSError, sqlite3.Error):
            payload["history_error"] = "Local assessment history unavailable"
        print(json.dumps(payload, indent=2))


def cmd_external_lab(args):
    from .external_tools import LAB_TARGET, apply_import, replay_lab

    result = replay_lab(args.source)
    graph = Graph()
    apply_import(graph, LAB_TARGET, result)
    print(json.dumps(result.props["external_import"]))
    write_outputs(graph, args)


def cmd_external_import(args):
    from .external_tools import apply_import, import_report
    def show_progress(stage, done, total):
        detail = f" ({done}/{total})" if total else ""
        print(f"{stage}{detail}", file=sys.stderr)

    try:
        result = import_report(args.source, args.input, args.target,
                               progress=show_progress if args.progress else None)
        graph = Graph.load(args.graph) if args.graph else Graph()
        apply_import(graph, args.target, result)
    except (ValueError, TypeError, KeyError) as ex:
        sys.exit(f"recongraph-cli: external import failed: {ex}")
    print(json.dumps(result.props["external_import"]))
    write_outputs(graph, args)
    from . import import_history
    import sqlite3
    try:
        import_history.record(result.props["external_import"])
    except (OSError, sqlite3.Error):
        print("Warning: unable to record local import history", file=sys.stderr)


def main(argv=None):
    p = argparse.ArgumentParser(prog="recongraph-cli", description="ReconGraph headless OSINT scanner")
    p.add_argument("--version", action="version", version=f"ReconGraph {__version__} by b1tza")
    sub = p.add_subparsers(dest="cmd", required=True)

    def outputs(sp):
        sp.add_argument("-o", "--output", help="save graph JSON (opens in the app)")
        sp.add_argument("--report", help="save HTML report")
        sp.add_argument("--csv", help="save CSV of entities")
        sp.add_argument("-q", "--quiet", action="store_true", help="hide per-transform progress")

    sp = sub.add_parser("scan", help="run machines on targets")
    sp.add_argument("targets", nargs="*")
    sp.add_argument("-f", "--file", help="file of targets, one per line")
    sp.add_argument("-m", "--machine", action="append", choices=list(MACHINES) + ["all"],
                    help="machine(s) to run; default picks by type (Domain→footprint, IP→ip, URL→site)")
    sp.add_argument("--no-cache", action="store_true", help="ignore cached results")
    sp.add_argument("-y", "--yes", action="store_true", help="don't ask before active machines when no scope is set")
    outputs(sp)
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("monitor", help="scan fresh, diff against last run, update state (for cron)")
    sp.add_argument("targets", nargs="*")
    sp.add_argument("-f", "--file")
    sp.add_argument("--state", required=True, help="state file (graph JSON) kept between runs")
    sp.add_argument("-m", "--machine", action="append", choices=list(MACHINES) + ["all"],
                    help="default: footprint + security")
    sp.add_argument("--fail-on-change", action="store_true", help="exit code 3 when something changed")
    sp.add_argument("-y", "--yes", action="store_true", help="don't ask before active machines when no scope is set")
    outputs(sp)
    sp.set_defaults(func=cmd_monitor)

    sp = sub.add_parser("scope", help="show or set the scope used by active transforms")
    sp.add_argument("entries", nargs="*", help="domains / IPs / CIDRs; replaces the current scope")
    sp.add_argument("--clear", action="store_true")
    sp.set_defaults(func=cmd_scope)

    sp = sub.add_parser("diff", help="compare two saved graphs")
    sp.add_argument("old")
    sp.add_argument("new")
    sp.add_argument("--fail-on-change", action="store_true")
    sp.set_defaults(func=cmd_diff)

    sp = sub.add_parser("transforms", help="list transforms")
    sp.add_argument("type", nargs="?", choices=ENTITY_TYPES)
    sp.set_defaults(func=cmd_transforms)

    sp = sub.add_parser("run", help="run a single transform and print JSON")
    sp.add_argument("transform")
    sp.add_argument("target")
    sp.add_argument("-t", "--type", choices=ENTITY_TYPES)
    sp.set_defaults(func=cmd_run)

    sp = sub.add_parser("assessment", help="summarise defensive findings from a saved graph")
    sp.add_argument("graph", help="saved ReconGraph JSON")
    analysis = sp.add_mutually_exclusive_group()
    analysis.add_argument("--save", action="store_true", help="save this assessment's counts in local history")
    analysis.add_argument("--brief", action="store_true", help="print an aggregate-only AI brief for manual review")
    analysis.add_argument("--local-model", metavar="MODEL", help="request defensive advice from a local Ollama model")
    sp.set_defaults(func=cmd_assessment)

    sp = sub.add_parser("external", help="inspect installed tools or import existing reports offline")
    ext = sp.add_subparsers(dest="external_command", required=True)
    inventory = ext.add_parser("inventory", help="list available external binaries without running them")
    inventory.add_argument("--details", action="store_true", help="show supported report formats")
    inventory.set_defaults(func=cmd_external_inventory)
    history = ext.add_parser("history", help="show local report import history")
    history.add_argument("--limit", type=int, default=50)
    history.add_argument("--clear", action="store_true", help="delete local import history")
    history.set_defaults(func=cmd_external_history)
    from .external_tools import REPORT_ADAPTERS
    lab = ext.add_parser("replay-lab", help="replay a bundled synthetic report into a new graph")
    lab.add_argument("source", choices=list(REPORT_ADAPTERS))
    lab.add_argument("-o", "--output", required=True, help="save the lab graph")
    lab.set_defaults(func=cmd_external_lab)
    for source in REPORT_ADAPTERS:
        imp = ext.add_parser("import-" + source, help="import an existing " + source + " report")
        imp.add_argument("input", help="existing report file")
        imp.add_argument("--target", required=True, help="explicit scoped HTTP(S) origin")
        imp.add_argument("--graph", help="existing graph to merge into")
        imp.add_argument("-o", "--output", required=True, help="save graph JSON")
        imp.add_argument("--report", help="save HTML report")
        imp.add_argument("--csv", help="save CSV of entities")
        imp.add_argument("--progress", action="store_true", help="show import progress on stderr")
        imp.set_defaults(func=cmd_external_import, source=source)

    from . import plugins
    plugins.load_plugins()
    args = p.parse_args(argv)
    try:
        args.func(args)
    except KeyboardInterrupt:
        sys.exit(130)
    except FileNotFoundError as ex:
        sys.exit(f"recongraph-cli: file not found: {ex.filename}")
    except PermissionError as ex:
        sys.exit(f"recongraph-cli: permission denied: {ex.filename}")
    except IsADirectoryError as ex:
        sys.exit(f"recongraph-cli: expected a file but got a folder: {ex.filename}")
    except OSError as ex:
        sys.exit(f"recongraph-cli: {ex.strerror or ex}: {getattr(ex, 'filename', '') or ''}")
    except json.JSONDecodeError as ex:
        sys.exit(f"recongraph-cli: that file isn't valid JSON ({ex.msg}, line {ex.lineno})")


if __name__ == "__main__":
    main()
