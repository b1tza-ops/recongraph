"""Loads user transforms from ~/.config/recongraph/transforms/*.py

A plugin file just uses the normal decorator:

    from recongraph.model import Entity, TransformResult, transform

    @transform("My lookup", "Domain", "What it does")
    def my_lookup(e: Entity) -> TransformResult:
        r = TransformResult()
        ...
        return r
"""
import importlib.util
import sys
import traceback

from .config import CONFIG_PATH

PLUGIN_DIR = CONFIG_PATH.parent / "transforms"


def load_plugins() -> list[tuple[str, str]]:
    """Returns [(file name, "ok" | error message)]."""
    results = []
    if not PLUGIN_DIR.is_dir():
        return results
    for path in sorted(PLUGIN_DIR.glob("*.py")):
        if path.name.startswith("_"):
            continue
        mod_name = f"recongraph_plugin_{path.stem}"
        try:
            spec = importlib.util.spec_from_file_location(mod_name, path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules[mod_name] = mod
            spec.loader.exec_module(mod)
            results.append((path.name, "ok"))
        except Exception as ex:
            traceback.print_exc()
            results.append((path.name, f"{type(ex).__name__}: {ex}"))
    return results


EXAMPLE = '''"""Example ReconGraph plugin — rename to remove the leading underscore to enable it."""
from recongraph.model import Entity, TransformResult, transform


@transform("Example: to www", "Domain", "Adds www.<domain> (plugin example)")
def to_www(e: Entity) -> TransformResult:
    r = TransformResult()
    if not e.value.startswith("www."):
        r.add("Domain", "www." + e.value, "www variant")
    return r
'''


def ensure_example() -> None:
    try:
        PLUGIN_DIR.mkdir(parents=True, exist_ok=True)
        ex = PLUGIN_DIR / "_example.py"
        if not ex.exists():
            ex.write_text(EXAMPLE)
    except OSError:
        pass
