# PyInstaller spec for the ReconGraph desktop app.
# Build from the repo root:  pyinstaller packaging/recongraph.spec
# Produces dist/ReconGraph/ (a self-contained folder with the launcher executable).
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

root = Path(SPECPATH).resolve().parent  # SPECPATH is the spec's own dir (injected by PyInstaller)

datas = [
    (str(root / "recongraph" / "web"), "web"),       # -> _MEIPASS/web   (see _res_base in app.py)
    (str(root / "recongraph" / "icon.svg"), "."),    # -> _MEIPASS/icon.svg
]
# every transform module, so the @transform decorators all run and register
hiddenimports = collect_submodules("recongraph.transforms")

a = Analysis(
    [str(root / "packaging" / "launch_gui.py")],
    pathex=[str(root)],
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=["tkinter", "matplotlib", "numpy", "PIL", "pytest"],  # not used at runtime; keeps the bundle smaller
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="ReconGraph",
    console=False,  # GUI app: no console window on Windows
    icon=str(root / "assets" / ("recongraph.ico" if sys.platform == "win32" else "recongraph.png")),
)
coll = COLLECT(exe, a.binaries, a.datas, name="ReconGraph")
