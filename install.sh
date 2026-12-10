#!/usr/bin/env bash
# ReconGraph installer: venv + `recongraph` / `recongraph-cli` commands + desktop launcher.
# Re-run any time to update. Undo with ./uninstall.sh
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
VENV="$DIR/.venv"
BIN="$HOME/.local/bin"
APPS="${XDG_DATA_HOME:-$HOME/.local/share}/applications"

echo "→ ReconGraph installer ($DIR)"
command -v python3 >/dev/null || { echo "python3 not found"; exit 1; }
if [ ! -d "$VENV" ]; then
  python3 -m venv "$VENV" || { echo "venv failed — try: sudo apt install python3-venv"; exit 1; }
fi
"$VENV/bin/pip" install -q --upgrade pip
"$VENV/bin/pip" install -q -e "$DIR[gui]"

# In VMs / without a GPU, Qt WebEngine can render a blank window — disable GPU there.
FLAGS=""
if command -v systemd-detect-virt >/dev/null && systemd-detect-virt -q 2>/dev/null; then
  FLAGS="--disable-gpu"
  echo "→ Virtual machine detected: launching with --disable-gpu"
fi

mkdir -p "$BIN" "$APPS"
cat > "$BIN/recongraph" <<SH
#!/usr/bin/env bash
export QTWEBENGINE_CHROMIUM_FLAGS="\${QTWEBENGINE_CHROMIUM_FLAGS:-$FLAGS}"
exec "$VENV/bin/recongraph" "\$@"
SH
ln -sf "$VENV/bin/recongraph-cli" "$BIN/recongraph-cli"
chmod +x "$BIN/recongraph"

cat > "$APPS/recongraph.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=ReconGraph
Comment=OSINT link analysis
Exec=$BIN/recongraph
Icon=$DIR/recongraph/icon.svg
Terminal=false
Categories=Network;Security;Utility;
StartupWMClass=recongraph
DESK
command -v update-desktop-database >/dev/null && update-desktop-database "$APPS" 2>/dev/null || true

echo "✓ Installed."
echo "  App:  'ReconGraph' in your applications menu, or run: recongraph"
echo "  CLI:  recongraph-cli --help"
case ":$PATH:" in *":$BIN:"*) ;; *) echo "  Note: add $BIN to your PATH (e.g. in ~/.bashrc: export PATH=\"\$HOME/.local/bin:\$PATH\")";; esac
