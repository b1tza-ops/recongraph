#!/usr/bin/env bash
# Removes launchers and commands. Your investigations, settings and cache are kept:
#   ~/.config/recongraph  ~/.local/share/recongraph  ~/.cache/recongraph
set -eu
rm -f "$HOME/.local/bin/recongraph" "$HOME/.local/bin/recongraph-cli" \
      "${XDG_DATA_HOME:-$HOME/.local/share}/applications/recongraph.desktop"
echo "✓ Removed launchers. Delete $(cd "$(dirname "$0")" && pwd)/.venv too if you want."
