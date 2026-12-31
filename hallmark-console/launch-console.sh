#!/usr/bin/env bash
# ALAK Hallmark Console Web HUD Launcher (Linux / macOS)
PAGE="$(cd "$(dirname "${BASH_SOURCE[0]}")/../visualizers" && pwd)/index.html"
echo "=========================================================="
echo " ALAK — Hallmark Cybersecurity Visualizer"
echo "=========================================================="
echo "Launching standalone zero-dependency Web HUD..."

if command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$PAGE"
elif command -v open >/dev/null 2>&1; then
    open "$PAGE"
else
    echo "Please open $PAGE in your web browser."
fi
