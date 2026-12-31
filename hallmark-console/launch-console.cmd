@echo off
title ALAK Hallmark Console
cd /d "%~dp0"
echo ==========================================================
echo  ALAK — Hallmark Cybersecurity Visualizer
echo ==========================================================
echo Launching standalone zero-dependency Web HUD...
start "" "%~dp0..\visualizers\index.html"
exit
