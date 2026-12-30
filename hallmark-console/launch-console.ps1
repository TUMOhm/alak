# ALAK Hallmark Console Web HUD Launcher
$htmlPath = Join-Path $PSScriptRoot "..\visualizers\index.html"
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " ALAK - Standalone Console [OFFLINE_PREVIEW]" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Launching standalone Web HUD..." -ForegroundColor Cyan
Start-Process $htmlPath
Write-Host "[PASS] Console opened in default browser." -ForegroundColor Green
