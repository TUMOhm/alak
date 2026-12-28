TUM-OpenSIEM Endpoint Agent (Windows)
======================================

Installed Location:
  C:\Program Files\TUM-OpenSIEM Agent\Tum.Siem.Agent.exe

Configuration Directory (when enrolled):
  C:\ProgramData\TumSiemAgent\appsettings.json

Common Commands (run in PowerShell or Terminal):
  Tum.Siem.Agent.exe --status         Show installation and service/task status
  Tum.Siem.Agent.exe --posture-once   Run a one-shot OS security posture check
  Tum.Siem.Agent.exe --once           Run a one-shot telemetry and FIM check
  Tum.Siem.Agent.exe --help           Show all CLI flags and environment variables

How to Uninstall:
  1. Open Windows Settings -> Apps -> Installed Apps ->
     TUM-OpenSIEM Endpoint Agent -> Uninstall.
  2. Or run as Administrator:
     "C:\Program Files\TUM-OpenSIEM Agent\Tum.Siem.Agent.exe" --uninstall
