TUM-OpenSIEM Endpoint Agent (Windows)
======================================

Installed Location:
  C:\Program Files\TUM-OpenSIEM Agent\Tum.Siem.Agent.exe

Configuration Directory (when enrolled):
  C:\ProgramData\TumSiemAgent\appsettings.json

Common Commands (run in PowerShell):
  & "C:\Program Files\TUM-OpenSIEM Agent\Tum.Siem.Agent.exe" --status
  & "C:\Program Files\TUM-OpenSIEM Agent\Tum.Siem.Agent.exe" --posture-once
  & "C:\Program Files\TUM-OpenSIEM Agent\Tum.Siem.Agent.exe" --once
  & "C:\Program Files\TUM-OpenSIEM Agent\Tum.Siem.Agent.exe" --help

  Or from the installation directory:
  cd "C:\Program Files\TUM-OpenSIEM Agent"
  .\Tum.Siem.Agent.exe --status

How to Uninstall:
  - MSI Installation: Open Windows Settings -> Apps -> Installed Apps ->
    TUM-OpenSIEM Endpoint Agent -> Uninstall (or use the Start Menu
    "Uninstall TUM-OpenSIEM Agent" shortcut).
  - Scripted / Scheduled-Task Installation only (run as Administrator):
    & "C:\Program Files\TumSiemAgent\Tum.Siem.Agent.exe" --uninstall
