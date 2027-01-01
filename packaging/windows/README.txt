ALAK Endpoint Agent (Windows)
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

Seeing Which Programs Start (run as Administrator):
  Windows records this only when its own process log or Sysmon is on.
  Nothing is turned on unless you choose it:
    --process-log windows   Turn on the Windows process log (event 4688) with
                            command lines. They can contain passwords, and the
                            Security log grows faster.
    --process-log sysmon    Use Sysmon if it is already installed.
  Check with --status.

How to Uninstall:
  - If you used "--process-log windows": first run this as Administrator. It
    puts the earlier Windows settings back, which the MSI does not do:
    & "C:\Program Files\TUM-OpenSIEM Agent\Tum.Siem.Agent.exe" --uninstall
  - MSI Installation: Open Windows Settings -> Apps -> Installed Apps ->
    ALAK Endpoint Agent -> Uninstall (or use the Start Menu
    "Uninstall ALAK Agent" shortcut).
  - Scripted / Scheduled-Task Installation only (run as Administrator):
    & "C:\Program Files\TumSiemAgent\Tum.Siem.Agent.exe" --uninstall
