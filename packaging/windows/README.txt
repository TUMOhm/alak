ALAK Endpoint Agent (Windows)
======================================

Installed Location:
  C:\Program Files\ALAK Agent\alak-agent.exe

Configuration Directory (when enrolled):
  C:\ProgramData\AlakAgent\appsettings.json

Common Commands (run in PowerShell):
  & "C:\Program Files\ALAK Agent\alak-agent.exe" --status
  & "C:\Program Files\ALAK Agent\alak-agent.exe" --posture-once
  & "C:\Program Files\ALAK Agent\alak-agent.exe" --once
  & "C:\Program Files\ALAK Agent\alak-agent.exe" --help

  Or from the installation directory:
  cd "C:\Program Files\ALAK Agent"
  .\alak-agent.exe --status

Seeing Which Programs Start (run as Administrator):
  Windows records this only when its own process log or Sysmon is on.
  Nothing is turned on unless you choose it:
    --process-log windows   Turn on the Windows process log (event 4688) with
                            command lines. They can contain passwords, and the
                            Security log grows faster.
    --process-log sysmon    Use Sysmon if it is already installed.
  Check with --status.

Updating an Agent That Is Already Installed (run as Administrator):
    .\alak-agent.exe --upgrade
  Keeps its settings and identity, also from 2.x (which was called TumSiemAgent).
  If the new one does not reach the server, the old one is put back.

How to Uninstall:
  - If you used "--process-log windows": first run this as Administrator. It
    puts the earlier Windows settings back, which the MSI does not do:
    & "C:\Program Files\ALAK Agent\alak-agent.exe" --uninstall
  - MSI Installation: Open Windows Settings -> Apps -> Installed Apps ->
    ALAK Endpoint Agent -> Uninstall (or use the Start Menu
    "Uninstall ALAK Agent" shortcut).
  - Scripted / Scheduled-Task Installation only (run as Administrator):
    & "C:\Program Files\AlakAgent\alak-agent.exe" --uninstall
