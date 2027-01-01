ALAK Endpoint Agent (Linux x64)
========================================

Quickstart:
  chmod +x alak-agent
  ./alak-agent --help
  ./alak-agent --status
  ./alak-agent --posture-once

Recommended Enrollment (from Web Console):
  Open ALAK -> Endpoints -> Deploy Agent and run the generated
  Linux one-liner (`curl ... | sudo bash`) to install as systemd unit
  `alak-agent` under /usr/local/bin/alak-agent and /etc/alak-agent/.

Updating an Agent That Is Already Installed:
  sudo ./alak-agent --upgrade
  Keeps its settings and identity, also from 2.x (which was called tum-siem-agent).
  If the new one does not reach the server, the old one is put back.

Uninstall:
  sudo ./alak-agent --uninstall
  (stops/disables `alak-agent` systemd unit and removes installed files)

Runtime Notes:
  - Self-contained .NET 10 binary compiled with InvariantGlobalization=true
    (no .NET runtime or libicu required on minimal distros such as
    debian:bookworm-slim).
