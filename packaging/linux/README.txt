TUM-OpenSIEM Endpoint Agent (Linux x64)
========================================

Quickstart:
  chmod +x Tum.Siem.Agent
  ./Tum.Siem.Agent --help
  ./Tum.Siem.Agent --status
  ./Tum.Siem.Agent --posture-once

Recommended Enrollment (from Web Console):
  Open TUM-OpenSIEM -> Endpoints -> Deploy Agent and run the generated
  Linux one-liner (`curl ... | sudo bash`) to install as systemd unit
  `tum-siem-agent` under /usr/local/bin/Tum.Siem.Agent and /etc/tum-siem-agent/.

Uninstall:
  sudo ./Tum.Siem.Agent --uninstall
  (stops/disables `tum-siem-agent` systemd unit and removes installed files)

Runtime Notes:
  - Self-contained .NET 10 binary compiled with InvariantGlobalization=true
    (no .NET runtime or libicu required on minimal distros such as
    debian:bookworm-slim).
