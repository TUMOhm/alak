> [!WARNING]
> **Status: `DEPRECATED` (Legacy Package References — [`RFC-DOCS-001`](RFC-DOCS-001.md))**  
> This historical document references legacy offline bundle paths (`tum-opensiem-appliance-offline.tar.gz`) and early v2.0.0 specifications that no longer reflect the active repository structure.  
> Please use the current verified guides instead: [`README.md`](../README.md) · [`DEVELOPMENT_SETUP.md`](development/DEVELOPMENT_SETUP.md) · [`docker-compose.yml`](../docker-compose.yml) · [`deploy/helm/tum-opensiem/`](../deploy/helm/tum-opensiem/)

# TUM-OpenSIEM: Installation & Operations Guide (Historical)

## Which File Should I Download?

| Use Case | Download / Command | Notes |
| :--- | :--- | :--- |
| **Server (Recommended)** | `docker compose up -d` | No manual file download needed |
| **Kubernetes** | `tum-opensiem-<ver>.tgz` | Helm chart package |
| **Standalone Linux Server** | `tum-opensiem-server-<ver>-linux-x64.tar.gz` | Linux x64 server archive (requires .NET 10 ASP.NET Runtime, `libicu` and OpenSSL 3 or 1.1 (`libssl`) on the system; Fedora 45: install `openssl3-libs`) |
| **Windows Agent (Recommended)** | `tum-siem-agent-<ver>-win-x64.msi` | Installs to Program Files, adds Windows Installed Apps entry + 1-click Uninstall |
| **Windows Agent (CLI Portable)** | `tum-siem-agent-<ver>-win-x64.exe` | Single-file CLI executable (supports `--status`, `--process-log`, `--uninstall`, `--help`) |
| **Linux Agent** | `tum-siem-agent-<ver>-linux-x64.tar.gz` | Self-contained Linux x64 agent (`InvariantGlobalization=true`, no `libicu` required; includes quickstart `README.txt`) |
| **Verification / SBOM only (do not install)** | `SHA256SUMS.txt`, `IMAGE_DIGEST.txt`, `agent-manifest.json`, `proof-manifest.json` (from v2.2.0), `*.cdx.json` | Checksums, image digest, agent manifest, test proof with a link to its CI run, CycloneDX SBOMs |

### Windows agent: seeing which programs start

Windows records program starts only when its own process log (Security event 4688) or Sysmon is on. The enrollment command from the console asks which one to use; nothing is turned on without your answer:

| Answer | What happens |
| :--- | :--- |
| **1. Windows' own process log** | Turns on the audit subcategory "Process Creation" and the command line in event 4688. The earlier values are saved first. |
| **2. Sysmon** | Changes nothing. The agent reads Sysmon if it is already installed. ALAK never downloads it; get it from [Microsoft Sysinternals](https://learn.microsoft.com/sysinternals/downloads/sysmon). |
| **3. Neither** (also Enter) | Changes nothing. |

- **Passwords:** command lines can contain passwords. They are written to the Security log as they are. The agent masks those it recognises before it sends the event to ALAK; it cannot recognise every form.
- **Log size:** the Security log grows faster. When it is full, Windows by default overwrites the oldest events; make the log larger if you need to keep them longer on the computer.
- **Unattended install:** set `$env:ALAK_AGENT_PROCESS_LOG` to `windows`, `sysmon` or `none` before the enrollment command. Without it nothing is changed. Set it also when a script runs the command in a visible window, because the question would wait for an answer there.
- **Later:** run `Tum.Siem.Agent.exe --process-log windows` (or `sysmon`) as Administrator. The `.msi` does not ask; use this command after it.
- **Check:** `Tum.Siem.Agent.exe --status` as Administrator shows whether program starts are visible, and through what.
- **Group Policy:** a policy can turn the setting off again at its next refresh. The agent warns when it finds one; in that case turn on "Audit Process Creation" and "Include command line in process creation events" in the policy.
- **Uninstall:** `Tum.Siem.Agent.exe --uninstall` puts back only what was changed here. If Group Policy has turned the process log on since, it leaves the settings alone. Windows Installed Apps does not do that, so run `--uninstall` first if you installed the `.msi`.

---

**Product**: TUM-OpenSIEM Enterprise Appliance v2.0.0  
**Target Environments**: Windows 10/11 x64, Linux (Ubuntu 22.04 LTS / RHEL 9), Kubernetes 1.28+  
**Air-Gap Ready**: Offline bundle `tum-opensiem-appliance-offline.tar.gz` included

---

## 1. Prerequisites

### For Windows Desktop Operator App:
- Windows 10 / 11 64-bit or Windows Server 2022
- 4 GB RAM minimum (8 GB recommended)
- 1 GB free disk space
- No local runtime (.NET or Node.js) required — self-contained runtime included

### For Standalone Hallmark Web HUD:
- Any modern web browser (Edge, Chrome, Firefox, Safari)
- Zero external runtime, library, or internet dependencies

### For Docker Appliance:
- Docker Engine 24.0+ or Podman 4.5+ with Docker Compose v2.20+
- 8 GB RAM minimum (16 GB for high-EPS production)
- Ports 5200, 514 (UDP/TCP), 8123, 9000 available

### For Kubernetes (Helm):
- Kubernetes cluster v1.28+
- Helm v3.12+
- Persistent Volume Claim (PVC) support (Default: 50 Gi)

---

## 2. Deployment Instructions

### Method 1: Standalone Hallmark Console Web HUD (Instant Zero-Dependency)
To immediately visualize security events and telemetry without installing any software or services:
1. Navigate to `hallmark-console/`:
   ```cmd
   cd D:\TUM\setup-product\tum-socs\hallmark-console
   ```
2. Double-click `launch-console.cmd` or run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\launch-console.ps1
   ```
3. The dark-theme cybersecurity visualizer opens immediately in your default browser.

---

### Method 2: Standalone Windows Operator Desktop Application
For full-featured desktop operations:
1. Navigate to `desktop-app/`:
   ```powershell
   cd D:\TUM\setup-product\tum-socs\desktop-app
   ```
2. Optional: Run shortcut setup:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install-desktop.ps1
   ```
3. Launch the desktop application:
   ```cmd
   launch-desktop.cmd
   ```
   or double-click `TUM-OpenSIEM.exe`.

---

### Method 3: All-in-One Docker Container Appliance
Deploy the complete SIEM engine with ClickHouse columnar storage on a server or workstation:

#### A. Online Deployment (with Docker active):
1. Navigate to `docker-appliance/`:
   ```powershell
   cd D:\TUM\setup-product\tum-socs\docker-appliance
   ```
2. Run the startup script:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\start-appliance.ps1
   ```
   (On Linux/macOS: `./start-appliance.sh` or `docker compose up -d`)

3. Verify cluster status:
   ```bash
   docker compose ps
   curl http://localhost:5200/health
   curl http://localhost:8123/ping
   ```

#### B. Air-Gapped / Sovereign Offline Deployment:
1. Transfer `tum-opensiem-appliance-offline.tar.gz` to the target server.
2. Unpack the offline archive:
   ```bash
   tar -xzvf tum-opensiem-appliance-offline.tar.gz -C /opt/tum-opensiem
   cd /opt/tum-opensiem
   ```
3. Start the appliance:
   ```bash
   docker compose up -d
   ```

---

### Method 4: Enterprise Kubernetes Deployment (Helm v3)
Deploy into an enterprise Kubernetes cluster:
```bash
cd D:/TUM/setup-product/tum-socs/helm
helm upgrade --install tum-opensiem ./tum-opensiem \
  --namespace tum-security \
  --create-namespace \
  --set clickhouse.persistence.size=100Gi
```

---

## 3. High-Throughput Ingestion Verification & Stress Testing

To simulate 50,000 EPS sustained ingestion against the appliance:
```powershell
cd D:\TUM\setup-product\tum-socs\stress-test
node stress-test-50k-eps.mjs --target http://localhost:5200 --eps 50000 --duration 60s
```

For 24-hour endurance testing:
```powershell
powershell -ExecutionPolicy Bypass -File .\run-24h-stress-test.ps1
```

---

## 4. Troubleshooting & Diagnostics

- **Port 514 Permission Denied on Linux**: Binding to privileged port 514 requires `CAP_NET_BIND_SERVICE`. If running non-root without Docker, configure `setcap 'cap_net_bind_service=+ep' Tum.Siem.Server` or map to port 1514.
- **ClickHouse Healthcheck Timing**: The `clickhouse` container takes 5–8 seconds to initialize data directories on initial cold start. The Compose file includes `condition: service_healthy` so `tum-siem-appliance` starts only after ClickHouse is ready.
- **WORM Ledger Storage**: Verify disk storage for WORM audit logs is mounted to persistent volumes (`tum_worm_storage` volume).
