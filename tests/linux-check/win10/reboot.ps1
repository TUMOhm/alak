param([switch]$Before)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; $B = 'http://127.0.0.1:5200'
function Agent { Get-CimInstance Win32_Process -Filter "Name='Tum.Siem.Agent.exe'" }
if ($Before) {
  $T = (Invoke-RestMethod "$B/api/auth/login" -Method Post -ContentType application/json -Body (@{ username = 'admin'; password = $env:TUM_ADMIN_PASSWORD } | ConvertTo-Json)).token
  $C = (Invoke-RestMethod "$B/api/agents/enroll" -Method Post -Headers @{ Authorization = "Bearer $T" } -ContentType application/json -Body '{"hostname":"windows-test","osPlatform":"windows"}').windowsInstallCommand
  [IO.File]::WriteAllText('C:\t\install3.ps1', $C); powershell -NoProfile -ExecutionPolicy Bypass -File C:\t\install3.ps1; Start-Sleep 5
  Write-Host "installed before the restart: code $LASTEXITCODE, process $((Agent).ProcessId)"; exit
}
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
foreach ($i in 1..60) { $p = Agent; if ($p) { break }; Start-Sleep 2 }
if ($p) { Write-Host "ok   the agent starts by itself after a restart ($([int]($p.CreationDate - $boot).TotalSeconds) s after boot, as $((Invoke-CimMethod $p -MethodName GetOwner).User))" } else { Write-Host 'FAIL the agent did not start after the restart'; Get-ScheduledTaskInfo TumSiemAgent | Out-String | Write-Host }
