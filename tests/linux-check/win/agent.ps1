# Throwaway: the Windows agent of the release rehearsal on real Windows: the console's one-line installer, real failed
# sign-ins over the network, a changed file, a restart of the task, uninstall, then the MSI.
$ErrorActionPreference = 'Stop'; $script:Failed = 0
function Check($What, $Ok) { if ($Ok) { Write-Host "ok   $What" } else { Write-Host "FAIL $What"; $script:Failed = 1 } }
$W = Join-Path $env:RUNNER_TEMP 'w'; New-Item -ItemType Directory -Force "$W\dl" | Out-Null
$A = $env:ASSETS; Copy-Item "$A\tum-siem-agent-2.1.2-win-x64.exe" "$W\dl"
$m = Get-Content "$A\agent-manifest.json" -Raw | ConvertFrom-Json
foreach ($p in $m.artifacts.PSObject.Properties) { $p.Value.url = 'https://siem.test/dl/' + ($p.Value.url -split '/')[-1] }
[IO.File]::WriteAllText("$W\manifest.json", ($m | ConvertTo-Json -Depth 5))
Add-Content "$env:SystemRoot\System32\drivers\etc\hosts" "`n127.0.0.1 siem.test"
[IO.File]::WriteAllText("$W\Caddyfile", "{`n skip_install_trust`n auto_https disable_redirects`n}`nsiem.test {`n tls internal`n handle_path /dl/* {`n  root * `"$($W -replace '\\','/')/dl`"`n  file_server`n }`n handle {`n  reverse_proxy 127.0.0.1:5200`n }`n}`n")
Invoke-WebRequest 'https://github.com/caddyserver/caddy/releases/download/v2.10.2/caddy_2.10.2_windows_amd64.zip' -OutFile "$W\caddy.zip"; Expand-Archive "$W\caddy.zip" "$W\caddy"
Start-Process "$W\caddy\caddy.exe" -ArgumentList "run --config `"$W\Caddyfile`" --adapter caddyfile" -RedirectStandardError "$W\caddy.log" -WindowStyle Hidden
Get-CimInstance Win32_OperatingSystem | ForEach-Object { Write-Host "$($_.Caption) $($_.Version) $($_.OSArchitecture)" }
$env:ASPNETCORE_ENVIRONMENT = 'Production'; $env:ASPNETCORE_URLS = 'http://127.0.0.1:5200'; $env:Siem__PublicBaseUrl = 'https://siem.test'
$env:Siem__Agent__ReleaseManifestPath = "$W\manifest.json"; $env:Siem__StorageDirectory = "$W\data"; $env:Siem__Syslog__UdpPort = '5514'; $env:Siem__Syslog__TcpPort = '5514'
Start-Process dotnet -ArgumentList 'Tum.Siem.Server.dll' -WorkingDirectory $env:SERVER -RedirectStandardOutput "$W\server.log" -RedirectStandardError "$W\server.err" -WindowStyle Hidden
foreach ($i in 1..60) { try { Invoke-RestMethod http://127.0.0.1:5200/health | Out-Null; break } catch { Start-Sleep 1 } }
$B = 'http://127.0.0.1:5200'
$T = (Invoke-RestMethod "$B/api/auth/login" -Method Post -ContentType application/json -Body (@{ username = 'admin'; password = $env:TUM_ADMIN_PASSWORD } | ConvertTo-Json)).token
$H = @{ Authorization = "Bearer $T" }; Check 'the server runs on Windows and signs in' ([bool]$T)
foreach ($i in 1..20) { if (Test-Path "$env:APPDATA\Caddy\pki\authorities\local\root.crt") { break }; try { Invoke-WebRequest https://siem.test/health -UseBasicParsing | Out-Null } catch { }; Start-Sleep 1 }
Import-Certificate "$env:APPDATA\Caddy\pki\authorities\local\root.crt" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
$https = $false; foreach ($i in 1..60) { curl.exe -fsS --ssl-no-revoke https://siem.test/health | Out-Null; if ($LASTEXITCODE -eq 0) { $https = $true; break }; Start-Sleep 1 }; Check 'the HTTPS front answers' $https
auditpol /set /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' /failure:enable /success:enable | Out-Null
$C = (Invoke-RestMethod "$B/api/agents/enroll" -Method Post -Headers $H -ContentType application/json -Body '{"hostname":"windows-test","osPlatform":"windows"}').windowsInstallCommand
[IO.File]::WriteAllText("$W\install.ps1", $C)
powershell -NoProfile -ExecutionPolicy Bypass -File "$W\install.ps1"; Check 'the one-line installer in Windows PowerShell' ($LASTEXITCODE -eq 0 -and (Test-Path 'C:\Program Files\TumSiemAgent'))
$Exe = (Get-ChildItem 'C:\Program Files\TumSiemAgent' -Filter *.exe).FullName; $Cfg = 'C:\ProgramData\TumSiemAgent\appsettings.json'
$Task = Get-ScheduledTask | Where-Object { $_.Actions.Execute -like '*Tum.Siem.Agent*' }; Check "the task runs as SYSTEM ($($Task.TaskName))" ($Task.State -eq 'Running' -and $Task.Principal.UserId -eq 'SYSTEM')
Check 'other users cannot read the settings' (-not ((icacls $Cfg) -match 'Users|Everyone'))
New-Item -ItemType Directory -Force C:\watched | Out-Null
$c = Get-Content $Cfg -Raw | ConvertFrom-Json; $c | Add-Member fimPaths @('C:\watched') -Force; $c | Add-Member flushIntervalSeconds 2 -Force
[IO.File]::WriteAllText($Cfg, ($c | ConvertTo-Json -Depth 6))
Stop-ScheduledTask $Task.TaskName; Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue | Stop-Process -Force; Start-ScheduledTask $Task.TaskName; Start-Sleep 12
Check 'the task starts again' ([bool](Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue))
$Ip = (Get-NetIPConfiguration | Where-Object IPv4DefaultGateway | Select-Object -First 1).IPv4Address.IPAddress
$ErrorActionPreference = 'Continue'
foreach ($i in 1..12) { net use "\\$Ip\IPC`$" /user:nosuchuser wrong-$i 2>&1 | Out-Null }
$ErrorActionPreference = 'Stop'; $E = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625 } -MaxEvents 1; Write-Host (($E.Message -split "`n" | Select-String 'Source Network|Account Name|Logon Type') -join ' ')
Set-Content C:\watched\file.txt changed
function Find($Query, $Pattern) { foreach ($i in 1..25) { $r = Invoke-RestMethod "$B/api/logs/query?query=$([Uri]::EscapeDataString($Query))" -Headers $H | ConvertTo-Json -Depth 8 -Compress; if ($r -match $Pattern) { return $true }; Start-Sleep 2 }; Write-Host $r.Substring(0, [Math]::Min(1200, $r.Length)); $false }
Check 'failed Windows sign-ins arrive, read as failed sign-ins' (Find 'event:AUTH.FAILED' 'nosuchuser')
Check 'the changed file arrives' (Find 'watched' 'file\.txt')
$g = ''; foreach ($i in 1..15) { $g = Invoke-RestMethod "$B/api/alerts/groups?limit=100" -Headers $H | ConvertTo-Json -Depth 8 -Compress; if ($g -match 'Authentication Failure Burst') { break }; Start-Sleep 2 }
$n = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625 }).Count
$q = Invoke-RestMethod "$B/api/logs/query?query=$([Uri]::EscapeDataString('event:AUTH.FAILED'))&limit=100" -Headers $H
Write-Host "failed sign-ins: Windows has $n, the server has $($q.totalMatched) $($q.totalCount) ($(@($q.items + $q.entries + $q.events | Where-Object { $_ }).Count) listed); rules: $((Invoke-RestMethod "$B/api/status" -Headers $H).activeSigmaRules)"
$j = $q | ConvertTo-Json -Depth 8 -Compress; Write-Host $j.Substring(0, [Math]::Min(2500, $j.Length)); Write-Host "ALERTS $($g.Substring(0, [Math]::Min(2500, $g.Length)))"
Get-Content "$W\server.log" | Select-String -Context 0,1 'Sigma|rule' | Select-Object -First 8 | Out-Host
Check 'the brute-force alert' ($g -match 'Authentication Failure Burst')
$g = Invoke-RestMethod "$B/api/agents" -Headers $H | ConvertTo-Json -Depth 6 -Compress; Check 'the console shows the agent as online' ($g -match '"status":"?(Active|Online|Healthy)'); if ($g.Length) { Write-Host $g.Substring(0, [Math]::Min(700, $g.Length)) }
# Again, over the running agent: new identity, own settings kept, one process.
function Enroll { Invoke-RestMethod "$B/api/agents/enroll" -Method Post -Headers $H -ContentType application/json -Body '{"hostname":"windows-test","osPlatform":"windows"}' }
$Old = (Get-Process Tum.Siem.Agent).Id; $N = Enroll; [IO.File]::WriteAllText("$W\install2.ps1", $N.windowsInstallCommand)
powershell -NoProfile -ExecutionPolicy Bypass -File "$W\install2.ps1"; $x = $LASTEXITCODE; Start-Sleep 6; $c = Get-Content $Cfg -Raw | ConvertFrom-Json; $now = @(Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue)
Check "a second install over the running agent (process $Old -> $($now.Id))" ($x -eq 0 -and $now.Count -eq 1 -and $now[0].Id -ne $Old)
Check 'it has the new identity and keeps the watched folder' ($c.agentId -eq $N.agent.agentId -and $c.fimPaths -contains 'C:\watched')
Set-Content C:\watched\second.txt changed; Check 'a change arrives after the second install' (Find 'watched' 'second\.txt')
# The program file stays held: the installer has to give up, and the old agent has to run again.
$Old = (Get-Process Tum.Siem.Agent).Id; $Before = (Get-Content $Cfg -Raw | ConvertFrom-Json).agentId; $Hold = [IO.File]::Open($Exe, 'Open', 'Read', 'Read')
$N = Enroll; [IO.File]::WriteAllText("$W\install3.ps1", $N.windowsInstallCommand); $S = Get-Date
powershell -NoProfile -ExecutionPolicy Bypass -File "$W\install3.ps1"; $x = $LASTEXITCODE; $Took = [int]((Get-Date) - $S).TotalSeconds; Start-Sleep 5; $Hold.Close()
$now = @(Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue)
Check "file held: the installer fails (code $x, $Took s) and the old agent runs again (process $Old -> $($now.Id))" ($x -ne 0 -and $now.Count -eq 1 -and $now[0].Id -ne $Old -and (Get-Content $Cfg -Raw | ConvertFrom-Json).agentId -eq $Before)
Set-Content C:\watched\third.txt changed; Check 'the old agent sends again' (Find 'watched' 'third\.txt')
$P = Get-Process Tum.Siem.Agent; Write-Host "agent memory: $([int]($P.WorkingSet64 / 1MB)) MB, CPU: $([Math]::Round($P.CPU, 1)) s"
& $Exe --uninstall; Start-Sleep 3
Write-Host "program file left: $(Test-Path $Exe) (a running program cannot delete itself; the command says so)"
Check 'uninstall removes the task, the settings and the process' (-not (Get-ScheduledTask $Task.TaskName -ErrorAction SilentlyContinue) -and -not (Test-Path $Cfg) -and -not (Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue))
# The wizard's manual steps 2 to 5, each in its own Windows PowerShell, as pasted by hand.
Remove-Item -Recurse -Force 'C:\Program Files\TumSiemAgent'; $N = Enroll
$Wiz = Invoke-RestMethod "$B/api/agents/deploy-wizard?os=windows&serverUrl=https://siem.test" -Headers $H
foreach ($s in $Wiz.steps | Where-Object stepNumber -ge 2) {
  $t = $s.commandSnippet.Replace('<AGENT_ID>', $N.agent.agentId).Replace('<ENROLLMENT_TOKEN>', $N.enrollmentToken); $f = "$W\step$($s.stepNumber).ps1"
  [IO.File]::WriteAllText($f, "`$ErrorActionPreference = 'Continue'`r`n$t"); powershell -NoProfile -ExecutionPolicy Bypass -File $f; Check "wizard step $($s.stepNumber): $($s.title)" ($LASTEXITCODE -eq 0)
}
Start-Sleep 6; $Task = Get-ScheduledTask TumSiemAgent -ErrorAction SilentlyContinue; Check 'the wizard leaves a running task and agent' ($Task.State -eq 'Running' -and [bool](Get-Process Tum.Siem.Agent -ErrorAction SilentlyContinue))
Write-Host "task: $($Task.Actions.Execute) $($Task.Actions.Arguments), on battery: $(-not $Task.Settings.DisallowStartIfOnBatteries), limit: $($Task.Settings.ExecutionTimeLimit)"
$a = (Invoke-RestMethod "$B/api/agents" -Headers $H).agents | Where-Object agentId -eq $N.agent.agentId; Check 'the console shows the wizard agent as active' ($a.status -eq 'active')
& 'C:\Program Files\TumSiemAgent\Tum.Siem.Agent.exe' --uninstall
$Msi = (Get-ChildItem $env:MSI -Filter *.msi -Recurse).FullName
$x = Start-Process msiexec -ArgumentList "/i `"$Msi`" /qn /l*v `"$W\msi.log`"" -Wait -PassThru; $M = 'C:\Program Files\TUM-OpenSIEM Agent\Tum.Siem.Agent.exe'
Check "the MSI installs (code $($x.ExitCode))" ($x.ExitCode -eq 0 -and (Test-Path $M)); & $M --help | Select-Object -First 2
$x = Start-Process msiexec -ArgumentList "/x `"$Msi`" /qn" -Wait -PassThru; Check "the MSI uninstalls (code $($x.ExitCode))" ($x.ExitCode -eq 0 -and -not (Test-Path $M))
if ($script:Failed) { exit 1 }; Write-Host 'ALL OK: Windows agent'; exit 0
