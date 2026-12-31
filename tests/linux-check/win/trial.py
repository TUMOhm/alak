"""Throwaway: the proposed fix for the installer, applied to the product checkout."""
import sys
p = sys.argv[1] + "/Tum.Siem.Infrastructure/Endpoint/AgentFleetService.cs"; s = open(p, encoding="utf-8-sig", newline="").read()
old = "Move-Item -Force $TmpBin $BinPath"
new = ("for ($Try = 1; ; $Try++) { try { Move-Item -Force $TmpBin $BinPath -ErrorAction Stop; Write-Output \"TRIAL moved at try $Try\"; break } "
       "catch { if ($Try -ge 30) { & schtasks /Run /TN '{{AgentInstallLayout.WindowsTaskName}}' | Out-Null; throw }; Start-Sleep -Seconds 1 } }")
assert s.count(old) == 1; open(p, "w", encoding="utf-8-sig", newline="").write(s.replace(old, new)); print("trial fix applied")
