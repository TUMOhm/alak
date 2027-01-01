#!/usr/bin/env bash
# Throwaway: agents 3.0.0 (installed), 3.0.1 (good), 3.0.2 (cannot reach the server) with a key made here; releases signed as release.yml does.
set -euo pipefail
R=linux-x64 X=; [[ $RUNNER_OS == Windows ]] && R=win-x64 X=.exe
bash new/scripts/new-agent-key.sh key.pem >/dev/null; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out other.pem
P=$(openssl pkey -in key.pem -pubout -outform DER | openssl base64 -A)
sed -i "s|ReleaseKeys = \[.*\]|ReleaseKeys = [\"$P\"]|" new/Tum.Siem.Agent/Services/AgentUpdate.cs; grep -qF "$P" new/Tum.Siem.Agent/Services/AgentUpdate.cs
(cd new; dotnet publish Tum.Siem.Server -c Release -o ../server -v q; [[ -d ../server/rules ]] || cp -r rules ../server/)
pub() { (cd new; dotnet publish Tum.Siem.Agent/Tum.Siem.Agent.csproj -c Release -r $R --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true "-p:SiemReleaseVersion=$1" -o ../agent-$1 -v q); }
pub 3.0.0; pub 3.0.1; sed -i 's|}/heartbeat"|}/nowhere"|' new/Tum.Siem.Agent/Services/SiemServerClient.cs; pub 3.0.2
rel() { # folder, version in the manifest, program, key
  mkdir -p "$1"; cp "agent-$3/Tum.Siem.Agent$X" "$1/alak-agent-$2-$R$X"
  python3 - "$1" "$2" "$R" "alak-agent-$2-$R$X" <<'PY'
import hashlib,json,sys
d,v,r,f=sys.argv[1:]; b=open(d+"/"+f,"rb").read()
open(d+"/agent-manifest.json","w",newline="\n").write(json.dumps({"version":v,"artifacts":{r:{"url":"https://siem.test/dl/"+f,"sha256":hashlib.sha256(b).hexdigest(),"size":len(b)}}},indent=2))
PY
  openssl dgst -sha256 -sign "$4" -out "$1/agent-manifest.json.sig" "$1/agent-manifest.json"; }
rel rel0 3.0.0 3.0.0 key.pem; rel rel1 3.0.1 3.0.1 key.pem; rel rel2 3.0.2 3.0.2 key.pem; rel rel3 3.0.3 3.0.1 other.pem
rel rel4 3.0.4 3.0.1 key.pem; printf 'x' >> "rel4/alak-agent-3.0.4-$R$X"   # changed after signing
ls -l rel*
