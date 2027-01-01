#!/usr/bin/env bash
# Makes the key that signs agent releases. Run it once, on your own computer.
# The private key goes into the GitHub secret AGENT_SIGNING_KEY and into a safe backup, and nowhere else:
# whoever has it can install programs on every computer with an agent, and without it no agent accepts an update.
set -euo pipefail
umask 077
out="${1:-alak-agent-signing-key.pem}"
[ ! -e "$out" ] || { echo "$out exists already; nothing was changed." >&2; exit 1; }
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$out"
echo "Private key: $out"
echo "Public key, for ReleaseKeys in Tum.Siem.Agent/Services/AgentUpdate.cs:"
openssl pkey -in "$out" -pubout -outform DER | openssl base64 -A
echo
