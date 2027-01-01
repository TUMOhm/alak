#!/usr/bin/env bash
# Throwaway: the same live test on Ubuntu 22.04 as Canonical publishes it for clouds (kernel 5.15, no headers), in a virtual machine.
set -euo pipefail
V="$RUNNER_TEMP/vm"; mkdir -p "$V/in" "$V/p/artifacts/agent-live" "$V/p/tests"; sudo chmod 666 /dev/kvm
(sudo apt-get update -q; sudo apt-get install -qy qemu-system-x86 qemu-utils genisoimage cloud-image-utils) >/dev/null 2>&1
curl -fsSL --retry 3 -o "$V/disk.img" https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img
cp -r artifacts/agent-live/server artifacts/agent-live/agent "$V/p/artifacts/agent-live/"; cp -r rules "$V/p/"; cp -r tests/sensor-check "$V/p/tests/"
mkdir "$V/p/dotnet"; cp -r "$DOTNET_ROOT"/{dotnet,host,shared} "$V/p/dotnet/"
tar -C "$V/p" -czf "$V/in/p.tgz" .; genisoimage -quiet -J -r -V ALAK -o "$V/in.iso" "$V/in"; qemu-img resize -q "$V/disk.img" 16G
cat >"$V/user" <<X
#cloud-config
write_files:
  - path: /root/go.sh
    content: |
      export HOME=/root DOTNET_ROOT=/p/dotnet DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 PATH=/p/dotnet:/usr/sbin:/usr/bin:/sbin:/bin PRODUCT=/p
      mkdir -p /p /m; mount -L ALAK /m; tar -xzf /m/p.tgz -C /p
      bash /p/tests/sensor-check/run.sh test $* >/dev/ttyS1 2>&1; echo VMEXIT \$? >/dev/ttyS1; sync; poweroff
runcmd:
  - [bash, /root/go.sh]
X
cloud-localds "$V/seed.img" "$V/user"
timeout 1500 qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 8G -display none -no-reboot -serial "file:$V/serial.log" -serial "file:$V/test.log" \
  -drive "file=$V/disk.img,if=virtio" -drive "file=$V/seed.img,if=virtio,format=raw" -drive "file=$V/in.iso,if=virtio,format=raw,readonly=on" -nic user,model=virtio-net-pci || echo "qemu: $?"
tr -d '\r' <"$V/test.log" | cut -c1-900
grep -q 'VMEXIT 0' "$V/test.log"
