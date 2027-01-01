#!/usr/bin/env bash
set -euo pipefail
V="$RUNNER_TEMP/vm"; mkdir -p "$V"; sudo chmod 666 /dev/kvm
(sudo apt-get update -q; sudo apt-get install -qy qemu-system-x86 qemu-utils genisoimage cloud-image-utils) >/dev/null 2>&1
curl -fsSL --retry 3 -o "$V/disk.img" https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img
genisoimage -quiet -J -r -V ALAK -o "$V/in.iso" tests/sensor-check; qemu-img resize -q "$V/disk.img" 8G
cat >"$V/user" <<X
#cloud-config
runcmd:
  - [bash, -c, "mkdir -p /m; mount -L ALAK /m; bash /m/lab.sh /m >/dev/ttyS0 2>&1; sync; poweroff"]
X
cloud-localds "$V/seed.img" "$V/user"
timeout 600 qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 4G -display none -no-reboot -serial "file:$V/serial.log" \
  -drive "file=$V/disk.img,if=virtio" -drive "file=$V/seed.img,if=virtio,format=raw" -drive "file=$V/in.iso,if=virtio,format=raw,readonly=on" -nic user,model=virtio-net-pci || echo "qemu: $?"
tr -d '\r' <"$V/serial.log" | sed -n '/^5\.15/,$p' | head -300
grep -q LABDONE "$V/serial.log" || tail -30 "$V/serial.log"
