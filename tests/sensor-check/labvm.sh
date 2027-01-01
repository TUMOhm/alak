#!/usr/bin/env bash
set -euo pipefail
V="$RUNNER_TEMP/vm"; mkdir -p "$V"; sudo chmod 666 /dev/kvm
(sudo apt-get update -q; sudo apt-get install -qy qemu-system-x86 qemu-utils genisoimage cloud-image-utils) >/dev/null 2>&1
curl -fsSL --retry 3 -o "$V/disk.img" https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img
genisoimage -quiet -J -r -V ALAK -o "$V/in.iso" tests/sensor-check; qemu-img resize -q "$V/disk.img" 8G
cat >"$V/user" <<X
#cloud-config
write_files:
  - path: /root/go.sh
    content: |
      export PATH=/usr/sbin:/usr/bin:/sbin:/bin; mkdir -p /m; mount -L ALAK /m; cp -r /m /root/t
      bash /root/t/lab.sh /root/t >/dev/ttyS1 2>&1
      if [ ! -e /root/second ]; then
        touch /root/second; apt-get install -y -qq linux-image-generic-hwe-22.04 >/dev/null 2>&1; echo '@reboot root bash /root/go.sh' >/etc/cron.d/go; sync; reboot
      else sync; poweroff; fi
runcmd:
  - [bash, /root/go.sh]
X
cloud-localds "$V/seed.img" "$V/user"
timeout 780 qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 4G -display none -serial "file:$V/serial.log" -serial "file:$V/lab.log" \
  -drive "file=$V/disk.img,if=virtio" -drive "file=$V/seed.img,if=virtio,format=raw" -drive "file=$V/in.iso,if=virtio,format=raw,readonly=on" -nic user,model=virtio-net-pci || echo "qemu: $?"
tr -d '\r' <"$V/lab.log" | head -400
