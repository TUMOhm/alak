# vm <MAC order: first interface bridge> <second> qemu-arguments: starts a machine with a serial console on ./serial.sock
sudo apt-get install -y -qq qemu-system-x86 qemu-utils >/dev/null; sudo chmod 666 /dev/kvm
vm() {
  local a=$1 b=$2; shift 2; local i=0
  for br in "$a" "$b"; do sudo ip tuntap add "tap$i" mode tap user "$USER"; sudo ip link set "tap$i" master "$br" up; i=$((i+1)); done
  qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m "${MEM:-2048}" -display none -monitor none -chardev "socket,id=s,path=$W/serial.sock,server=on,wait=off,logfile=$W/serial.log" -serial chardev:s \
    -netdev tap,id=n0,ifname=tap0,script=no,downscript=no -device virtio-net-pci,netdev=n0,mac=52:54:00:00:00:10 -netdev tap,id=n1,ifname=tap1,script=no,downscript=no -device virtio-net-pci,netdev=n1,mac=52:54:00:00:00:11 "$@" >qemu.log 2>&1 &
  for _ in $(seq 20); do [ -S serial.sock ] && break; sleep .5; done; cat qemu.log; }
( cd "$W" && exec python3 "$H/files.py" ) >/dev/null 2>&1 &
