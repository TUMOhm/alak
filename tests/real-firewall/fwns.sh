# A Linux router in a namespace.
sudo ip netns add fw; leg fw br-wan w; leg fw br-lan l; at fw ip link set lo up; at fw ip link set fw-w up; at fw ip link set fw-l up
at fw ip addr add 8.8.45.1/24 dev fw-w; at fw ip addr add 192.168.1.1/24 dev fw-l; at fw ip -6 addr add 2001:db8:45::1/64 dev fw-w nodad; at fw ip -6 addr add fd00:1::1/64 dev fw-l nodad
at fw sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
