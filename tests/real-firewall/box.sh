# A reverse proxy in a container that has one leg outside and one inside. Arguments: docker run arguments.
ROUTER=0 URL=http://8.8.45.1/
docker run -d --name fw --network none "$@" >/dev/null; P=$(docker inspect -f '{{.State.Pid}}' fw)
leg fw br-wan w "$P"; leg fw br-lan l "$P"; in_fw() { sudo nsenter -t "$P" -n "$@"; }
in_fw ip link set fw-w up; in_fw ip link set fw-l up; in_fw ip addr add 8.8.45.1/24 dev fw-w; in_fw ip addr add 192.168.1.1/24 dev fw-l
