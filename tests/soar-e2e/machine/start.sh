#!/bin/bash
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
# The firewall VM (.2 on both sides) is the only way between the two networks.
set -e
if [[ "$1" = internet ]]; then
  for n in $(seq 11 99); do ip addr add "8.8.30.$n/24" dev eth0; done
  ip route add 10.77.0.0/24 via 8.8.30.2
  exec sleep infinity
fi
ip route add 8.8.30.0/24 via 10.77.0.2
rsyslogd
/usr/sbin/sshd
socat TCP-LISTEN:7,fork,reuseaddr EXEC:cat &
exec python3 /actions.py
