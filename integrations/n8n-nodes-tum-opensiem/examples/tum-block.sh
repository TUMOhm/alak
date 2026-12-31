#!/bin/sh
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
#
# tum-block add|delete <IPv4>: the only command that the n8n account may run as root. See the package's README.
set -eu
[ "$#" -eq 2 ] || exit 2
case "$2" in *[!0-9.]* | '') exit 2 ;; esac
printf '%s\n' "$2" | grep -Eqx '([0-9]{1,3}\.){3}[0-9]{1,3}' || exit 2

nft list table inet tum >/dev/null 2>&1 || nft -f - <<'RULES'
table inet tum {
  set blocked { type ipv4_addr; }
  chain input { type filter hook input priority -10; policy accept; ip saddr @blocked drop; }
  chain forward { type filter hook forward priority -10; policy accept; ip saddr @blocked drop; }
}
RULES
listed() { nft get element inet tum blocked "{ $1 }" >/dev/null 2>&1; }
case "$1" in
  add) listed "$2" || nft add element inet tum blocked "{ $2 }"; listed "$2" ;;
  delete) ! listed "$2" || nft delete element inet tum blocked "{ $2 }"; ! listed "$2" ;;
  *) exit 2 ;;
esac
