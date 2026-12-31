# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
# Test only: a Linux server with nftables, prepared as the package's README says.
FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server nftables sudo netcat-openbsd && rm -rf /var/lib/apt/lists/* \
  && mkdir -p /run/sshd && useradd -m -s /bin/sh n8n && echo 'n8n ALL=(root) NOPASSWD: /usr/local/sbin/tum-block' > /etc/sudoers.d/n8n
CMD ["sh", "-c", "chmod 755 /usr/local/sbin/tum-block && chown root:root /usr/local/sbin/tum-block /etc/ssh/n8n.pub && chmod 644 /etc/ssh/n8n.pub && exec /usr/sbin/sshd -D -e -o AuthorizedKeysFile=/etc/ssh/n8n.pub -o PasswordAuthentication=no"]
