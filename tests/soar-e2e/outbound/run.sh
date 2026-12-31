#!/bin/bash
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
set -e
case "$1" in
visitor)
  for n in $(seq 21 60); do ip addr add "10.99.0.$n/24" dev eth0; done
  exec sleep infinity ;;
workstation)
  # The classic time stamp. channels.py later removes this file to get Debian 12's own default.
  echo '$ActionFileDefaultTemplate RSYSLOG_TraditionalFileFormat' > /etc/rsyslog.d/old-format.conf
  touch /var/log/auth.log
  rsyslogd
  /usr/sbin/sshd
  exec python3 /receiver.py edr ;;
cloud)
  exec python3 /receiver.py cloud ;;
mail)
  cat > /etc/dovecot/dovecot.conf <<'C'
protocols = imap
log_path = /dev/stderr
auth_mechanisms = plain login
ssl = required
ssl_cert = </lab/tls/mail.pem
ssl_key = </lab/tls/mail.key
mail_location = maildir:~/Maildir
passdb {
  driver = pam
}
userdb {
  driver = passwd
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
C
  postconf -e myhostname=mail mydestination=mail,mail.example.test,localhost home_mailbox=Maildir/ inet_interfaces=all inet_protocols=ipv4 \
    smtpd_tls_cert_file=/lab/tls/mail.pem smtpd_tls_key_file=/lab/tls/mail.key smtpd_sasl_type=dovecot smtpd_sasl_path=private/auth \
    maillog_file=/dev/stdout
  # Port 587 as mail providers run it: nothing without STARTTLS and a sign-in.
  postconf -M submission/inet="submission inet n - n - - smtpd"
  postconf -P submission/inet/smtpd_tls_security_level=encrypt submission/inet/smtpd_sasl_auth_enable=yes \
    submission/inet/smtpd_recipient_restrictions=permit_sasl_authenticated,reject
  newaliases
  dovecot
  exec postfix start-fg ;;
esac
