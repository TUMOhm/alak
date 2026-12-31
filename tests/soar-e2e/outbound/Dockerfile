# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
FROM mcr.microsoft.com/dotnet/sdk:8.0-bookworm-slim AS agent
WORKDIR /src
COPY global.json Directory.Build.props ./
COPY Tum.Siem.Agent/ ./Tum.Siem.Agent/
RUN dotnet publish Tum.Siem.Agent/Tum.Siem.Agent.csproj -c Release -r linux-x64 --self-contained -o /agent

# A real Postfix (submission with STARTTLS and sign-in) and Dovecot (sign-in check and IMAPS).
FROM debian:bookworm-slim AS mail
RUN echo 'postfix postfix/main_mailer_type select Local only' | debconf-set-selections \
    && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postfix dovecot-imapd python3 \
    && rm -rf /var/lib/apt/lists/* && useradd -m soc && echo 'soc:lab-Mail-1' | chpasswd
COPY tests/soar-e2e/outbound/run.sh /
ENTRYPOINT ["bash", "/run.sh", "mail"]

# The workstation, the machine that attacks it, and the stand-in for services that exist only in a cloud.
FROM debian:bookworm-slim AS lab
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssh-client sshpass rsyslog iproute2 \
    netcat-openbsd nftables python3 procps && rm -rf /var/lib/apt/lists/* \
    && useradd -m -s /bin/bash somchai && echo 'somchai:lab-Right-1' | chpasswd \
    && mkdir -p /run/sshd && printf 'MaxStartups 200\nPasswordAuthentication yes\nUseDNS no\n' > /etc/ssh/sshd_config.d/lab.conf \
    && sed -i '/imklog/d' /etc/rsyslog.conf
COPY --from=agent /agent /agent
COPY tests/soar-e2e/outbound/run.sh tests/soar-e2e/outbound/receiver.py /
ENTRYPOINT ["bash", "/run.sh"]
