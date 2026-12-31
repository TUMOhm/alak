FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssh-client sshpass rsyslog iproute2 \
    netcat-openbsd socat curl python3 procps && rm -rf /var/lib/apt/lists/* \
    && useradd -m -s /bin/bash somchai && useradd -m -s /bin/bash somying \
    && echo 'somchai:lab-Right-1' | chpasswd && echo 'somying:lab-Right-2' | chpasswd \
    && mkdir -p /run/sshd && printf 'MaxStartups 1000\nPasswordAuthentication yes\nUseDNS no\n' > /etc/ssh/sshd_config.d/lab.conf \
    && sed -i '/imklog/d' /etc/rsyslog.conf && echo 'auth,authpriv.* @tum-siem-appliance:5514' > /etc/rsyslog.d/siem.conf
COPY start.sh actions.py /
ENTRYPOINT ["bash", "/start.sh"]
