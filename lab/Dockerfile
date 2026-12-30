ARG BASE=ubuntu:24.04
FROM ${BASE}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get -y upgrade && apt-get -y install --no-install-recommends \
    openssh-server ufw iptables iproute2 docker.io nginx-light curl procps cron unattended-upgrades sudo netcat-openbsd systemd-sysv \
 && useradd -m -s /bin/bash deploy && mkdir -p /run/sshd
COPY entrypoint.sh /entrypoint.sh
VOLUME /var/lib/docker
ENTRYPOINT ["bash", "/entrypoint.sh"]
