#!/usr/bin/env bash
# Lab only: turns the container into a deliberately weak or a tidy small VPS.
set -eu
mode="${LAB_MODE:-vulnerable}"

# cgroup v2 forbids child groups while processes sit in the root group.
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
  mkdir -p /sys/fs/cgroup/init
  xargs -rn1 </sys/fs/cgroup/cgroup.procs >/sys/fs/cgroup/init/cgroup.procs 2>/dev/null || true
  sed -e 's/ / +/g' -e 's/^/+/' </sys/fs/cgroup/cgroup.controllers >/sys/fs/cgroup/cgroup.subtree_control || true
fi

sed -i 's/^IPV6=.*/IPV6=no/' /etc/default/ufw
mkdir -p /srv/app /opt/jobs /etc/ssh/sshd_config.d /var/www/site
echo 'hello' >/var/www/site/index.html
echo 'DB_PASSWORD=CANARY-env-7f3a' >/srv/app/.env
printf '#!/bin/sh\ntrue\n' >/opt/jobs/backup.sh; chmod 755 /opt/jobs/backup.sh
echo '0 3 * * * root /opt/jobs/backup.sh' >/etc/cron.d/backup
rm -f /etc/nginx/sites-enabled/default
echo 'server { listen 80 default_server; root /var/www/site; }' >/etc/nginx/conf.d/site.conf
useradd -m -s /bin/bash -G sudo ops; echo 'ops:lab-password' | chpasswd

if [ "$mode" = vulnerable ]; then
  printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' >/etc/ssh/sshd_config.d/00-lab.conf
  echo 'API_TOKEN=CANARY-web-91bc' >/var/www/site/.env
  # Visible only under its own name.
  mkdir -p /var/www/shop; echo 'SHOP_KEY=CANARY-shop-20de' >/var/www/shop/.env
  echo 'server { listen 80; server_name shop.lab.test; root /var/www/shop; }' >/etc/nginx/conf.d/shop.conf
  # Imitates the answers of an unclaimed Portainer.
  printf '%s\n' 'server { listen 9000; location = /api/system/status { return 200 "{\"InstanceID\":\"x\"}"; }' \
    'location = /api/users/admin/check { return 404; } location / { return 200 "ok"; } }' >/etc/nginx/conf.d/portainer.conf
  chmod 644 /srv/app/.env
  chown deploy /opt/jobs/backup.sh
  # Hostile path: a newline and tabs that try to forge a report row.
  evil=$'/srv/x\nfail\tcritical\tfake'; mkdir -p "$evil"; echo x >"$evil/.env"; chmod 644 "$evil/.env"
  cp /usr/bin/find /usr/local/bin/find; chmod 4755 /usr/local/bin/find
  usermod -aG docker deploy
  rm -f /etc/apt/apt.conf.d/20auto-upgrades
else
  printf 'PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n' >/etc/ssh/sshd_config.d/00-lab.conf
  chmod 600 /srv/app/.env
  # Must not be reported: /root is closed to others, and root already is root.
  mkdir -p /root/app; echo x >/root/app/.env; chmod 644 /root/app/.env
  echo 'root ALL=(ALL) NOPASSWD:ALL' >/etc/sudoers.d/90-root; chmod 440 /etc/sudoers.d/90-root
  printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' >/etc/apt/apt.conf.d/20auto-upgrades
  # Docker base images switch periodic jobs off; the panel lab keeps that trap.
  [ "$mode" = panel ] || echo 'APT::Periodic::Enable "1";' >/etc/apt/apt.conf.d/zz-lab
  cron
fi

/usr/sbin/sshd
nginx
ufw allow 22/tcp >/dev/null; ufw allow 80/tcp >/dev/null; ufw --force enable >/dev/null
# Native listener that ufw really does block; contrast with the Docker port.
nc -lk 0.0.0.0 5432 >/dev/null 2>&1 &
nc -u -lk 0.0.0.0 161 >/dev/null 2>&1 &
sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 2>/dev/null || true
ip link add lab6 type dummy; ip link set lab6 up; ip -6 addr add 2001:db8::5/64 dev lab6 nodad
if [ "$mode" = vulnerable ]; then
  ufw allow 9000/tcp >/dev/null; ufw allow 161/udp >/dev/null
  # The usual mistake: rules for IPv4 only.
  ip6tables -P INPUT ACCEPT; ip6tables -F INPUT
fi

dockerd >/var/log/dockerd.log 2>&1 &
for _ in $(seq 40); do docker info >/dev/null 2>&1 && break; sleep 0.5; done
docker load -qi /images/redis.tar >/dev/null
if [ "$mode" = vulnerable ]; then
  docker run -d --name cache -p 6379:6379 -e REDIS_PASSWORD=CANARY-ctr-55de \
    -v /var/run/docker.sock:/var/run/docker.sock --entrypoint redis-server redis:7-alpine --protected-mode no >/dev/null
  # A website inside a container that serves its own .env.
  docker run -d --name blog -p 8088:80 --entrypoint sh redis:7-alpine -c \
    'printf "%s\n" "#!/bin/sh" "read -r m p v" "case \$p in /.env) printf \"HTTP/1.0 200 OK\r\n\r\nBLOG_KEY=CANARY-blog-77aa\n\";; *) printf \"HTTP/1.0 404 Not Found\r\n\r\n\";; esac" >/w; chmod +x /w; exec nc -lk -p 80 -e /w' >/dev/null
  docker swarm init --advertise-addr "$(hostname -I | awk '{print $1}')" >/dev/null
  docker service create -d --no-resolve-image --name ingress-db -e MYSQL_ALLOW_EMPTY_PASSWORD=yes -p 3307:3306 redis:7-alpine >/dev/null
else
  docker run -d --name cache -p 127.0.0.1:6379:6379 redis:7-alpine >/dev/null
fi
if [ "$mode" = panel ]; then
  # The shape of a Dokploy or Coolify host: public proxy, app behind it, private monitoring.
  sock=/var/run/docker.sock
  idle() { docker run -d --entrypoint sleep "$@" redis:7-alpine infinity >/dev/null; }
  docker network create web >/dev/null; docker network create monitoring >/dev/null
  idle --name proxy --network web -p 443:443 -v $sock:$sock
  idle --name app --network web --privileged
  idle --name agent --network monitoring --privileged -v $sock:$sock:ro -v /:/host:ro
fi
touch /run/lab-ready
exec sleep infinity
