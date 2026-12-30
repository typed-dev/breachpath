#!/usr/bin/env bash
# breachpath collector: read-only facts about an Ubuntu/Debian server.
# Usage: ssh HOST 'sudo bash -s' < collect.sh
# Output: TSV of status, severity, check id, evidence. Secret values are never printed.
set -u
# No here-strings or here-documents below: some bash versions back them with files in /tmp.
export LC_ALL=C PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

N_CRIT=0 N_HIGH=0 N_MED=0 N_SKIP=0
UFW_ACTIVE=0 UFW_DEFAULT_DENY=0 UFW_ALLOW=" " HOST_IP="" PW_LOGIN=0
DOCKER_PORTS=" " ENTRY=0

have() { command -v "$1" >/dev/null 2>&1; }

# Second line of defence: checks should emit names and counts, not values.
sanitize() {
  tr '\000-\037\177' ' ' | sed -E \
    -e 's#([a-zA-Z][a-zA-Z0-9+.-]*://[^:/@ ]*):[^@ ]+@#\1:[REDACTED]@#g' \
    -e 's/(([Pp][Aa][Ss][Ss]([Ww][Oo][Rr][Dd]|[Ww][Dd])?|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii]_?[Kk][Ee][Yy])[A-Za-z0-9_]*[=:]) *[^ ,;]+/\1[REDACTED]/g' \
    -e 's/(AKIA|ghp_|gho_|github_pat_|sk-|xox[bp]-)[A-Za-z0-9_-]{8,}/[REDACTED]/g' | cut -c1-400
}

# emit STATUS SEVERITY ID EVIDENCE
emit() {
  case "$1:$2" in
    fail:critical) N_CRIT=$((N_CRIT + 1)) ;;
    fail:high) N_HIGH=$((N_HIGH + 1)) ;;
    fail:medium) N_MED=$((N_MED + 1)) ;;
    skip:*) N_SKIP=$((N_SKIP + 1)) ;;
  esac
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$(printf '%s' "$4" | sanitize)"
}

# verdict SEVERITY ID BAD_EVIDENCE GOOD_EVIDENCE: fails when BAD_EVIDENCE is non-empty.
verdict() {
  if [ -n "$3" ]; then emit fail "$1" "$2" "$3"; else emit pass "$1" "$2" "$4"; fi
}

service_name() {
  case "$1" in
    6379) echo redis ;; 5432) echo postgres ;; 3306) echo mysql ;; 27017) echo mongodb ;;
    9200) echo elasticsearch ;; 11211) echo memcached ;; 5672) echo rabbitmq ;;
    2379) echo etcd ;; 8123) echo clickhouse ;; 1433) echo mssql ;; 5984) echo couchdb ;;
    2375 | 2376) echo docker-api ;; 2377 | 7946) echo docker-swarm ;;
    9000 | 9443) echo portainer ;; 8000) echo coolify ;; 3000) echo dokploy-or-app ;;
    5678) echo n8n ;; 15672) echo rabbitmq-ui ;; 10000) echo webmin ;; 18789) echo openclaw ;;
    *) echo unknown ;;
  esac
}
kind_of() {
  case "$1" in
    6379 | 5432 | 3306 | 27017 | 9200 | 11211 | 5672 | 2379 | 8123 | 1433 | 5984) echo data ;;
    2375 | 2376) echo dockerapi ;;
    2377 | 7946) echo swarm ;;
    9000 | 9443 | 8000 | 3000 | 5678 | 15672 | 10000 | 18789) echo admin ;;
    *) echo other ;;
  esac
}

# Connects via the host's own non-loopback IP so Redis protected mode behaves as it would for outsiders.
redis_open() {
  [ -n "$1" ] || return 1
  # shellcheck disable=SC2016
  timeout 3 bash -c 'exec 3<>"/dev/tcp/$0/$1" && printf "PING\r\n" >&3 && IFS= read -r l <&3 && [[ $l == +PONG* ]]' "$1" "$2" 2>/dev/null
}

# True when a non-root user could replace PATH or any parent directory.
weak_path() {
  local p="$1" uid mode
  while :; do
    if [ -e "$p" ]; then
      read -r uid mode < <(stat -Lc '%u %a' "$p" 2>/dev/null) || return 1
      [ "$uid" != 0 ] && return 0
      (((8#$mode & 8#002) != 0)) && return 0
    fi
    [ "$p" = / ] && return 1
    p=$(dirname "$p")
  done
}

# Filters paths on stdin: keeps those whose every parent directory lets non-owners through.
reachable() {
  local f d mode
  while IFS= read -r f; do
    d=$(dirname "$f")
    while mode=$(stat -Lc %a "$d" 2>/dev/null) && (((8#$mode & 8#011) != 0)); do
      [ "$d" = / ] && { printf '%s\n' "$f"; break; }
      d=$(dirname "$d")
    done
  done
}

check_system() {
  local id="" ver="" name="" eol="" today pending
  if [ -r /etc/os-release ]; then
    id=$(. /etc/os-release; echo "${ID:-}"); ver=$(. /etc/os-release; echo "${VERSION_ID:-}")
    name=$(. /etc/os-release; echo "${PRETTY_NAME:-}")
  fi
  emit info - sys.os "$name; kernel $(uname -r)"
  case "$id:$ver" in
    ubuntu:18.04) eol=2023-05-31 ;; ubuntu:20.04) eol=2025-05-31 ;; ubuntu:22.04) eol=2027-04-30 ;;
    ubuntu:24.04) eol=2029-04-30 ;; ubuntu:25.10) eol=2026-07-31 ;; ubuntu:26.04) eol=2031-04-30 ;;
    debian:10) eol=2024-06-30 ;; debian:11) eol=2026-08-31 ;; debian:12) eol=2028-06-30 ;; debian:13) eol=2030-06-30 ;;
  esac
  today=$(date +%F)
  if [ -z "$eol" ]; then emit skip high sys.eol "no support date known for $id $ver"
  elif [[ "$today" > "$eol" ]]; then emit fail high sys.eol "standard support ended $eol (Ubuntu Pro / extended LTS may still apply)"
  else emit pass high sys.eol "supported until $eol"; fi

  if have apt-get && compgen -G '/var/lib/apt/lists/*Packages*' >/dev/null; then
    # Empty cache paths stop apt from writing pkgcache.bin.
    if pending=$(timeout 40 apt-get -s -o Debug::NoLocking=1 -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= upgrade 2>/dev/null); then
      pending=$(printf '%s\n' "$pending" | grep -Eic '^Inst .*(-security|Debian-Security)')
      if [ "$pending" -gt 0 ]; then emit fail medium sys.security_updates "$pending security updates pending"
      else emit pass medium sys.security_updates "none pending in local package lists (dated $(stat -c %y /var/lib/apt/lists | cut -d' ' -f1))"; fi
    else emit skip medium sys.security_updates "apt simulation failed"; fi
  else emit skip medium sys.security_updates "no apt package lists; run apt update first"; fi

  if ! have unattended-upgrade || ! apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null | grep -Eq '"([1-9]|always)'; then
    emit fail medium sys.auto_updates "automatic security updates are not enabled"
  elif apt-config dump APT::Periodic::Enable 2>/dev/null | grep -q '"0"'; then
    emit fail medium sys.auto_updates "configured, but APT::Periodic::Enable 0 turns them off"
  elif { [ -d /run/systemd/system ] && systemctl is-active --quiet apt-daily-upgrade.timer; } ||
    { [ ! -d /run/systemd/system ] && pgrep -x cron >/dev/null 2>&1; }; then
    emit pass medium sys.auto_updates "unattended-upgrades enabled and scheduled"
  else emit fail medium sys.auto_updates "configured, but nothing runs them (apt-daily-upgrade.timer or cron is not active)"; fi
  if [ -e /run/reboot-required ]; then emit fail low sys.reboot "reboot required to finish updates"
  else emit pass low sys.reboot "no reboot pending"; fi
}

check_accounts() {
  local bad u
  verdict critical acct.uid0 "$(awk -F: '$3==0 && $1!="root"{printf "%s ",$1}' /etc/passwd)" "only root has uid 0"
  if [ -r /etc/shadow ]; then
    verdict high acct.empty_password "$(awk -F: '$2==""{printf "%s ",$1}' /etc/shadow)" "no empty passwords"
  else emit skip high acct.empty_password "needs root"; fi
  if [ ! -e /etc/sudoers ]; then emit pass medium acct.sudo_nopasswd "sudo not installed"
  elif [ -r /etc/sudoers ]; then
    bad=$(grep -hE '^[^#]*NOPASSWD:[[:space:]]*ALL' /etc/sudoers /etc/sudoers.d/* 2>/dev/null | awk '$1!="root"{printf "%s ",$1}')
    if [ -n "$bad" ]; then emit warn medium acct.sudo_nopasswd "passwordless full sudo: $bad(normal for cloud images; account compromise = root)"
    else emit pass medium acct.sudo_nopasswd "none"; fi
  else emit skip medium acct.sudo_nopasswd "needs root"; fi
  u=$(getent group docker 2>/dev/null | cut -d: -f4)
  if [ -n "$u" ]; then emit warn medium acct.docker_group "root-equivalent through docker group: $u"
  else emit pass medium acct.docker_group "no members"; fi
}

check_ssh() {
  local cfg root pw kbd empty
  have sshd || { emit info - ssh.present "sshd not installed"; return; }
  if ! cfg=$(sshd -T 2>/dev/null) || [ -z "$cfg" ]; then
    emit skip high ssh.config "sshd -T failed (needs root, or config/host keys invalid)"; return
  fi
  root=$(awk '$1=="permitrootlogin"{print $2}' < <(printf '%s\n' "$cfg"))
  pw=$(awk '$1=="passwordauthentication"{print $2}' < <(printf '%s\n' "$cfg"))
  kbd=$(awk '$1=="kbdinteractiveauthentication"{print $2}' < <(printf '%s\n' "$cfg"))
  empty=$(awk '$1=="permitemptypasswords"{print $2}' < <(printf '%s\n' "$cfg"))
  emit info - ssh.ports "$(awk '$1=="port"{printf "%s ",$2}' < <(printf '%s\n' "$cfg"))"
  grep -rqsiE '^[[:space:]]*Match' /etc/ssh/sshd_config /etc/ssh/sshd_config.d &&
    emit info - ssh.match_blocks "Match blocks exist; values below are global defaults"
  { [ "$pw" = yes ] || [ "$kbd" = yes ]; } && PW_LOGIN=1
  if [ "$root" = yes ] && [ $PW_LOGIN = 1 ]; then emit fail high ssh.root_login "root can log in with a password"
  elif [ "$root" = yes ]; then emit warn low ssh.root_login "root login allowed, keys only"
  else emit pass high ssh.root_login "PermitRootLogin $root"; fi
  if [ $PW_LOGIN = 1 ]; then emit fail medium ssh.password_auth "PasswordAuthentication $pw, KbdInteractive $kbd"
  else emit pass medium ssh.password_auth "keys only"; fi
  if [ "$empty" = yes ]; then emit fail critical ssh.empty_passwords "PermitEmptyPasswords yes"
  else emit pass critical ssh.empty_passwords "no"; fi
  if [ $PW_LOGIN = 0 ]; then emit pass low ssh.bruteforce "not needed: password login is off"
  elif pgrep -f 'fail2ban-server|crowdsec|sshguard' >/dev/null 2>&1; then emit pass low ssh.bruteforce "protection running"
  else emit fail low ssh.bruteforce "password login on, no fail2ban/crowdsec/sshguard running"; fi
}

check_firewall() {
  local st
  if [ "$(id -u)" != 0 ]; then emit skip medium net.firewall "needs root"; return; fi
  if have ufw; then
    st=$(ufw status verbose 2>/dev/null)
    if grep -q '^Status: active' < <(printf '%s\n' "$st"); then
      UFW_ACTIVE=1
      grep -Eq '^Default: (deny|reject) \(incoming\)' < <(printf '%s\n' "$st") && UFW_DEFAULT_DENY=1
      UFW_ALLOW=" $(awk '/ALLOW IN|LIMIT IN/ && /Anywhere/ {sub(/\/.*/,"",$1); printf "%s ",$1}' < <(printf '%s\n' "$st"))"
      if [ $UFW_DEFAULT_DENY = 1 ]; then emit pass medium net.firewall "ufw active, default deny; open to anywhere:$UFW_ALLOW"
      else emit fail medium net.firewall "ufw active but default incoming policy is allow"; fi
      return
    fi
  fi
  if { have nft && nft list ruleset 2>/dev/null | grep -Eq 'hook input .*policy drop'; } ||
    { have iptables && iptables -S INPUT 2>/dev/null | grep -Eq '^-P INPUT DROP|-j (DROP|REJECT)'; }; then
    emit pass medium net.firewall "custom nftables/iptables input filtering found; verify with an external probe"
  else emit fail medium net.firewall "no active host firewall (a provider firewall is not visible from here)"; fi
}

# judge_port ADDR PORT CONTAINER_PORT SOURCE VIA_DOCKER
judge_port() {
  local addr="$1" port="$2" svc="$3" src="$4" docker="$5" kind name how st=fail target
  kind=$(kind_of "$svc"); name=$(service_name "$svc")
  if [ "$docker" = 1 ]; then
    how="published by Docker"; [ $UFW_ACTIVE = 1 ] && how="$how, bypasses ufw"
    if iptables -S DOCKER-USER 2>/dev/null | grep -Eq -- '-j (DROP|REJECT)'; then
      st=warn; how="published by Docker, DOCKER-USER rules may filter it"
    fi
  elif [ $UFW_DEFAULT_DENY = 1 ]; then
    case "$UFW_ALLOW" in *" $port "* | *" Anywhere "*) how="allowed by ufw" ;; *) st=pass; how="blocked by ufw" ;; esac
  else how="no ufw filtering"; fi
  case "$kind" in
    data)
      [ $st = fail ] && ENTRY=1
      emit $st high net.public_datastore "$name $addr:$port ($src): $how"
      if [ "$name" = redis ] && [ $st != pass ]; then
        target=$HOST_IP; case "$addr" in 0.0.0.0 | '*' | '::' | '[::]' | '') ;; *) target=$addr ;; esac
        if redis_open "$target" "$port"; then emit $st critical redis.noauth "$addr:$port ($src) answered PING without a password"
        else emit pass critical redis.noauth "$addr:$port ($src) did not answer unauthenticated PING"; fi
      fi ;;
    dockerapi) [ $st = fail ] && ENTRY=1; emit $st critical net.docker_api "$addr:$port ($src): $how" ;;
    swarm) [ $st = pass ] || st=warn; emit $st medium net.swarm "$name $addr:$port ($src): $how; only cluster nodes need it" ;;
    admin) [ $st = pass ] || st=warn; emit $st medium net.public_admin "$name $addr:$port ($src): $how" ;;
    *) emit info - net.listener "$addr:$port ($src): $how" ;;
  esac
}

# Control over the host is only the second step of an attack, so its severity follows how
# an attacker could get into the container. Names and images are not trusted as a signal.
check_docker() {
  local ids c name pid uid priv net mounts src ports line hip hport cport sock_mode n=0
  local strong weak nets public_nets=" " x how
  local -A c_name c_strong c_weak c_nets c_ports c_entry
  have docker || { emit info - docker.present "docker not installed"; return; }
  if ! ids=$(timeout 10 docker ps -q 2>/dev/null); then emit skip high docker.present "docker installed but not reachable"; return; fi
  sock_mode=$(stat -Lc %a /var/run/docker.sock 2>/dev/null || echo 0)
  if (((8#$sock_mode & 8#002) != 0)); then emit fail high docker.sock_perms "docker.sock is world-writable ($sock_mode)"
  else emit pass high docker.sock_perms "mode $sock_mode"; fi

  for c in $ids; do
    n=$((n + 1)) strong="" weak=""
    IFS='|' read -r name pid priv net < <(docker inspect -f '{{.Name}}|{{.State.Pid}}|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}' "$c" 2>/dev/null)
    name=${name#/}; uid=$(stat -c %u "/proc/$pid" 2>/dev/null || echo '?')
    nets=$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$c" 2>/dev/null)
    emit info - docker.container "$name: main process uid $uid, networks ${nets:-$net}"
    [ "$priv" = true ] && strong="privileged, "
    mounts=$(docker inspect -f '{{range .Mounts}}{{if eq .Type "bind"}}{{.Source}}|{{.RW}}{{println}}{{end}}{{end}}' "$c" 2>/dev/null)
    while IFS='|' read -r src line; do
      case "$src" in
        '') ;;
        */docker.sock | */containerd.sock)
          # A read-only bind does not restrict the API behind the socket.
          if [ "$uid" = 0 ]; then strong="$strong${src##*/} as root, "
          else weak="$weak${src##*/} as uid $uid (check its groups), "; fi ;;
        / | /etc | /root | /root/.ssh | /home | /var | /var/run | /run | /var/lib/docker | /boot | /proc | /sys)
          if [ "$line" = true ]; then strong="${strong}host $src read-write, "
          else weak="${weak}host $src read-only, "; fi ;;
      esac
    done < <(printf '%s\n' "$mounts")
    c_name[$c]=$name c_strong[$c]=$strong c_weak[$c]=$weak c_nets[$c]=$nets c_ports[$c]="" c_entry[$c]=0
    # Only services with ingress ports join the ingress network.
    case " $nets" in *" ingress "*) c_ports[$c]="via swarm ingress " ;; esac
    [ "$net" = host ] && c_ports[$c]="host network "

    ENTRY=0
    ports=$(docker inspect -f '{{range $p,$b := .NetworkSettings.Ports}}{{range $b}}{{$p}}|{{.HostIp}}|{{.HostPort}}{{println}}{{end}}{{end}}' "$c" 2>/dev/null)
    while IFS='|' read -r cport hip hport; do
      [ -n "$cport" ] || continue
      case "$cport" in */tcp) DOCKER_PORTS="$DOCKER_PORTS$hport " ;; esac
      case "$hip" in 127.* | ::1) continue ;; esac
      case " ${c_ports[$c]}" in *" $hport "*) ;; *) c_ports[$c]="${c_ports[$c]}$hport " ;; esac
      # The IPv6 wildcard duplicates the IPv4 row.
      [ "$hip" = :: ] && continue
      case "$cport" in */tcp) judge_port "${hip:-0.0.0.0}" "$hport" "${cport%/tcp}" "container $name" 1 ;; esac
    done < <(printf '%s\n' "$ports")
    if docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$c" 2>/dev/null | grep -qx 'POSTGRES_HOST_AUTH_METHOD=trust'; then
      emit fail high postgres.trust "$name accepts any password (POSTGRES_HOST_AUTH_METHOD is trust)"
      [ -n "${c_ports[$c]}" ] && ENTRY=1
    fi
    c_entry[$c]=$ENTRY
    [ -n "${c_ports[$c]}" ] && public_nets="$public_nets$nets "
  done

  for c in $ids; do
    strong=${c_strong[$c]} weak=${c_weak[$c]} name=${c_name[$c]}
    [ -n "$strong$weak" ] || continue
    how=""
    if [ -n "${c_ports[$c]}" ]; then how="public: ${c_ports[$c]% }"
    else
      for x in ${c_nets[$c]}; do
        case "$public_nets" in *" $x "*) how="shares network $x with a public container" ;; esac
      done
    fi
    x="$strong$weak"; x=${x%, }
    if [ -z "$strong" ]; then emit warn medium docker.host_access "$name sees the host: $x; ${how:-not public}"
    elif [ "${c_entry[$c]}" = 1 ]; then emit fail high docker.host_access "$name controls the host ($x) and has a weak public entry (${how#public: })"
    elif [ -n "$how" ]; then emit fail medium docker.host_access "$name controls the host ($x); $how; no weak entry found, so a bug in it is needed"
    else emit warn medium docker.host_access "$name controls the host ($x); not public and shares no network with a public container"; fi
  done

  # Swarm ingress ports are absent from docker inspect of the containers.
  for c in $(docker service ls -q 2>/dev/null); do
    name=$(docker service inspect -f '{{.Spec.Name}}' "$c" 2>/dev/null)
    ports=$(docker service inspect -f '{{range .Endpoint.Ports}}{{if eq .PublishMode "ingress"}}{{.Protocol}}|{{.TargetPort}}|{{.PublishedPort}}{{println}}{{end}}{{end}}' "$c" 2>/dev/null)
    while IFS='|' read -r line cport hport; do
      [ "$line" = tcp ] || continue
      DOCKER_PORTS="$DOCKER_PORTS$hport "
      judge_port 0.0.0.0 "$hport" "$cport" "swarm service $name" 1
    done < <(printf '%s\n' "$ports")
  done
  emit info - docker.present "$n running containers"
}

check_listeners() {
  local addr port proc rows seen=" "
  have ss || { emit skip high net.listeners "ss not found"; return; }
  rows=$(ss -Hltnp 2>/dev/null)
  while read -r _ _ _ local_addr _ proc; do
    [ -n "${local_addr:-}" ] || continue
    port=${local_addr##*:}; addr=${local_addr%:*}
    case "$addr" in 127.* | '[::1]' | '[::ffff:127.'* | *%lo) continue ;; esac
    case "$DOCKER_PORTS" in *" $port "*) continue ;; esac
    case "$seen" in *" $port "*) continue ;; esac
    seen="$seen$port "
    proc=$(sed -nE 's/.*\(\("([^"]+)".*/\1/p' < <(printf '%s\n' "${proc:-}"))
    judge_port "$addr" "$port" "$port" "${proc:-unknown process}" 0
  done < <(printf '%s\n' "$rows")
}

check_postgres() {
  local f bad="" found=0
  for f in /etc/postgresql/*/*/pg_hba.conf; do
    [ -e "$f" ] || continue; found=1
    [ -r "$f" ] || { emit skip high postgres.trust "needs root to read $f"; return; }
    awk '/^host/ && $NF=="trust" && $4 !~ /^(127\.|::1|localhost|samehost)/{f=1} END{exit !f}' "$f" && bad="$bad$f "
  done
  [ $found = 1 ] && verdict high postgres.trust "${bad:+trust for remote hosts in $bad}" "no remote trust rules"
}

check_web() {
  local roots r f code hit="" soft=""
  [ -d /etc/nginx ] || [ -d /etc/apache2 ] || { emit info - web.present "no nginx/apache config on host"; return; }
  roots=$(cat /etc/nginx/nginx.conf /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf /etc/apache2/sites-enabled/* 2>/dev/null |
    sed 's/#.*//' | grep -oE '(^|[;{[:space:]])(root|DocumentRoot)[[:space:]]+"?/[^;"[:space:]]*' | grep -oE '/.*' | sort -u)
  while read -r r; do
    [ -d "$r" ] || continue
    for f in .env .git/HEAD; do
      [ -e "$r/$f" ] || continue
      code=$(curl -ks -o /dev/null -m 3 -w '%{http_code}' "http://127.0.0.1/$f" 2>/dev/null)
      if [ "$code" = 200 ]; then hit="$hit$r/$f "; else soft="$soft$r/$f "; fi
    done
  done < <(printf '%s\n' "$roots")
  if [ -n "$hit" ]; then emit fail critical web.exposed_files "in web root, and the default site returns 200 for that path: $hit"
  elif [ -n "$soft" ]; then emit warn high web.exposed_files "in web root, not served by the default site; check each vhost: $soft"
  else emit pass critical web.exposed_files "no .env or .git in web roots"; fi
}

check_files() {
  local bad p n="" cmds
  bad=$(timeout 20 find /opt /srv /var/www /home /root -xdev -maxdepth 6 -name node_modules -prune -o -type f \( -name '.env' -o -name '.env.*' \) ! -name '*.example' ! -name '*.sample' -perm -004 -print 2>/dev/null | reachable | head -10 | tr '\n' ' ')
  verdict medium files.env_readable "${bad:+readable by every local user: $bad}" "no world-readable .env files found"
  bad=$(timeout 20 find /home /root /opt /srv -xdev -maxdepth 5 -type f \( -name 'id_rsa' -o -name 'id_ed25519' -o -name 'id_ecdsa' \) -perm /077 -print 2>/dev/null | reachable | head -10 | tr '\n' ' ')
  verdict high files.private_keys "${bad:+readable beyond owner: $bad}" "private key permissions ok"

  cmds=$(
    { awk '!/^[[:space:]]*#/ && (($1 ~ /^@/ && $2=="root") || $6=="root")' /etc/crontab /etc/cron.d/*
      grep -hvE '^[[:space:]]*#' /var/spool/cron/crontabs/root
      for p in /etc/systemd/system/*.service; do
        [ -f "$p" ] && ! grep -qE '^User=' "$p" && grep -hE '^Exec(Start|StartPre|StartPost|Reload)=' "$p"
      done; } 2>/dev/null | grep -oE '(^|[[:space:]=])[-@+!]*/[A-Za-z0-9_./-]+' | grep -oE '/.*' | sort -u
  )
  while read -r p; do
    case "$p" in '' | /dev/* | /proc/* | /sys/*) continue ;; esac
    [ -d "$p" ] && continue
    case "$p" in /bin/* | /usr/* | /sbin/* | *.log) [ -e "$p" ] || continue ;; esac
    weak_path "$p" && n="$n$p "
  done < <(printf '%s\n' "$cmds")
  verdict high files.root_jobs "${n:+run by root cron/systemd but replaceable by a non-root user: $n}" "root jobs use root-owned paths"

  bad=$(timeout 40 find / -xdev \( -path /var/lib/docker -o -path /var/lib/containerd -o -path /snap -o -path /proc \) -prune -o -type f -perm -4000 -print 2>/dev/null |
    grep -E '/(bash|dash|sh|zsh|find|vim?|nano|less|more|awk|gawk|mawk|python[0-9.]*|perl[0-9.]*|ruby|node|php[0-9.]*|env|cp|mv|tar|nmap|docker|systemctl|tee|dd|rsync)$' | tr '\n' ' ')
  verdict high files.suid_shell "${bad:+SUID binaries that give root: $bad}" "no known-dangerous SUID binaries"
}

check_agents() {
  local pid args uid f bad="" root_agents=""
  while read -r pid uid args; do
    case "$args" in
      *--dangerously-skip-permissions* | *--dangerously-bypass-approvals-and-sandbox*)
        # Print pid and uid only: arguments can contain prompts and keys.
        [ "$pid" != "$$" ] && bad="${bad}pid $pid uid $uid; " ;;
    esac
  done < <(ps -eo pid=,uid=,args= 2>/dev/null)
  for f in /root/.claude/settings.json /home/*/.claude/settings.json; do
    grep -qsE '"defaultMode"[[:space:]]*:[[:space:]]*"bypassPermissions"' "$f" && root_agents="$root_agents$f "
  done
  bad="${bad:+running without approvals: $bad}${root_agents:+bypassPermissions set in: $root_agents}"
  if [ -n "$bad" ]; then emit warn medium agent.unattended "$bad"
  else emit pass medium agent.unattended "no agents running without approvals"; fi
}

main() {
  local grade note=""
  printf '# breachpath 0.3.1\n# status\tseverity\tcheck\tevidence\n'
  [ "$(uname -s)" = Linux ] || { echo "breachpath: Linux only" >&2; exit 2; }
  HOST_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
  [ "$(id -u)" = 0 ] || emit skip high run.root "not root: results are incomplete"
  check_system; check_accounts; check_ssh; check_firewall
  check_docker; check_listeners; check_postgres; check_web; check_files; check_agents
  if [ $N_CRIT -gt 0 ]; then grade=F
  elif [ "$(id -u)" != 0 ]; then grade='?'
  elif [ $N_HIGH -ge 2 ]; then grade=D
  elif [ $N_HIGH = 1 ] || [ $N_MED -ge 3 ]; then grade=C
  elif [ $N_MED -ge 1 ]; then grade=B
  else grade=A; fi
  [ $N_SKIP -gt 0 ] && note=" INCOMPLETE ($N_SKIP checks skipped)"
  printf '# grade %s%s critical=%s high=%s medium=%s\n' "$grade" "$note" $N_CRIT $N_HIGH $N_MED
}

# stdin carries this script under `bash -s`; keep children from consuming it.
main "$@" </dev/null
