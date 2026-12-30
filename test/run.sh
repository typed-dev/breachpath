#!/usr/bin/env bash
# End-to-end tests on disposable local labs. Needs Docker; publishes no ports.
set -u
cd "$(dirname "$0")/.." || exit 1
docker info >/dev/null 2>&1 || { echo "Docker is not running" >&2; exit 1; }
S=skills/breachpath/scripts; ID="breachpath-test-$$"; OUT=$(mktemp -d); mkdir -p lab/cache
cleanup() {
  docker ps -aq --filter "label=$ID" | xargs docker rm -fv >/dev/null 2>&1
  docker network rm "$ID" >/dev/null 2>&1
  rm -rf "$OUT"
}
trap cleanup EXIT

[ -s lab/cache/redis.tar ] || { docker pull -q redis:7-alpine && docker save redis:7-alpine -o lab/cache/redis.tar; } || exit 1
build() { docker build -q --build-arg "BASE=$1" -t "$2" lab >/dev/null; }
build ubuntu:24.04 breachpath-lab:24.04 & b1=$!
build ubuntu:22.04 breachpath-lab:22.04 & b2=$!
wait $b1 || exit 1; wait $b2 || exit 1
docker network create --internal "$ID" >/dev/null || exit 1

ok() { echo "ok   [$L] $1"; }
bad() { echo "FAIL [$L] $1"; }
row() { if grep -qE "^$1"$'\t'"[a-z-]+"$'\t'"$2"$'\t'".*$3" "$R"; then ok "$2 $1 $3"; else bad "$2 expected $1 $3; got: $(grep -F "$2" "$R")"; fi; }
snap() { docker exec "$C" bash -c 'find /etc /root /home /srv /opt /var/www /var/lib/apt /var/cache/apt /usr/local /tmp -xdev -printf "%p %m %u %s %T@ %C@\n" | sort'; }

lab() { # tag mode
  L="$1-$2"; C="$ID-$L"; R="$OUT/$L.tsv"
  docker run -d --privileged --name "$C" --label "$ID" --network "$ID" -e "LAB_MODE=$2" \
    -v "$PWD/lab/cache:/images:ro" "breachpath-lab:$1" >/dev/null || { bad "start"; return; }
  for _ in $(seq 60); do docker exec "$C" test -e /run/lab-ready && break; sleep 1; done
  docker exec "$C" test -e /run/lab-ready || { bad "not ready: $(docker logs "$C" 2>&1 | tail -3)"; return; }
  # Docker inside the lab touches files for a moment after start; wait until it is quiet.
  local before now; before=$(snap)
  for _ in $(seq 15); do sleep 1; now=$(snap); [ "$before" = "$now" ] && break; before=$now; done
  docker exec -i "$C" bash -s <"$S/collect.sh" >"$R" 2>"$R.err"
  now=$(snap)
  [ "$before" = "$now" ] && ok "collector changed no files" || bad "files changed: $(diff <(echo "$before") <(echo "$now") | grep '^[<>]' | head -4)"
  grep -q '<<' <(grep -v '^ *#' "$S/collect.sh" | sed 's/(([^)]*<<[^)]*))//g') && bad "collector uses a here-document" || ok "collector uses no here-documents"
  [ -s "$R.err" ] && bad "stderr: $(head -3 "$R.err")" || ok "no stderr"
  grep -q CANARY "$R" && bad "secret leaked" || ok "no secrets in output"
  row pass net.public_datastore 'postgres .*blocked by ufw'
  local reach; reach=$(docker run --rm --label "$ID" --network "$ID" -v "$PWD/$S:/s:ro" --entrypoint bash "breachpath-lab:$1" /s/probe.sh "$C" 22 5432 6379 | tr '\n' ' ')
  # The CLI sees a stand-in ssh that enters the lab container.
  local sh="$OUT/bin-$L"; mkdir -p "$sh"
  printf '#!/usr/bin/env bash\n[ "$1" = -G ] && exit 0\n[[ "$*" == *ops@lab* ]] && user="-u ops"\nexec docker exec -i ${user:-} %s bash -c "${@: -1}"\n' "$C" >"$sh/ssh"; chmod +x "$sh/ssh"
  local cli; cli=$(PATH="$sh:$PATH" node bin/breachpath.mjs --no-probe --no-save root@lab 2>&1)
  if [ "$2" = vulnerable ]; then
    grep -q 'Grade: F' <<<"$cli" && grep -q 'internet → Redis → root on the host' <<<"$cli" && ok "npx report shows the path" || bad "npx report: $cli"
    [ "$reach" = "open 22 open 6379 not-open 5432 " ] && ok "outside view: Redis reachable despite ufw" || bad "outside view: $reach"
    row fail redis.noauth 'without a password'; row fail net.public_datastore 'redis .*bypasses ufw'
    row fail net.public_datastore 'mysql .*swarm service ingress-db'; row pass net.swarm ':2377 .*blocked by ufw'
    row fail docker.host_access 'cache controls the host .*weak public entry'; row fail ssh.root_login password; row fail ssh.password_auth yes
    row fail web.exposed_files ':8088 .container blog. /.env'; row fail web.exposed_files 'shop.lab.test /.env'
    row fail panel.open 'Portainer without an administrator'; row fail db.noauth 'empty root password and is public'
    row fail net.firewall_ipv6 'IPv6 is not'; row warn net.public_udp 'snmp .*allowed by ufw'
    PATH="$sh:$PATH" node bin/breachpath.mjs --no-probe --no-save --fail-below D root@lab >/dev/null 2>&1; [ $? = 1 ] && ok "--fail-below fails" || bad "--fail-below exit code"
    row fail web.exposed_files '/var/www/site/.env'; row fail files.env_readable /srv/app/.env
    row fail files.root_jobs /opt/jobs/backup.sh; row fail files.suid_shell /usr/local/bin/find
    row fail sys.auto_updates 'not enabled'; row warn acct.docker_group deploy
    grep -q '^fail.critical.fake' "$R" && bad "hostile file name forged a row" || ok "hostile file name cannot forge a row"
    grep -q '^# grade F' "$R" && ok "grade F" || bad "$(tail -1 "$R")"
  elif [ "$2" = panel ]; then
    row fail docker.host_access 'proxy controls .*public: 443; no weak entry'
    row fail docker.host_access 'app controls .*shares network web'
    row warn docker.host_access 'agent controls .*not public'
    row fail sys.auto_updates 'Enable 0 turns them off'
    [ "$(grep -cE '^(fail|warn).*docker' "$R")" = 3 ] && ok "one row per container" || bad "rows: $(grep -E '^(fail|warn)' "$R")"
    grep -q '^# grade C critical=0 high=0 medium=3' "$R" && ok "grade C" || bad "$(tail -1 "$R")"
  else
    [ "$reach" = "open 22 not-open 5432 not-open 6379 " ] && ok "outside view: only SSH" || bad "outside view: $reach"
    grep -qE '^(fail|warn|skip)' "$R" && bad "false positives: $(grep -E '^(fail|warn|skip)' "$R")" || ok "no findings"
    grep -q '^# grade A critical' "$R" && ok "grade A" || bad "$(tail -1 "$R")"
    grep -q 'Grade: A' <<<"$cli" && grep -q 'No known attack path' <<<"$cli" && ok "npx report is clean" || bad "npx report: $cli"
    row pass net.firewall_ipv6 filtered; row pass net.public_udp 'blocked by ufw'
    PATH="$sh:$PATH" node bin/breachpath.mjs --no-probe --no-save --fail-below B root@lab >/dev/null 2>&1 && ok "--fail-below passes" || bad "--fail-below exit code"
    local pw; pw=$(PATH="$sh:$PATH" python3 test/sudo.py) && ok "sudo password: wrong refused, right accepted, neither shown" || bad "sudo: $pw"
    guard
  fi
}

guard() {
  docker cp -q "$S/guard.sh" "$C:/root/guard.sh"
  local cfg=/etc/ssh/sshd_config.d/00-lab.conf sum
  g() { docker exec "$C" bash -c "$1"; }
  sum=$(g "sha256sum $cfg")
  g "bash /root/guard.sh arm 6 && rm /root/guard.sh && echo 'PasswordAuthentication yes' >$cfg && touch /etc/ssh/sshd_config.d/99-new.conf && ufw --force disable" >/dev/null
  for _ in $(seq 40); do g "ls -d /var/lib/breachpath/rolledback.* >/dev/null 2>&1 && ufw status | grep -q 'Status: active'" && break; sleep 0.5; done
  [ "$sum" = "$(g "sha256sum $cfg")" ] && g "test ! -e /etc/ssh/sshd_config.d/99-new.conf" && g "ufw status | grep -q 'Status: active'" && g "sshd -t && kill -0 \$(cat /run/sshd.pid)" &&
    ok "guard: unconfirmed change rolled back" || bad "guard: rollback"
  docker cp -q "$S/guard.sh" "$C:/root/guard.sh"
  g "bash /root/guard.sh arm 5 && echo '# kept' >>$cfg && bash /root/guard.sh confirm" >/dev/null
  sleep 6
  g "grep -q '# kept' $cfg" && ok "guard: confirmed change kept" || bad "guard: confirm"
}

# Real servers take the systemd branch of the guard.
systemd_guard() {
  L=24.04-systemd; C="$ID-$L"
  docker run -d --privileged --cgroupns private --name "$C" --label "$ID" --network "$ID" --tmpfs /run --tmpfs /tmp \
    --entrypoint /sbin/init breachpath-lab:24.04 >/dev/null || { bad "start"; return; }
  for _ in $(seq 60); do docker exec "$C" systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded' && break; sleep 0.5; done
  docker exec "$C" bash -c "sed -i 's/^IPV6=.*/IPV6=no/' /etc/default/ufw; echo 'PasswordAuthentication no' >/etc/ssh/sshd_config.d/00-lab.conf
    ufw allow 22/tcp; ufw --force enable; systemctl restart ssh" >/dev/null 2>&1
  docker exec "$C" test -d /run/systemd/system || { bad "systemd did not start"; return; }
  guard
  docker exec "$C" systemctl list-timers --all | grep -q breachpath && bad "guard timer left behind" || ok "no guard timer left behind"
}
nonroot() {
  L=nonroot
  docker run --rm -i --label "$ID" --network none -u nobody --entrypoint bash breachpath-lab:24.04 -s <"$S/collect.sh" 2>&1 | grep -q '^# grade ? INCOMPLETE' && ok "no grade without root" || bad "grade without root"
}

lab 24.04 vulnerable >"$OUT/1" 2>&1 &
lab 24.04 hardened >"$OUT/2" 2>&1 &
lab 22.04 vulnerable >"$OUT/3" 2>&1 &
lab 22.04 hardened >"$OUT/4" 2>&1 &
lint() {
  if docker run --rm -v "$PWD:/mnt:ro" koalaman/shellcheck:stable -S warning $S/*.sh lab/entrypoint.sh test/run.sh; then echo "ok   shellcheck"; else echo "FAIL shellcheck"; fi
}
lint >"$OUT/5" 2>&1 &
lab 24.04 panel >"$OUT/8" 2>&1 &
systemd_guard >"$OUT/6" 2>&1 &
nonroot >"$OUT/7" 2>&1 &
{ if node --test test/cli.test.mjs; then echo "ok   cli unit tests"; else echo "FAIL cli unit tests"; fi; } >"$OUT/9" 2>&1 &
wait
cat "$OUT"/[1-9]
[ -n "${KEEP_REPORTS:-}" ] && mkdir -p "$KEEP_REPORTS" && cp "$OUT"/*.tsv "$KEEP_REPORTS"
fails=$(cat "$OUT"/[1-9] | grep -c '^FAIL'); oks=$(cat "$OUT"/[1-9] | grep -cE '^ok {3}')
echo "passed=$oks failed=$fails"
[ "$fails" = 0 ] && [ "$oks" -ge 105 ]
