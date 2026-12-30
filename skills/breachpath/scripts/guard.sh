#!/usr/bin/env bash
# Dead-man switch for SSH and ufw changes: undoes them unless confirmed in time.
# Usage: guard.sh arm [SECONDS] | confirm | rollback | status
set -u
export LC_ALL=C PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
STATE=/var/lib/breachpath
ARMED=$STATE/armed
die() { echo "guard: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "must run as root"

reload_ssh() {
  if [ -d /run/systemd/system ]; then systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
  elif [ -s /run/sshd.pid ]; then kill -HUP "$(cat /run/sshd.pid)"; fi
}
ufw_active() { command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; }

arm() {
  local secs="${1:-180}" p
  case "$secs" in *[!0-9]* | '') die "seconds must be a number" ;; esac
  [ "$secs" -ge 5 ] && [ "$secs" -le 3600 ] || die "seconds must be 5..3600"
  [ -e "$ARMED" ] && die "already armed; confirm or rollback first"
  umask 077; mkdir -p "$STATE"
  local new; new=$(mktemp -d "$STATE/new.XXXXXX") || die "cannot create state"
  mkdir "$new/files"
  for p in /etc/ssh/sshd_config /etc/ssh/sshd_config.d /etc/ufw /etc/default/ufw; do
    [ -e "$p" ] || continue
    mkdir -p "$new/files$(dirname "$p")" && cp -a "$p" "$new/files$p" || die "backup of $p failed"
  done
  ufw_active && touch "$new/ufw-was-active"
  # Run from the state dir: the original may be deleted before the timer fires.
  cp "$0" "$new/guard.sh" || die "cannot copy script (run it from a file, not stdin)"
  mv "$new" "$ARMED" || die "cannot arm"
  if [ -d /run/systemd/system ]; then
    systemd-run --quiet --collect --unit=breachpath-rollback --on-active="$secs" --timer-property=AccuracySec=1s \
      /bin/bash "$ARMED/guard.sh" rollback || { mv "$ARMED" "$STATE/failed.$(date +%s)"; die "timer failed; do not make changes"; }
  else
    setsid bash -c "sleep $secs; exec bash $ARMED/guard.sh rollback" >/dev/null 2>&1 </dev/null &
    echo $! >"$ARMED/pid"
  fi
  echo "armed: rollback in ${secs}s unless confirmed"
}

confirm() {
  local dest pid
  dest="$STATE/confirmed.$(date +%s).$$"
  # rename is atomic, so confirm and rollback cannot both win
  mv "$ARMED" "$dest" 2>/dev/null || die "nothing armed (already rolled back?)"
  if [ -d /run/systemd/system ]; then systemctl stop breachpath-rollback.timer 2>/dev/null || true
  elif pid=$(cat "$dest/pid" 2>/dev/null); then kill -- "-$pid" 2>/dev/null || kill "$pid" 2>/dev/null || true; fi
  echo "confirmed: changes kept, backup in $dest"
}

rollback() {
  local dest p rc=0
  dest="$STATE/rolledback.$(date +%s).$$"
  mv "$ARMED" "$dest" 2>/dev/null || die "nothing armed"
  for p in /etc/ssh/sshd_config /etc/ssh/sshd_config.d /etc/ufw /etc/default/ufw; do
    [ -e "$dest/files$p" ] || continue
    mkdir -p "$dest/rejected$(dirname "$p")"
    [ ! -e "$p" ] || cp -a "$p" "$dest/rejected$p"
    if [ -d "$dest/files$p" ]; then
      mkdir -p "$p"; find "$p" -mindepth 1 -delete; cp -a "$dest/files$p/." "$p/" || rc=1
    else cp -a "$dest/files$p" "$p" || rc=1; fi
  done
  if [ -e "$dest/ufw-was-active" ]; then ufw --force enable >/dev/null && ufw reload >/dev/null || rc=1
  elif ufw_active; then ufw --force disable >/dev/null || rc=1; fi
  reload_ssh || rc=1
  [ $rc = 0 ] && echo "rolled back; rejected files in $dest/rejected" || die "rollback had errors; see $dest"
}

case "${1:-}" in
  arm) shift; arm "$@" ;;
  confirm) confirm ;;
  rollback) rollback ;;
  status) if [ -e "$ARMED" ]; then echo armed; else echo "not armed"; fi ;;
  *) echo "usage: guard.sh arm [SECONDS] | confirm | rollback | status" >&2; exit 2 ;;
esac
