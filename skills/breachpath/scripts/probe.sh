#!/usr/bin/env bash
# TCP connect check from outside the server. Only for hosts you own or may test.
# Usage: probe.sh HOST [PORT...]
set -u
host="${1:-}"; [ $# -gt 0 ] && shift
case "$host" in '' | -* | */* | *[!A-Za-z0-9.:_-]*) echo "usage: probe.sh HOST [PORT...] (one host, no ranges)" >&2; exit 2 ;; esac
command -v nc >/dev/null || { echo "probe.sh: nc is required" >&2; exit 2; }
[ $# -gt 0 ] || set -- 22 80 443 2375 2376 2379 3000 3306 5432 5672 5678 5984 6379 8000 8080 8123 9000 9200 9443 10000 11211 15672 18789 27017
for p in "$@"; do case "$p" in '' | *[!0-9]*) echo "bad port: $p" >&2; exit 2 ;; esac; done
# macOS nc needs -G for the connect timeout; elsewhere -w covers it.
flags="-w 3"; [ "$(uname -s)" = Darwin ] && flags="-G 3 -w 3"
export host flags
# shellcheck disable=SC2016,SC2086
printf '%s\n' "$@" | xargs -P 8 -I{} sh -c 'if nc -z $flags "$host" "$1" </dev/null >/dev/null 2>&1; then echo "open $1"; else echo "not-open $1"; fi' _ {} | sort -k1,1r -k2,2n
