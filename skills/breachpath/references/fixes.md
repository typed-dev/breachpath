# Fixes

Show the diff, get approval, back up, apply, verify. Prefer the smallest change that breaks the path.

## Docker port exposed past ufw
In compose, bind to loopback, then `docker compose up -d SERVICE` (recreates the container, seconds of downtime):
```diff
-      - "6379:6379"
+      - "127.0.0.1:6379:6379"
```
If only other containers use it, remove `ports` entirely. Check that data lives in a volume before recreating. If remote clients need it, use an SSH tunnel or a private network. Containers started with `docker run` must be recreated with the same options; show the full command first.

## Redis without a password
Bind to loopback first. Then add `requirepass` or an ACL, and update clients in the same change or they will fail. The user generates and enters the password; keep it out of chat.

## Databases without a password
Close the port first (see above). MongoDB: create an administrator, then turn on `security.authorization`. MySQL: set a root password. Elasticsearch: turn on `xpack.security`. Update clients in the same change; the user enters passwords, not you.

## Open control panel
Bind the port to loopback and use an SSH tunnel. If Portainer or n8n was unclaimed on a public port, check whether a stranger already created an account. Traefik: remove `--api.insecure` or `api.insecure: true`.

## IPv6 not filtered
Use the guard. With ufw set `IPV6=yes` in `/etc/default/ufw` and run `ufw reload`; check with `ip6tables -S INPUT`. With custom rules, repeat the IPv4 policy for IPv6, keeping ICMPv6 allowed.

## docker.sock in a container
Remove the mount if unused. Traefik, Portainer, Coolify and Dokploy need it: then keep it, keep the panel off the public internet, or put a filtering socket proxy in front.

## SSH
Use the guard. First confirm that the user already logs in with a key and, if disabling root, that another sudo user works. Coolify and Dokploy may need root key login: use `prohibit-password` there.
```
# /etc/ssh/sshd_config.d/00-breachpath.conf (first match wins, so sort early)
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
```
`sshd -t && systemctl reload ssh`, then check `sshd -T`. Do not change the SSH port in this version: the guard does not cover systemd socket activation.

## Firewall
Use the guard. Allow the real SSH port (`ssh.ports`) before enabling:
```
ufw allow 22/tcp && ufw allow 80/tcp && ufw allow 443/tcp
ufw default deny incoming && ufw --force enable
```
List other public listeners first; they will stop being reachable.

## Files in the web root
Move `.env` and `.git` out of the web root, or deny dotfiles in nginx (`location ~ /\.(?!well-known) { return 404; }`), `nginx -t`, reload. If it was served, treat the secrets as leaked and rotate them.

## Root job on a user-writable path
`chown root:root` the script and every directory above it that the user owns, and `chmod go-w`. If a deploy user must update it, run the job as that user instead.

## SUID binaries
`chmod u-s PATH`. Check `dpkg -S PATH` first; an unpackaged SUID copy of a shell or `find` can be a backdoor. Stop and tell the user before removing evidence.

## Readable .env and keys
`chmod 600`, with the owner set to the service user. Verify that the service still starts.

## Updates
`apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades`. Then check that `apt-config dump APT::Periodic::Enable` is not `0` and that `apt-daily-upgrade.timer` is active. Agree on a time for `apt upgrade` and reboots.
