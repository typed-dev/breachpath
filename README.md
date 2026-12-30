<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
    <img alt="breachpath" src="assets/banner-light.svg" width="760">
  </picture>
</h1>

<p align="center"><b>Lynis gives you 200 warnings. breachpath shows the few ways your server would actually be hacked,<br>and closes them without locking you out.</b></p>

<p align="center">
  <a href="https://github.com/typed-dev/breachpath/actions/workflows/test.yml"><img alt="Tests" src="https://github.com/typed-dev/breachpath/actions/workflows/test.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <img alt="Ubuntu and Debian" src="https://img.shields.io/badge/server-Ubuntu%20%7C%20Debian-E95420">
  <img alt="No dependencies" src="https://img.shields.io/badge/dependencies-none-brightgreen">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#install-the-agent-skill">Agent skill</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#what-it-checks">Checks</a> ·
  <a href="#limits">Limits</a> ·
  <a href="CONTRIBUTING.md">Contribute</a>
</p>

A command-line audit, and an agent skill for Claude Code, Codex, Cursor and other tools that read `SKILL.md`. For Ubuntu and Debian servers you own.

## What you get

<p align="center"><img src="assets/demo.gif" width="800" alt="An agent audits a weak server, finds three attack paths and grade F, fixes them with an SSH rollback guard, and audits again: grade B"></p>

<p align="center"><sub>Condensed from a real run with Claude Code on the bundled <a href="lab">lab</a>. The audit took 34 seconds, the fixes and second audit 80.</sub></p>

`ufw status` says only ports 22 and 80 are open. The server can still be taken over:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/path-dark.svg">
    <img alt="Attack path: ufw blocks port 6379, but Docker publishes Redis past it. Redis has no password, its container mounts docker.sock, and that gives root on the host." src="assets/path-light.svg" width="760">
  </picture>
</p>

```
Grade: F

1. CRITICAL, confirmed: internet → root in 3 steps
   1. Redis is reachable on :6379; Docker publishes it past ufw
   2. It has no password
   3. Its container runs as root and mounts docker.sock → host root
   Fix: publish the port on 127.0.0.1 only and drop the docker.sock mount
```

This is an example report for the weak server in the bundled [lab](lab).

## Quick start

No AI agent needed. You need Node.js and SSH access to the server:

```bash
npx breachpath root@YOUR_SERVER
```

<p align="center"><img src="assets/cli.gif" width="800" alt="npx breachpath finds open attack paths on a weak server, and after the fixes shows what changed since the last run"></p>

It reads the server, checks which ports answer from your machine, and prints the grade and the most common attack paths. It changes nothing on the server.

- **Not root?** It asks for your `sudo` password, sends it over SSH and does not save it.
- **SSH options** go after `--`: `npx breachpath deploy@YOUR_SERVER -- -p 2222`
- **Run it again** after a fix to see what is fixed and what is new. The last result stays on your machine, in `~/.local/state/breachpath` (`%LOCALAPPDATA%` on Windows). `--no-save` turns this off.
- **In CI:** `npx breachpath --fail-below B root@YOUR_SERVER` exits with 1 if the grade is worse than B. `--json` prints the facts.

## Install the agent skill

The agent goes further: it explains less obvious paths, applies fixes you approve and checks the result.

```bash
npx skills add typed-dev/breachpath
```

Then ask:

> Audit my server: ssh deploy@example.com

<details>
<summary><b>Other ways to install</b></summary>

As a Claude Code plugin:

```bash
claude plugin marketplace add typed-dev/breachpath
claude plugin install breachpath@breachpath
```

By hand:

```bash
git clone https://github.com/typed-dev/breachpath
cp -r breachpath/skills/breachpath YOUR_AGENT_SKILLS_DIR/
```

Without Node.js, the collector alone:

```bash
ssh HOST 'sudo bash -s' < skills/breachpath/scripts/collect.sh
```
</details>

| | `npx breachpath` | Agent skill |
|---|---|---|
| Facts, grade, outside port check | yes | yes |
| Attack paths | common ones, by fixed rules | reasoned from all the facts |
| Fixes with rollback, second audit | no | yes |
| Data sent to an AI provider | none | container names, paths and other facts |

## How it works

1. **Collect.** A script streams over SSH, reads the configuration and prints facts. It installs and stores nothing.
2. **Look from outside.** Your machine checks which ports are really reachable. Docker's published ports bypass ufw, and `ufw status` will not tell you.
3. **Connect.** The agent joins facts into attack paths, drops the noise and marks each path confirmed or possible.
4. **Fix, if you agree.** One change at a time, with a diff first. SSH and ufw changes undo themselves unless a new login confirms them.
5. **Check again.** A path is closed only when the new output shows it.

| Safety | How |
|---|---|
| Read-only audit | Tests compare the server's system directories before and after |
| No lockouts | Rollback is tested with and without systemd |
| Secrets stay put | Reports names and paths, not values; output is also redacted |
| Hostile servers | Output is treated as data; file names cannot forge report rows |

## What it checks

| Area | Examples |
|---|---|
| Network | Host firewall for IPv4 and IPv6, public databases, admin panels, risky UDP services, Docker API, Swarm ports |
| Docker | ufw bypass, `docker.sock` and `containerd.sock`, privileged containers, host mounts |
| Access | SSH login, extra root accounts, empty passwords, sudo, docker group |
| Data | Redis, MongoDB, Elasticsearch and MySQL without a password, Postgres `trust`, readable secrets and keys |
| Websites | `.env` and `.git` that anyone can download, also from containers and behind Traefik, nginx or Caddy |
| Panels | Unclaimed Portainer and n8n; Traefik API, Prometheus, Jupyter and Docker registry without a login |
| Escalation | Root jobs other users can replace, dangerous SUID binaries |
| Upkeep | Security updates, automatic updates, reboots, end of life |
| AI agents | Agents running without approvals |

A container that controls the host, such as Traefik with `docker.sock`, counts by how an attacker could get into it: high with a weak public entry, medium if it is public or next to a public container, otherwise only a warning.

**Grade.** Any critical failure: F. Two or more high: D. One high, or three medium: C. One or two medium: B. Otherwise A. Skipped checks mark the grade incomplete; without root there is no grade unless something critical is found.

## Limits

- An A means none of these checks failed. It does not mean the server cannot be hacked.
- It does not test your application code, CVEs in your images, rootless Docker, Podman or Kubernetes.
- UDP is only partly visible from outside: DNS, NTP and memcached are asked, and silence proves nothing.
- MySQL passwords are not tried. An empty one is found only from container settings or `skip-grant-tables`.
- To test websites and panels, the server sends ordinary requests to itself. They appear in its access logs.
- Provider firewalls are invisible from inside; that is what the outside probe is for.
- It does not detect an existing compromise. A compromised server can lie to any tool that runs on it.
- With the agent skill, facts such as container names and paths go to your AI provider.
- [Lynis](https://github.com/CISOfy/lynis) covers far more settings and compliance. Use both.

## Development

`bash test/run.sh` starts weak and tidy servers in Docker and checks what is found, what must not be, and the rollback. See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities through [SECURITY.md](SECURITY.md).

Audit only servers you own or have permission to test.

## License

[MIT](LICENSE). The repository contains no third-party code. The lettering in the banner and diagram is outlined from [Inter](https://github.com/rsms/inter) (SIL OFL 1.1). The tests download Ubuntu packages and the Redis and ShellCheck images, which keep their own licenses.
