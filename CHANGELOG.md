# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions: [SemVer](https://semver.org).

## 0.3.1

- `npx breachpath root@server`: audit without an AI agent. It runs the collector over SSH, checks ports from your machine, joins the most common attack paths by fixed rules and prints a report or JSON
- The collector no longer uses here-strings, which some bash versions back with a short-lived file in `/tmp`

## 0.2.1

- Automatic updates pass only if they are also scheduled and not turned off by `APT::Periodic::Enable`. Found by a full agent run on the lab
- Demo recording in the README

## 0.2.0

- One `docker.host_access` row per container replaces `docker.sock_mount`, `docker.privileged` and `docker.host_mount`
- Its severity now depends on how an attacker could get in: high with a weak public entry, medium if the container is public or shares a network with one that is, otherwise a warning that does not affect the grade. A usual Traefik setup no longer drops a server to C or D

## 0.1.0

First version.

- Read-only collector for Ubuntu and Debian with a grade from A to F
- Outside port probe for macOS and Linux
- Rollback guard for SSH and ufw changes
- Attack path and fix references for the agent
- Weak and tidy lab servers on Ubuntu 22.04 and 24.04
