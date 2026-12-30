# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions: [SemVer](https://semver.org).

## 0.4.0

Command line
- Shows what it is doing, gives up on a silent server after 10 seconds and explains what went wrong
- Asks for the `sudo` password when the server needs one
- Compares each run with the previous one: what is fixed, what is new. `--no-save` turns this off
- `--fail-below GRADE` for CI
- Checks IPv6 when the host name has an IPv6 address or `--ipv6` is given, and tries DNS, NTP and memcached over UDP

New checks
- `net.firewall_ipv6`: IPv4 is filtered but IPv6 is not
- `net.public_udp`: public DNS, NTP, SNMP, memcached and similar services
- `db.noauth`: MongoDB, Elasticsearch and MySQL without a password
- `panel.open`: unclaimed Portainer and n8n, and Traefik API, Prometheus, Jupyter and Docker registry without a login
- `web.exposed_files` now asks the sites themselves, including those in containers, behind Traefik and in Caddy, each under its own domain

Releases
- A GitHub release publishes the npm package with provenance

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
