# Path building blocks

Each row links facts to what an attacker gains. A path needs an entry, zero or more pivots, and an impact.

## Entry points

| Facts | Gives | Watch out |
|---|---|---|
| `redis.noauth` fail | Read and write all data; often code execution in the Redis process | A `pass` here with an exposed port still means password guessing |
| `net.public_datastore` fail | Login surface for guessing and unpatched bugs | Not a breach by itself unless auth is missing |
| `postgres.trust` fail + port exposed | Database superuser; `COPY ... PROGRAM` runs commands as the postgres user | Confined to the container if it runs in one |
| `net.docker_api` fail | Host root if the API has no TLS client auth | 2376 normally uses TLS: call it possible |
| `ssh.root_login` fail | Root by password guessing | Needs a weak or leaked password: possible, not confirmed |
| `ssh.password_auth` fail | A user shell by password guessing | Same |
| `web.exposed_files` fail | Secrets or source code | Impact depends on what the secrets open; do not read them |
| `net.public_admin` warn | Panel login; an unclaimed fresh install can be taken over | Port number is only a guess at the product |
| `net.swarm` warn | Cluster management surface; joining needs a token | Not a breach by itself. UDP 4789 (overlay traffic) is not checked and should be closed to the internet too |

## Pivots

| Facts | From → to |
|---|---|
| `docker.sock_mount` fail | Code in that container → host root. A read-only mount does not help |
| `docker.sock_mount` warn | Only if the process can open the socket (group membership) |
| `docker.privileged` fail | Code in that container → host root |
| `docker.host_mount` fail | Code in that container → writes to host files |
| `docker.sock_perms` fail | Any local user → host root |
| `acct.docker_group` warn | That user → host root |
| `acct.sudo_nopasswd` warn | That user → root |
| `files.root_jobs` fail | Owner of the file or directory → root on the next run |
| `files.suid_shell` fail | Any local user → root |
| `files.env_readable` fail | Any local user → app secrets |
| `files.private_keys` fail | Any local user → other servers |
| `agent.unattended` warn | Prompt injection in what the agent reads → that user's rights |

## Common mistakes

- **Docker and ufw.** Published Docker ports are handled before ufw's rules, so `ufw deny 6379` does nothing for them.
- **A container is a boundary.** Code execution in an unprivileged container with no socket or sensitive mounts is not host root. End the path there.
- **`warn` is context.** `NOPASSWD` sudo is the default on cloud images. Use it as a pivot, not as a headline.
- **A user must be reachable.** `files.root_jobs` matters only if something can become that user first. Name what.
