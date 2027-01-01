# Injecting secrets at runtime

`voidgrid-secrets run` starts another container's real command with its
secrets already in place: it fetches every secret a machine token may
read, puts them into the environment (or into files on an in-memory
mount), then replaces itself with the real command. The values are never
written to disk and never appear in `docker inspect`.

```text
voidgrid-secrets run [--url URL] [--ca-file PATH] [--token-file PATH] [--files DIR] [--timeout 30s] -- command [args...]
```

If the consuming image reads its secrets from files (`*_FILE` variables),
[agent mode](#agent-mode-no-wrapper) avoids wrapping it at all: one
sidecar keeps every consumer's secrets as files on a shared in-memory
volume, and picks up changed values without a restart.

Why not compose `environment:` or a `.env` file? Anything set there is
resolved on the host and stored in the container's configuration on disk,
readable by anyone who can run `docker inspect`. `run` injects inside the
container, at process start, so only the process itself ever holds the
values.

## 1. Create a token and grant it secrets

In the web UI, go to tokens, create a token for the service (it's shown
once), then press **add secrets** (on that screen, or on the token's page
later) and tick each secret that service needs. A token
starts with no grants, and a token with none reads nothing. Each grant has
an environment variable name: set one explicitly (e.g. `POSTGRES_PASSWORD`)
or leave it blank to derive it from the secret's name (`db-password`
becomes `DB_PASSWORD`). A token can't have two secrets under the same name.
The token's page lists every name it exposes.

Give each service its own token, scoped to just its secrets.

## 2. Get the binary into the container

The binary is fully static, so it runs in any linux/amd64 image, including
distroless and scratch images. It also needs the server's certificate,
`voidgrid-ca.crt`, to be sure it talks to the right server, and finds it by itself
when it is beside the binary. (Going through a reverse proxy at an address
like `https://secrets.example.com` needs only the certificates any image has for
the web.) Pick one:

- **From the server itself (recommended).** On every start the server
  publishes a copy of its own executable and its certificate into a `bin` directory beside its
  database (`/data/bin`; change it with `VOIDGRID_EXPORT_DIR`, or set that to
  empty to turn it off). Any container can mount that directory read-only and
  use the binary: no helper container, no custom image, and upgrading the
  server refreshes the file. The files are replaced atomically and only when they
  changed. Mount it with a **bind mount** or a **named-volume subpath**; both
  are described in [Sharing the server's binary](#sharing-the-servers-binary)
  below.

- **From a volume of its own**, if you'd rather not mount part of the server's data
  volume. Let the server publish into it:

  ```yaml
  voidgrid-secrets:
    environment:
      VOIDGRID_EXPORT_DIR: /export
    volumes:
      - voidgrid-bin:/export
  ```

  and in the consuming service:

  ```yaml
    depends_on:
      voidgrid-secrets:
        condition: service_healthy
    volumes:
      - voidgrid-bin:/opt/voidgrid:ro
  ```

  This replaces the helper service older examples had (`voidgrid-secrets-bin`), which
  copies the binary but has no certificate to copy.

- **In your own Dockerfile:**

  ```dockerfile
  COPY --from=ghcr.io/voidgrid/voidgrid-secrets:beta-hardened /usr/local/bin/voidgrid-secrets /usr/local/bin/voidgrid-secrets
  ```

  Then get `voidgrid-ca.crt` into the container yourself (it isn't secret) and
  point `VOIDGRID_CA_FILE` at it, or use your reverse proxy's address.

### Sharing the server's binary

Mount only the `bin` directory in consumers, **never `/data` itself** - `/data`
also holds the database. `bin` holds just the executable and the public
certificate, which aren't secret. Mount the whole directory, not single files, or a
replaced certificate never reaches the container.

**Bind mount** (the server's `/data` is a host directory):

1. Create the directories first, owned by the user the server runs as (UID
   1000; if your host user is different, `sudo chown -R 1000:1000 data`):

   ```sh
   mkdir -p data/bin
   ```

   This matters. Compose creates every container before it starts any, so a
   consumer's bind mount of a path that doesn't exist yet is created by
   Docker as root - and then the server cannot publish into it (it logs
   `export: could not publish ...` and carries on without).

2. The server mounts the directory:

   ```yaml
   voidgrid-secrets:
     volumes:
       - ./data:/data
   ```

3. Each consumer mounts `data/bin` read-only. The long syntax with
   `create_host_path: false` turns a missing path into an error instead of a
   root-owned directory:

   ```yaml
   myapp:
     depends_on:
       voidgrid-secrets:
         condition: service_healthy
     volumes:
       - type: bind
         source: ./data/bin
         target: /opt/voidgrid
         read_only: true
         bind:
           create_host_path: false
   ```

   `service_healthy` makes the consumer wait for the server, which publishes
   the binary before it starts answering. From a different compose project,
   use the absolute path as `source` (and start the server first).

**Named volume** (the server uses `voidgrid-data:/data`), Docker Engine 26 or
newer. The consumer mounts just the `bin` subdirectory of that volume:

```yaml
myapp:
  depends_on:
    voidgrid-secrets:
      condition: service_healthy
  volumes:
    - type: volume
      source: voidgrid-data
      target: /opt/voidgrid
      read_only: true
      volume:
        subpath: bin
```

No pre-creation is needed here; the server creates `bin` inside the volume.
From a different compose project, declare the server's volume as external under
its real name (`docker volume ls | grep voidgrid` shows it; compose prefixes
it with the server's project name) and use that as `source`:

```yaml
volumes:
  serverdata:
    external: true
    name: myproject_voidgrid-data
```

Either way the consumer's entrypoint is
`["/opt/voidgrid/voidgrid-secrets", "run", "--"]`, as in step 3. All of this
was run against a built image: a consumer as an unrelated user got its secret
through the shared binary, in the same project and from another, with both a
bind mount and a named-volume subpath, and the database was not visible to
the consumer.

## 3. Wrap the service's command

Set `run` as the entrypoint and put the image's **original** entrypoint
and command after `--` - Docker doesn't chain entrypoints, so they have to
be restated. Give it the token as a Docker secret (mounted at
`/run/secrets/voidgrid-token`, the default location) and the server's URL:

```yaml
  myapp:
    image: example/myapp:1.2
    depends_on:
      voidgrid-secrets:
        condition: service_healthy
    environment:
      VOIDGRID_URL: https://voidgrid-secrets:8780
    secrets:
      - voidgrid-token
    volumes:
      - voidgrid-bin:/opt/voidgrid:ro
    entrypoint: ["/opt/voidgrid/voidgrid-secrets", "run", "--"]
    command: ["/original/entrypoint", "--original-args"]

secrets:
  voidgrid-token:
    file: ./myapp-voidgrid-token
```

The token file must be readable by the user the container runs as.

This example uses the `voidgrid-bin` volume from step 2. If you mount `data/bin`
instead, replace that volume line (the entrypoint stays the same). In another
compose project, drop the `depends_on` block.

### File mode for `*_FILE` images

Many images (Postgres, MariaDB, and others) read secrets from a file named
in a `*_FILE` variable. With `--files DIR`, each secret is written to
`DIR/<NAME>` (mode 0400) and `NAME_FILE` is set to its path instead of
`NAME` being set to the value. `DIR` must be an in-memory mount (tmpfs);
`run` refuses to start - before fetching anything - if it isn't.

```yaml
  postgres:
    image: postgres:17
    depends_on:
      voidgrid-secrets:
        condition: service_healthy
    environment:
      VOIDGRID_URL: https://voidgrid-secrets:8780
    secrets:
      - voidgrid-token
    volumes:
      - voidgrid-bin:/opt/voidgrid:ro
    tmpfs:
      - /run/voidgrid
    entrypoint: ["/opt/voidgrid/voidgrid-secrets", "run", "--files", "/run/voidgrid", "--", "docker-entrypoint.sh"]
    command: ["postgres"]
```

With the token granted `db-password` under the name `POSTGRES_PASSWORD`,
Postgres sees `POSTGRES_PASSWORD_FILE=/run/voidgrid/POSTGRES_PASSWORD`. If
the container runs as a non-root user, give the mount that user's
ownership, e.g. `/run/voidgrid:uid=1000,gid=1000,mode=0700`.

## Behavior

- **Startup order:** `run` retries for up to `--timeout` (30 seconds by
  default) while the server is unreachable or still starting, so it copes
  with compose start order. A rejected or revoked token fails immediately.
- **Fails closed:** if it can't get the secrets, it exits non-zero and the
  real command never starts. Restart policies retry it. That includes a
  token with no grants: it fails with a message pointing at the token's
  page, instead of starting the command without its secrets.
- **Says what it did:** before starting the command it prints the names
  (never the values) of the variables it injected to stderr.
- **Read once:** secrets are read at start. Restart the container to pick
  up a changed value.
- **Checks the server first:** the token is sent only once the server has shown
  the certificate from `voidgrid-ca.crt`, or one the web trusts for the address in
  `VOIDGRID_URL`. There is no way to skip this. An `http://` address is refused.
- **Clean environment:** `VOIDGRID_TOKEN`, `VOIDGRID_TOKEN_FILE`, `VOIDGRID_URL`,
  `VOIDGRID_CA_FILE` and `VOIDGRID_ALLOW_HTTP` are removed before the real command starts. If a secret
  has the same name as an existing variable, the secret wins and the name
  (never the value) is noted on stderr.
- **Same process:** the real command replaces `run` (it keeps the same
  PID), so signals and exit codes behave exactly as if it had been started
  directly.
- **Audited:** every value handed out is recorded in the audit log as a
  reveal by that token.

| Setting | Flag | Environment variable | Default |
| --- | --- | --- | --- |
| Server URL | `--url` | `VOIDGRID_URL` | none (required) |
| Server certificate | `--ca-file` | `VOIDGRID_CA_FILE` | `voidgrid-ca.crt` beside the binary, if there is one |
| Allow `http://` | `--allow-http` | `VOIDGRID_ALLOW_HTTP` | off; [temporary use only](deployment.md#allowing-plain-http-while-you-move-containers) |
| Token file | `--token-file` | `VOIDGRID_TOKEN_FILE` | `/run/secrets/voidgrid-token` |
| Token value | | `VOIDGRID_TOKEN` | used only if no token file exists |
| File mode | `--files DIR` | | off (environment variables) |
| Retry window | `--timeout` | | `30s` |

Prefer a token file over `VOIDGRID_TOKEN`: a variable set in compose ends
up in `docker inspect`, which is exactly what this avoids for the secrets
themselves.

## Updating `run`

If your consumers mount the copy the server publishes (`data/bin`), it is
refreshed whenever the server starts on a new image. Upgrade the server,
then restart the consumers so they start with the new copy:

```sh
docker compose restart myapp
```

Your running consumer is not touched by the upgrade: `run` replaced itself with
your app at start, so the old process keeps running unchanged, and it uses the new
copy the next time it starts.

If you pin the image to a version tag, change the tag in your compose file
first. A copy from before v1 knows nothing of the server's certificate, so it can
reach a v1 server only through your reverse proxy, or while `VOIDGRID_ALLOW_HTTP` is
on.

## Limits

- **The token itself still has to reach the container.** As a Docker
  secret it's a file on the host's disk. Scope each token to read-only on
  just that service's secrets, so a leaked token exposes as little as
  possible, and revoke it from the tokens page if it leaks.
- **Process memory is readable locally.** Root, or the same user inside
  the container, can read a running process's environment through
  `/proc`. That's true of every tool that works this way.
- **The published folder is trusted.** Whoever can write to it can replace the
  program itself, so the certificate beside it adds no new risk. Always mount it
  read-only.

## Agent mode: no wrapper

`voidgrid-secrets agent` runs as its own container and keeps each
consumer's secrets as files on a shared in-memory volume. The consumer
needs no wrapper, no copy of the binary and no entrypoint changes - only
a volume mount and the `*_FILE` variables its image already supports.

```text
voidgrid-secrets agent --url URL [--ca-file PATH] --out DIR --target NAME=TOKEN_FILE,gid=GID [--target ...] [--interval 1m] [--timeout 30s] [--ready-file PATH]
```

`--ready-file` is the file the agent creates once every target is written,
for a healthcheck to wait on (default `/tmp/voidgrid-agent-ready`, as used in
the example below).

Each `--target` is one consumer: the subdirectory its files go in
(`DIR/NAME`), the token whose grants decide what goes there, and the group
allowed to read them. Give every consumer its own token, exactly as with
`run`; the agent only carries them, it never widens what a token can read.

### How the files are protected

- The volume is tmpfs, so nothing reaches disk. The agent refuses to
  start if `--out` isn't an in-memory filesystem.
- Each consumer mounts only its own subdirectory (`subpath`), so it can't
  see any other consumer's files.
- Files are mode 0440 and owned by the target's group; the subdirectory
  is 0750. The agent runs unprivileged (UID 1000) and can only give files
  to a group it's a member of, so every target's GID goes in the agent's
  `group_add`. The consumer reads its files as that group - its own
  primary group, or one added with `group_add`. Consumers running as root
  can read them regardless.
- Values are replaced by writing a new file and renaming it over the old
  one, so the application never reads a partial value.

### Example

A Postgres consumer (the official image runs as UID/GID 999):

```yaml
services:
  voidgrid-agent:
    image: ghcr.io/voidgrid/voidgrid-secrets:beta-hardened
    entrypoint: ["/usr/local/bin/voidgrid-secrets", "agent"]
    command:
      - --url=https://voidgrid-secrets:8780
      - --out=/out
      - --target=postgres=/run/secrets/postgres-token,gid=999
    group_add: ["999"]
    secrets:
      - postgres-token
    volumes:
      - voidgrid-out:/out
      - voidgrid-bin:/opt/voidgrid:ro # for the server's certificate
    environment:
      VOIDGRID_CA_FILE: /opt/voidgrid/voidgrid-ca.crt
    healthcheck:
      test: ["CMD", "/usr/local/bin/voidgrid-secrets", "healthcheck", "-agent"]
      interval: 5s
    restart: unless-stopped

  postgres:
    image: postgres:17
    depends_on:
      voidgrid-agent:
        condition: service_healthy
    environment:
      POSTGRES_PASSWORD_FILE: /run/voidgrid/POSTGRES_PASSWORD
    volumes:
      - type: volume
        source: voidgrid-out
        target: /run/voidgrid
        read_only: true
        volume:
          subpath: postgres

volumes:
  voidgrid-bin: # the server publishes into it, see step 2
  voidgrid-out:
    driver_opts:
      type: tmpfs
      device: tmpfs
      o: "size=1m,uid=1000,gid=1000,mode=0700"

secrets:
  postgres-token:
    file: ./postgres-voidgrid-token
```

For a consumer whose image runs as a different user, add the target's
GID to that consumer's `group_add` too. Token files must be readable by
the agent (UID 1000).

### Agent behavior

- **Startup:** the agent checks its configuration first (in-memory
  `--out`, membership of every target's group, readable token files) and
  exits without contacting the server if any check fails. It then writes
  every target, retrying for up to `--timeout` while the server is
  unreachable or starting; a rejected token fails startup. Once every
  target is written it creates `/tmp/voidgrid-agent-ready`, which the
  healthcheck above waits for - so `service_healthy` means the files are
  there.
- **Changes:** every `--interval` (1 minute by default) it asks the
  server whether anything changed. Unchanged checks return no values and
  add nothing to the audit log; a changed value is rewritten, a newly
  granted secret appears, and a file whose grant is gone is removed. Every
  value actually handed out is audited as a reveal by that target's
  token, as with `run`.
- **Picking up a change:** the agent replaces the file; it doesn't
  restart or signal the consumer (that would need the Docker socket).
  Applications that read the file once at startup need a restart to see
  the new value.
- **Server down:** the last values stay in place and the outage is
  logged once.
- **Token revoked or expired:** that target's files are removed, and come
  back if access is restored.
- The token file is re-read on every check, so replacing it takes effect
  without restarting the agent.
- Logs name targets and variable names only, never values.

### Agent limits

- Needs Docker Engine 26.0 or newer, for mounting a volume's subdirectory
  (`subpath`).
- The tokens still reach the agent as files on the host's disk, as with
  `run`.
- Files only: an image that only reads plain environment variables still
  needs `run`.
