# Deployment

voidgrid-secrets ships as a container image,
`ghcr.io/voidgrid/voidgrid-secrets`, in [two variants](#which-image). It runs one process, the app, which
keeps everything in a single SQLite file (`/data/voidgrid.db`). The image is
x86_64 only for now. Pin a specific version tag for anything you rely on.

The container runs unprivileged, as UID/GID 1000. Nothing in it needs root.

Coming from `v0.1.0-beta.5` or earlier, which used an embedded rqlite
database? Do the one-time export in [Moving from rqlite](#moving-from-rqlite)
before upgrading.

Something not working? See [troubleshooting.md](troubleshooting.md).

## Which image

| Tag ends in | What it is |
| --- | --- |
| `-hardened` | Suggested. Built on [Docker Hardened Images](https://docs.docker.com/dhi/): the program, certificates and time zones, with no shell or other tools for an intruder to use |
| `-alpine` | The same program on Alpine Linux, with a shell, for troubleshooting |

Every tag has one of the two endings: `v1.0.0-hardened`, `latest-hardened`
(newest stable release), `beta-hardened` (newest release of any kind), and
the same with `-alpine`. The plain `:beta` and `:latest` tags from before v1
**no longer get updates**.

Both hold the same program, user, folders and health check. To swap, change
the ending of the tag, **keep the version the same**, and run `docker compose
up -d voidgrid-secrets`. Your data isn't touched. For a shell without
restarting anything, see
[troubleshooting.md](troubleshooting.md#i-need-a-shell-in-the-hardened-image).

## 1. Generate the root key

The root encryption key encrypts every secret. The service refuses to
start without it, and `keygen` refuses to overwrite an existing key, so a
missing file never silently becomes a new key.

With compose (see `examples/docker-compose.yml`):

```sh
docker compose -f examples/docker-compose.yml run --rm --entrypoint /usr/local/bin/voidgrid-secrets voidgrid-secrets keygen -path /run/secrets/voidgrid-root-key
```

Or with plain `docker run`:

```sh
docker run --rm --entrypoint /usr/local/bin/voidgrid-secrets -v voidgrid-root-key:/run/secrets ghcr.io/voidgrid/voidgrid-secrets:beta-hardened keygen -path /run/secrets/voidgrid-root-key
```

**Back up the `voidgrid-root-key` volume like any other secret
material.** Losing the key makes every stored secret permanently
unrecoverable, unless you made a [recovery file](#recovery-file).

If you supply the key file yourself instead, it must be readable by UID
1000 and must not be accessible to group or others (mode `0600`) - the
service refuses to load a key file with looser permissions.

### Keeping the key out of Docker volumes

A named volume keeps the key inside Docker's storage, next to everything
else. If you would rather have it at a host path of your choice, outside
every Docker volume (so a copy or backup of the data volume can never
contain it), mount it as a Compose secret. The app already looks for it at
`/run/secrets/voidgrid-root-key`, which is where Docker mounts secrets.

Generate the key on the host, into a directory UID 1000 can write to:

```sh
docker run --rm --user 1000:1000 -v "$PWD/keys":/k ghcr.io/voidgrid/voidgrid-secrets:beta-hardened keygen -path /k/voidgrid-root-key
```

That creates `keys/voidgrid-root-key` owned by UID 1000 with mode `0600`. If
your host user is not UID 1000, run `chown 1000:1000` on the file afterwards.
Then, in your compose file, drop the `voidgrid-root-key` volume and its
mount at `/run/secrets`, and add:

```yaml
services:
  voidgrid-secrets:
    secrets:
      - voidgrid-root-key

secrets:
  voidgrid-root-key:
    file: ./keys/voidgrid-root-key
```

Plain Compose (without Swarm) bind-mounts the file with its host owner and
mode, and ignores the `uid`, `gid` and `mode` options on the secret, so the
file itself must be right. If it isn't, the container exits with the reason
in its log:

| Host file | Log message |
| --- | --- |
| mode `0644` (or any group/other access) | `root key file must not be group- or other-accessible (expected mode 0600)` |
| mode `0600` but owned by another user, such as root | `read root key file: open /run/secrets/voidgrid-root-key: permission denied` |

Swarm secrets work the same way in principle but are mounted root-owned and
world-readable by default; you would need to set the secret's `uid` to `1000`
and its `mode` to `0400` on the service. That is untested here.

### What the root key does and does not protect against

The app has to read the key to decrypt your secrets without you being
there, so the key is always readable by something. What it protects against
is a stolen database file, backup or data volume, because those are useless
without the key. It does not protect against root on the host (who can read
the key file, the app's memory, or exec into the container) or against an
attacker running code inside the app.

So: keep the key apart from the database in your backups, keep the host
locked down, and keep a safe copy of the key - losing it makes every secret
unrecoverable. Keeping the key off disk entirely (a passphrase typed at each
start, a hardware module, or a cloud key service) means giving up unattended
restarts or taking on a dependency, and is not supported here.

## 2. Run it

```sh
docker compose -f examples/docker-compose.yml up -d
```

Or:

```sh
docker run -d --name voidgrid-secrets --user 1000:1000 -p 8780:8780 -v voidgrid-data:/data -v voidgrid-root-key:/run/secrets ghcr.io/voidgrid/voidgrid-secrets:beta-hardened
```

`/data` holds the SQLite database; `/run/secrets` holds the root key. Back
up both volumes.

The example compose file also locks the container down, and either variant
works with it:

```yaml
    read_only: true
    tmpfs:
      - /tmp
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
```

`/data` stays writable, because it is a volume. `/tmp` is needed for `backup`.

## 3. HTTPS

The app speaks HTTPS only, on port 8780. It refuses plain HTTP, and so do `run`
and the agent, before they send anything.

**Its certificate is its own.** At its first start the server makes a small
certificate authority, valid for 10 years, and uses it to issue its certificate,
which it renews by itself. The authority's private key is in the database,
encrypted by the root key. Its public certificate is published as
`voidgrid-ca.crt` beside the program, in `/data/bin`:

- **Containers** that mount that folder find it there by themselves
  ([runtime-injection.md](runtime-injection.md#2-get-the-binary-into-the-container)).
- **A reverse proxy** needs a copy, below. To print it:

  ```sh
  docker compose exec -T voidgrid-secrets voidgrid-secrets certificate > voidgrid-ca.crt
  ```

The server's certificate always carries the name `voidgrid-secrets.internal`, whatever
the container is called. The authority can vouch for that name only, so trusting
it gives it no say over any other site.

### Reverse proxy

Browsers don't know this certificate, so put a reverse proxy with a certificate
they trust in front. The proxy has to connect to the app over HTTPS too, and
check that it reaches the right server. Put `voidgrid-ca.crt` where the proxy can
read it, then:

**Traefik**, in a dynamic configuration file (labels can't define this part):

```yaml
http:
  serversTransports:
    voidgrid-secrets:
      serverName: voidgrid-secrets.internal
      rootCAs:
        - /etc/traefik/voidgrid-ca.crt
```

and on the voidgrid-secrets container, with your own service name for `vgs`:

```yaml
    labels:
      - "traefik.http.services.vgs.loadbalancer.server.port=8780"
      - "traefik.http.services.vgs.loadbalancer.server.scheme=https"
      - "traefik.http.services.vgs.loadbalancer.serversTransport=voidgrid-secrets@file"
```

**Caddy**:

```text
secrets.example.com {
  reverse_proxy https://voidgrid-secrets:8780 {
    transport http {
      tls_server_name voidgrid-secrets.internal
      tls_trust_pool file /etc/caddy/voidgrid-ca.crt
    }
  }
}
```

**nginx**, in the `location` block:

```text
proxy_pass https://voidgrid-secrets:8780;
proxy_set_header Host $host;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_ssl_verify on;
proxy_ssl_trusted_certificate /etc/nginx/voidgrid-ca.crt;
proxy_ssl_name voidgrid-secrets.internal;
```

If the proxy answers with a 500 or 502 error, its copy of the certificate is
missing, old or not the right one.

**HSTS belongs on the proxy.** Have it send
`Strict-Transport-Security: max-age=31536000`, so browsers refuse to fall back to
plain HTTP for that hostname. Start with a short `max-age` (a day) while you
check that nothing else on the same domain still needs plain HTTP, and avoid
`includeSubDomains` unless every subdomain is HTTPS-only.

If a proxy on the same host is the only client, use the commented
`127.0.0.1:8780:8780` line in the example compose file, or publish no port.

**Without a reverse proxy**, `https://<address>:8780` works, but the browser warns
about the certificate. To avoid the warning, make `voidgrid-secrets.internal` point
to the server in your own DNS, import `voidgrid-ca.crt` into the browser as an
authority, and open `https://voidgrid-secrets.internal:8780`.

### Allowing plain HTTP while you move containers

`VOIDGRID_ALLOW_HTTP=true` on the server makes the same port accept plain HTTP
beside HTTPS, so containers can move one at a time. It is meant to be temporary:

- Only API calls with a machine token work over plain HTTP. Signing in and every
  page always need HTTPS, also from the reverse proxy.
- Every page and the log show a warning while it is on.
- The audit log marks what came over plain HTTP with `plain_http`, so you can see
  which containers still have to move.
- A container that uses the new `run` or agent with an `http://` address needs
  `VOIDGRID_ALLOW_HTTP=true` as well. Older copies of `run` don't.

Whoever can read the network between the two then sees the token and the secrets.

### Limiting which networks can connect

`VOIDGRID_ALLOWED_NETS` lists the networks that may use the server at all, pages and
API alike. From anywhere else, even a correct password or token is refused. It
comes on top of HTTPS and signing in, and is off while empty.

```yaml
    environment:
      # Your LAN, and the Docker network your containers reach this server on.
      VOIDGRID_ALLOWED_NETS: 192.168.1.0/24,172.20.0.0/16
      # The Docker network your reverse proxy connects from.
      VOIDGRID_TRUSTED_PROXIES: 172.21.0.0/16
```

To see a Docker network's addresses:

```sh
docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' NETWORK
```

- **List your containers' networks too,** or `run` and the agent are refused. An
  agent that is refused this way keeps the files it has already written.
- **Behind a reverse proxy** every visitor arrives from the proxy's address, so the
  server needs the real one from the `X-Forwarded-For` header. Anyone can send
  that header, so it is believed only from `VOIDGRID_TRUSTED_PROXIES`. Requests
  passed on by a proxy that isn't listed are refused.
- **Your proxy has to send that header.** Traefik and Caddy do by themselves, nginx
  with the line above. From a proxy that sends nothing, the server sees only the
  proxy's own address, and if that is allowed, so is everyone behind it.
- **A trusted proxy is believed completely.** Any container in a network you list
  under `VOIDGRID_TRUSTED_PROXIES` can claim any address. If other containers share
  that network, give the proxy a fixed address and list only that.
- **Check that Docker passes on real addresses.** Depending on its network setup,
  visitors can appear to come from the network's own gateway, such as `172.20.0.1`.
  If that network is allowed, so is everyone. Sign in from another device and look
  at `ip` and `forwarded_for` in the audit log: one of them should be that device.

Refused requests are in the container's log with the address the server saw, at
most once a minute for each, and not in the audit log. If you locked yourself out,
correct the list and recreate the container. The server's own health check always
works.

### Replacing the certificate

Do this if the root key and a copy of the database may have leaked, or when the
server warns that the authority is about to expire (from a year before):

```sh
docker compose stop voidgrid-secrets
docker compose run --rm voidgrid-secrets certificate -new
docker compose up -d voidgrid-secrets
```

Containers that mount the published folder follow by themselves. Replace the copy
in your reverse proxy, and any other you made.

## 4. Finish first-run setup

Until setup is complete, the server prints a one-time **setup token** to
its log at every start, and the setup wizard refuses every step without
it - so only someone who can read the container's log can create the
account or configure OIDC:

```sh
docker compose logs voidgrid-secrets | grep 'setup token'
```

(Run compose commands from the directory with your compose file, or add
`-f path/to/docker-compose.yml`. With plain `docker run` as above, use
`docker logs voidgrid-secrets` instead. Compose names containers
`<project>-voidgrid-secrets-1`, so `docker logs voidgrid-secrets` does not
find a compose-started container.)

Open `/setup`, enter the token, and follow the wizard - see
[authentication.md](authentication.md). The token lives only in the
running process: a restart prints a new one, and once setup is complete
none is generated.

### Recovery file

A recovery file is the root key locked by a phrase of 8 random words. With a
backup of `/data`, the file and the phrase you can rebuild on any machine.
While the server runs:

```sh
docker compose exec voidgrid-secrets voidgrid-secrets recovery-file create
```

It writes `/data/voidgrid-recovery.json`, so a backup of `/data` includes it, and
shows the phrase **once**. The phrase isn't stored anywhere. Keep it in a password
manager or on paper, away from this machine and from the backups: file and
phrase together open every secret in a backup. Then check what you wrote down:

```sh
docker compose exec -it voidgrid-secrets voidgrid-secrets recovery-file test
```

Lost the phrase? `recovery-file create -replace` makes a new file and phrase. An older
copy of the file still opens with its old phrase.

**On a new machine:** restore `/data`, leave the root key volume empty, then:

```sh
docker compose run --rm -it voidgrid-secrets recovery-file restore
```

It asks for the phrase, checks that the key belongs to the database, and writes
the key file. It never replaces an existing one. These are commands only, not a
web page, so that someone using your signed-in browser can't export the key.

### Changing the root key

Do this if the key may have leaked. Stop the server first; the command refuses
to run beside it:

```sh
docker compose stop voidgrid-secrets; docker compose run --rm voidgrid-secrets rotate-root-key
```

It saves a copy of the database, makes a new key, locks everything again under it in
one step, and keeps the old key beside the new one as `voidgrid-root-key.old-...`.
If it is interrupted, just start the server: the database says which key it needs.
Then follow the steps it prints. The main ones:

- **Make a new recovery file and phrase** once the server runs. The command doesn't
  show a phrase itself, because Docker can keep the output of `docker compose run` in
  its logs.
- **Old backups still need the old key** or the old recovery file, which is renamed to
  `voidgrid-recovery-old-....json`.
- **If the key leaked, replace the secrets too.** Whoever has the old key can still
  read old copies of the database.

If the key is mounted as a single file (the Compose secret above), it can't be
replaced from inside the container. The command then leaves the new key in
`/data/voidgrid-root-key.new` and says how to put it in place. Do that before
starting the server, and delete that copy afterwards.

## Locked out

If you've lost your password or authenticator, use a recovery code at
`/recover`. If the recovery codes are gone too, run
`docker compose exec voidgrid-secrets voidgrid-secrets recover` for a
one-time code - see [authentication.md](authentication.md#recovery).

## Backup and restore

The database is one SQLite file, `/data/voidgrid.db`, with every secret
encrypted inside it by the key in the root-key volume. **Back up both from
the same moment**: a database is useless without the key it was written
under.

**The database** - a consistent copy while the server keeps running, no
pause needed:

```sh
docker compose exec -T voidgrid-secrets voidgrid-secrets backup > voidgrid.db
```

`-T` is needed: `docker compose exec` otherwise allocates a terminal, and
the command refuses to write a database to a terminal. Don't copy `/data/voidgrid.db` out of a running
container by hand - a live
SQLite file is not safe to copy that way.

**The root key** - copy its volume. Find the real volume names first
(compose prefixes them with the project name):

```sh
docker volume ls | grep voidgrid
```

Then, substituting the key volume's name:

```sh
docker run --rm -v KEY_VOLUME:/v:ro -v "$PWD":/backup alpine tar czf /backup/voidgrid-root-key.tgz -C /v .
```

The key archive is as sensitive as the secrets themselves: keep it somewhere
you trust, and consider storing it apart from the database copy.

**Restore** - stop the server, put the database file back, restore the key,
start:

```sh
docker compose stop voidgrid-secrets; docker run --rm -v DATA_VOLUME:/d -v "$PWD":/backup alpine sh -c 'rm -f /d/voidgrid.db /d/voidgrid.db-wal /d/voidgrid.db-shm; cp /backup/voidgrid.db /d/voidgrid.db; chown 1000:1000 /d /d/voidgrid.db; chmod 600 /d/voidgrid.db'
```

```sh
docker run --rm -v KEY_VOLUME:/v -v "$PWD":/backup alpine sh -c 'rm -rf /v/* /v/.[!.]* ; tar xzf /backup/voidgrid-root-key.tgz -C /v'; docker compose start voidgrid-secrets
```

The `chown` covers the directory as well as the file: SQLite creates its
`-wal` and `-shm` files next to the database, so UID 1000 must be able to
write there. This replaces what is currently in those volumes, so only run
it when you mean to. Restore the database and the key from the same backup.

## Looking inside the database

`check-db` checks the file and counts what it holds. It opens the database
read-only, so it is safe while the server runs:

```sh
docker compose exec voidgrid-secrets voidgrid-secrets check-db
```

It ends with `ok` for a healthy file, and prints each problem and fails
otherwise. Add `-db FILE` to check another file, such as a backup. The counts
are a quick way to compare a copy with its original.

To look further, [take a backup](#backup-and-restore) and open that copy with
any SQLite tool. Neither image includes one. Secret names, token
descriptions and the audit log are readable; secret values are stored
encrypted and show as ciphertext. **Don't edit the live database.** The app keeps
rules the database can't (encryption bound to each row, audit entries,
at-most-one account); change things through the web UI or API, and restore a
backup if you need to go back.

## Moving from rqlite

Up to `v0.1.0-beta.5` the data lived in an embedded rqlite database.
Newer releases use one SQLite file instead. rqlite's own database is a
SQLite file and can hand it over, so the move is an export on your running
old container, then an upgrade:

1. **Copy both volumes first**, in case you want to go back (with the old
   container stopped, for example `tar` each volume as in the old backup
   instructions).
2. **Export**, still on the old image:

   ```sh
   docker compose exec voidgrid-secrets wget -qO /data/voidgrid.db http://127.0.0.1:4001/db/backup
   ```

3. **Upgrade**:

   ```sh
   docker compose pull voidgrid-secrets; docker compose up -d voidgrid-secrets
   ```

4. **Check** that you can sign in and that your tokens still work. Then
   optionally reclaim the old store:

   ```sh
   docker compose exec voidgrid-secrets rm -rf /data/rqlite
   ```

If you upgrade without exporting, the new version refuses to start and
tells you so - it will not create an empty database next to your old data.
Nothing is lost; go back to step 2 with the old image. `VOIDGRID_RQLITE_ADDR`
and `RQLITE_DATA_DIR` no longer exist; drop them from your compose file if
you set them.

## Upgrading

1. Back up (above). Coming from `v0.1.0-beta.5` or earlier? Follow
   [Moving from rqlite](#moving-from-rqlite) instead - it is a one-time step.
2. Change the image tag in your compose file, then:

```sh
docker compose pull voidgrid-secrets; docker compose up -d voidgrid-secrets
```

Database migrations run automatically at start, so there is nothing else
to do. If there are any, the server first saves a copy as
`/data/voidgrid.db.before-upgrade-...`, and doesn't upgrade if that fails. The newest
two copies stay. They hold all your secrets, encrypted like the database itself.

Migrations only go forward: to go back to an older version, stop the server,
restore that copy or your backup as `voidgrid.db` (see
[Backup and restore](#backup-and-restore)), and start the old version. From v1 on, a
version that is too old for the database refuses to start. Check the release notes for changes that need your
attention, such as a changed port or setting.

### From v0.1.0 to v1

- **The image tag needs an ending**: `:beta` becomes `:beta-hardened` or
  `:beta-alpine` ([Which image](#which-image)). Plain `:beta` stays at the last
  `v0.1.0` release.
- **Compose files that use tools from this image** need a changed line with
  `-hardened`. The new lines work with `-alpine` too:

  | Before | Now |
  | --- | --- |
  | `entrypoint: ["cp", "/usr/local/bin/voidgrid-secrets", "/export/voidgrid-secrets"]` | `command: ["export", "/export"]` |
  | `test: ["CMD", "test", "-f", "/tmp/voidgrid-agent-ready"]` | `test: ["CMD", "/usr/local/bin/voidgrid-secrets", "healthcheck", "-agent"]` |
  | your own health check with `wget` | remove it: the image has one |

  Remove the old `entrypoint` line of the helper service, or `command` is
  passed to `cp`.

- **HTTPS only.** Nothing answers over plain HTTP any more
  ([HTTPS](#3-https)). Before upgrading, plan for:
  - your **reverse proxy**, which has to use HTTPS and check the certificate;
  - `VOIDGRID_URL` in every container, from `http://` to `https://`. Containers that
    mount the server's `data/bin` need nothing else. For others see
    [runtime-injection.md](runtime-injection.md#2-get-the-binary-into-the-container);
  - `VOIDGRID_ALLOW_HTTP=true` on the server, if you'd rather move the containers one
    at a time. An older `run` or agent keeps working with it. Without it, `run` stops
    with `server returned 400`, and a running agent keeps its files as they were;
  - `VOIDGRID_HTTP_ALLOWED_NETS`, which no longer does anything. Remove it. The new
    `VOIDGRID_ALLOWED_NETS` does a different job
    ([who can connect at all](#limiting-which-networks-can-connect)), so don't copy
    the old list without adding your containers' networks.

- **The first start changes how the TOTP and OIDC secrets are encrypted**, so
  `v0.1.0` can't read the upgraded database. Going back means restoring the copy
  the server saved.
- **Make a [recovery file](#recovery-file)** once it runs. The log reminds you until
  there is one.
- **A secret marked "no readable value"** on the secrets page lost its value when
  `v0.1.0` was interrupted while creating it. Set it again or delete it.

### From v0.1.0-beta.1

The default port changed from 8443 to
8780. Update the published port in your compose file and any reverse
proxy, and `VOIDGRID_URL` in consumers.

## Health

The image has a built-in healthcheck, `voidgrid-secrets healthcheck`: it asks the app over HTTPS for
`/api/v1/setup/status`, which only answers once the app has opened and
migrated its database. `docker ps` shows `healthy`, and other services can wait for
it with `depends_on: voidgrid-secrets: condition: service_healthy`.

## Restarting

The container restarts fully unattended: the root key comes from its
volume and the database persists in its volume. `docker stop` shuts the app
down cleanly, so its write-ahead log is folded into the database file. If OIDC is configured and the
identity provider is unreachable when the container starts, the service
still starts; OIDC sign-in stays unavailable until the next restart with
the provider reachable, and recovery-code login keeps working meanwhile.

## Environment variables

The first three are set in the image (the export directory follows the database path); you normally don't need to change
them.

| Variable | Default in the image | Purpose |
| --- | --- | --- |
| `VOIDGRID_LISTEN_ADDR` | `0.0.0.0:8780` | Address the API + web UI bind to |
| `VOIDGRID_DB_PATH` | `/data/voidgrid.db` | The SQLite database file |
| `VOIDGRID_ROOT_KEY_PATH` | `/run/secrets/voidgrid-root-key` | Root encryption key file |
| `VOIDGRID_EXPORT_DIR` | `bin` beside the database (`/data/bin`) | Where the server publishes its own executable and certificate for consumers to mount; empty turns it off. See [runtime-injection.md](runtime-injection.md#2-get-the-binary-into-the-container) |
| `VOIDGRID_ALLOWED_NETS` | empty (everyone) | Comma-separated networks that may connect; see [section 3](#limiting-which-networks-can-connect) |
| `VOIDGRID_TRUSTED_PROXIES` | empty | Reverse proxies believed about a visitor's address, for `VOIDGRID_ALLOWED_NETS` |
| `VOIDGRID_ALLOW_HTTP` | off | `true` also accepts plain HTTP from machine tokens; see [section 3](#allowing-plain-http-while-you-move-containers) |

## Using secrets from other containers

Create a machine token in the web UI (tokens) for each consuming service
and grant it read on just the secrets it needs. The token is shown once.

The recommended way to use it is `voidgrid-secrets run`, which wraps the
consuming container's command and injects every granted secret at
startup, as environment variables or as files on an in-memory mount,
without writing them to disk or exposing them in `docker inspect`. For
images that read secrets from files (`*_FILE` variables), agent mode
needs no wrapper at all: a sidecar keeps each consumer's secrets as files
on a shared in-memory volume and updates them when they change. See
[runtime-injection.md](runtime-injection.md) and the examples in
`examples/docker-compose.yml`. For a walk through adding a secret, making
a token and granting it, see [first-steps.md](first-steps.md).

Tokens can also call the API directly: `GET /api/v1/env` returns every
secret the token may read with its environment variable name, and
`GET /api/v1/secrets/{id}` returns one secret, both with
`Authorization: Bearer <token>`.

To load keys from a script, create a **provisioning** token (tick
"provisioning" when creating it, or send `"provision": true` to
`POST /api/v1/tokens`). It can `GET /api/v1/secrets` (names and metadata,
never values) and `POST /api/v1/secrets` with `{"name": "...", "value":
"..."}`, or have the value generated ([changing-values.md](changing-values.md#from-a-script)).
It is create-only: an existing name is refused with 409, and it
can't reveal, update, rename or delete a secret, or grant one to a token -
you assign the new secrets to tokens in the web UI. Keep it only on the
machine that runs the script, and revoke it when you're done.

The full API is documented by the running instance itself: interactive
docs at `/docs`, the OpenAPI 3.1 spec at `/openapi.json`.
