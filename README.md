# voidgrid-secrets

If you've seen my backup project you've seen my explanation of how I'm using Claude for this. While this
version is all Claude, I am reading the code and learning Go as I work on this. I wanted something way more
simple but still secure for secrets manager than anything I could find so I started working on it. This is a
homelab-centric secrets management project for use in my own lab. It is single user and hopefully dead simple
to use. Some of the complexity that it has is because Docker doesn't have a [native injection
path](https://github.com/docker/compose/pull/14230) as of yet. When it does, I'll refactor this.

voidegrid-secrets does have a real test suite, the encyrption should be solid, and the DB properly designed (I
do know a little bit about both of those. If you want to use this then I advise, very strongly, to read the
code before trusting it. I am not asking you to trust me at all as I am using Claude, for the love of God dig
into the code yourself and understand before running it in your homelab. For all you know running this could
get your fridge pregnant, turn your toaster into a Transformer, cause your signicant other to expect you to
actually do the dishes, or summon Abraxas in the middle of your bathroom whilst you are showering and I
wouldn't want you blaming me for any of that. And for the loved of the gods ***DO NOT*** expose this to the
open Internet.

**No independent review:** nobody outside this project has audited the code, including the encryption and
sign-in. Found a security problem? See [SECURITY.md](SECURITY.md).

## Requirements

- Docker - the only thing needed to run, build, or develop this project.
- If you decide to ignore my warning and expose this to the internet then this is the bare minimum
  - A reverse proxy in front of it (Caddy, Traefik, nginx) with a
  certificate browsers trust. The app speaks HTTPS only, with a certificate
  of its own that your containers check and browsers don't know (see
  [docs/deployment.md](docs/deployment.md#3-https)).
  - Again, do not fucking do this
- Optionally, an OIDC identity provider (e.g. Pocket ID) if you'd rather
  not use password + TOTP sign-in.

## Quick start

The image is published at `ghcr.io/voidgrid/voidgrid-secrets` and runs
unprivileged as UID/GID 1000. Every tag ends in `-hardened` (suggested: no
shell or tools) or `-alpine` (both, for troubleshooting); see
[Which image](docs/deployment.md#which-image).

1. Generate the root encryption key (once):

   ```sh
   docker compose -f examples/docker-compose.yml run --rm --entrypoint /usr/local/bin/voidgrid-secrets voidgrid-secrets keygen -path /run/secrets/voidgrid-root-key
   ```

   **Back up the `voidgrid-root-key` volume like any other secret
   material** - losing the key makes every stored secret permanently
   unrecoverable. Once the server runs, also make a
   [recovery file](docs/deployment.md#recovery-file).

2. Start it:

   ```sh
   docker compose -f examples/docker-compose.yml up -d
   ```

3. Get the one-time setup token from the log:

   ```sh
   docker compose -f examples/docker-compose.yml logs voidgrid-secrets | grep 'setup token'
   ```

4. Open `/setup`, enter the token, and complete the first-run wizard.

## Documentation

- [docs/deployment.md](docs/deployment.md) - running the image, the root
  key, its recovery file and how to change it, volumes, HTTPS and reverse proxies, backup and restore, looking
  inside the database, moving from rqlite, upgrading, restarts,
  environment variables, using secrets from other containers.
- [docs/first-steps.md](docs/first-steps.md) - add a secret, create a token,
  grant it, and use it from a container.
- [docs/changing-values.md](docs/changing-values.md) - generating passwords, keys
  and key pairs, replacing values, and getting an old one back.
- [docs/authentication.md](docs/authentication.md) - the setup wizard,
  password + TOTP, OIDC (including the callback URL to register with your
  provider), account recovery and the break-glass `recover` command,
  sessions, and sign-in lockout.
- [docs/troubleshooting.md](docs/troubleshooting.md) - symptoms and fixes:
  sign-in refused over HTTP, a container that won't start, an app that
  starts without its secrets, agent problems.
- [docs/audit-log.md](docs/audit-log.md) - what's recorded, and the
  viewer at `/audit`.
- [docs/runtime-injection.md](docs/runtime-injection.md) -
  `voidgrid-secrets run`: give another container its secrets at startup,
  as environment variables or tmpfs files, without writing them to disk
  (and how to update it); and `voidgrid-secrets agent`: a sidecar that keeps consumers' secrets
  as files on a shared in-memory volume, with no wrapper.
- [examples/docker-compose.yml](examples/docker-compose.yml) - a complete
  compose example, including consumer services that get their secrets via
  `voidgrid-secrets run` and via the agent.

## Known vulnerabilities

What we know is open in the newest release, and whether it affects the container. **Last checked 2027-01-01,
for `v1.0.0-beta.3`.** New ones can turn up any day, so treat this as a snapshot.

| Where | Known problem | Images | Does it affect the container? |
| --- | --- | --- | --- |
| SQLite 3.55.0, built into the program | [CVE-2026-152923](https://www.cve.org/CVERecord?id=CVE-2026-152923), [154739](https://www.cve.org/CVERecord?id=CVE-2026-154739), [154740](https://www.cve.org/CVERecord?id=CVE-2026-154740), [154741](https://www.cve.org/CVERecord?id=CVE-2026-154741), [154742](https://www.cve.org/CVERecord?id=CVE-2026-154742), [161338](https://www.cve.org/CVERecord?id=CVE-2026-161338), [161339](https://www.cve.org/CVERecord?id=CVE-2026-161339), [162305](https://www.cve.org/CVERecord?id=CVE-2026-162305), [162306](https://www.cve.org/CVERecord?id=CVE-2026-162306), [162307](https://www.cve.org/CVERecord?id=CVE-2026-162307) | Both | **No.** All ten are in SQLite's full-text search (FTS3 to FTS5) or R-Tree, which aren't built into this program |
| SQLite 3.55.0, built into the program | [CVE-2026-162672](https://www.cve.org/CVERecord?id=CVE-2026-162672): SQL can get around the protection of full-text search and R-Tree's internal tables | Both | **No.** Neither feature is built in |
| SQLite 3.55.0, built into the program | [CVE-2026-162312](https://www.cve.org/CVERecord?id=CVE-2026-162312): SQL using the JSON table functions can read the program's memory | Both | **No.** The program doesn't use them, and never runs SQL from outside |
| SQLite 3.55.0, built into the program | [CVE-2026-162442](https://www.cve.org/CVERecord?id=CVE-2026-162442): a crafted database or SQL with nested generated columns can crash the program | Both | **Not in practice.** The program has no such columns and never runs SQL from outside. Someone who can replace the database file could crash it, but they can already break it by damaging that file |
| This program, `v1.0.0-beta.1` and `beta.2` | The database's working files (`voidgrid.db-wal` and `voidgrid.db-shm`) can be read by every user on the host. Secret values in them are encrypted, but names, audit entries and the hashes of passwords and sessions may not be | Both | **Not from `v1.0.0-beta.3` on, where it is fixed.** In the two older versions yes, if other people or programs have an account on the host: upgrade, or run `chmod 700` on the data folder |
| busybox 1.38.0 | [CVE-2026-157324](https://www.cve.org/CVERecord?id=CVE-2026-157324): its web server lets a request set a proxy for CGI scripts | `-alpine` | **No.** Nothing starts that web server |
| busybox 1.38.0 | [CVE-2026-157325](https://www.cve.org/CVERecord?id=CVE-2026-157325): `wget` can pass a password in a URL on to another site | `-alpine` | **Not by itself.** The program never runs `wget`. It matters only if you run `wget` in the container with a password in the address |
| OpenSSL 3.5.10 | [CVE-2026-120664](https://openssl-library.org/news/secadv/20261222.txt): checking a crafted certificate can use a lot of processor time | `-alpine` | **No.** The program uses Go's own TLS. OpenSSL is only there for Alpine's tools. The fixed release is due 2027-01-26 |

`-hardened` contains neither busybox nor OpenSSL, which is why it's the suggested image. We know
of no open vulnerability in the Go code or its other libraries.

**`v0.1.0-beta.17` and older are worse off.** They have known holes in the library behind OIDC sign-in that can
crash the server or tie up its processor, an older SQLite, and an Alpine version that no longer gets security
fixes. They won't be fixed; move to v1.

How we look, and what each check can't see:

- **govulncheck** checks the Go code and its libraries, but not the SQLite inside the program.
- **grype** checks everything installed in both images. It can't see that SQLite either, and can't tell whether
  the program uses the part with the problem.
- **CodeQL** looks for mistakes in this project's own code.
- **`scripts/sqlite-current.sh`** covers the gap by checking every week that the built-in SQLite is the newest
  release. Problems found since that release are looked up by hand.

None of these is an independent review. Found something that isn't listed? See [SECURITY.md](SECURITY.md).

## API

The API is spec-first (via `huma`): a running instance serves interactive
docs at `/docs` and the OpenAPI 3.1 spec at `/openapi.json`. Automated
consumers authenticate with scoped machine tokens (bearer tokens); the
web UI uses a password + TOTP or OIDC session for the one account.
`/api/v1/secrets/*` accepts either (a token only reaches what it's
granted); `/api/v1/env` (all of a token's secrets at once, used by
`voidgrid-secrets run` and the agent) is machine-token only;
`/api/v1/tokens` and `/api/v1/audit` are session only.

## Development

Docker-first: there is no local toolchain to install. Each `make` target
runs its tool inside the matching official container via a small wrapper
script under `scripts/`:

| Command | Runs |
| --- | --- |
| `make build` | Compiles the binary (`scripts/build.sh`) |
| `make vet` | `go vet` (`scripts/vet.sh`) |
| `make test` | `go test -race ./...` (`scripts/test.sh`) |
| `make lint` | golangci-lint (`scripts/lint.sh`) |
| `make vuln` | govulncheck: known vulnerabilities the code can reach (`scripts/vuln.sh`) |
| `make lint-workflows` | actionlint on the GitHub Actions workflows (`scripts/actionlint.sh`) |
| `make fmt` | gofumpt (`scripts/fmt.sh`) |
| `make live-test` | Live tests against a real OIDC provider (`scripts/live-test.sh`) |
| `make run` | Builds, then runs the binary directly |
| `make docker-build` | Builds the `-alpine` image (the hardened one needs `docker login dhi.io`) |
| `make dev` | Local app dev loop against a SQLite file (`scripts/dev.sh`) |

Tests gate the image: the Dockerfile's build stage runs `go vet` and
`go test -race` against real SQLite databases, so a failing test fails the
build. `make test` runs the same suite in the same toolchain (the
Dockerfile's `testenv` stage, built and cached on first use).

`make live-test` reads its settings from a `.env` at the repo root - copy
`env.example` and fill it in. It errors if `.env` is missing and skips if
anything is still `CHANGEME`.

Build/test/lint output is logged in full under `.dev/logs/` (gitignored);
only a short pass/fail result prints to the terminal.

### Checks and releases

Every push runs the tests, both linters, govulncheck and CodeQL, then builds
both images, starts them on the same data (`scripts/smoke-images.sh`) and
scans them with grype (`scripts/scan-image.sh`). A version tag does the same
before it publishes anything. A release is blocked by:

- a failing test, lint finding or vulnerability the code can reach
- a high or critical vulnerability in either image that has a fix. An
  exception goes in `.grype.yaml` with a reason and a last day
- an open high or critical CodeQL alert on `main`, or a commit CodeQL hasn't
  looked at yet

Every Monday the code and the newest published images are checked again,
`scripts/sqlite-current.sh` checks that the SQLite built into the program is
the newest release (the scanners can't see it), and OpenSSF Scorecard grades
how the repo is run.

### Migrations

Schema changes are numbered SQL files in `migrations/` (`0003_name.sql`),
applied in order at startup, all pending ones in one transaction together with
their `schema_migrations` rows, after saving a copy of the database. A failed migration rolls back and the server
refuses to start.

Statements are split on `;`, skipping comments and quoted text, so a
comment can say anything. **`CREATE TRIGGER` is not supported**: a trigger
body ends each of its statements with `;`, so the split cuts it short and
the migration fails with `incomplete input`. Nothing uses triggers; keep
that logic in Go. The test suite runs every migration, so this shows up as
a failing test, never in production.

## License

MIT, see [LICENSE](LICENSE).

The recovery phrase words come from the [EFF large word list](https://www.eff.org/dice) by the Electronic
Frontier Foundation, [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/), with the dice numbers removed.
