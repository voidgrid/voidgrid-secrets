# Audit log

Everything that reveals a secret value or changes something is recorded,
including your own reveals, along with failed and refused attempts.
Pages and API calls that show no value (lists, metadata) aren't.

Read it in the web UI at **`/audit`** (the "audit" link in the top bar),
or through the API at `GET /api/v1/audit`. Machine tokens can't read it.

Entries older than **14 days** are deleted - at startup and once a day. The
**settings** page can keep them for 7 to 365 days; choosing a shorter time
asks you to confirm, then deletes the older entries at once.

## What's recorded

| Area | Actions |
| --- | --- |
| Sign-in | `login`, `login_failed`, `login_locked_out`, `logout`, `token_auth_failed` |
| Setup | `setup_token_rejected`, `setup_account_created`, `setup_completed` |
| Recovery | `recovery_started`, `recovery_failed`, `recovery_completed`, `break_glass_issued` |
| Account | `reauth`, `reauth_failed`, `recovery_codes_regenerated` (the account page: re-authentication, then a fresh set of recovery codes) |
| Secrets | `secret_create`, `secret_update`, `secret_rename`, `secret_delete`, `reveal`, `access_denied` |
| [Changing values](changing-values.md) | `secret_generate_set` (allowed or not), `secret_generate`, `secret_use_held`, `secret_cancel_held`, `secret_done`, `secret_restore`, `secret_old_delete` |
| Machine tokens | `token_create`, `token_revoke`, `token_grant`, `token_ungrant`, `token_grants_set` (the token editor's save; lists the secret ids added, removed and changed) |
| Groups | `group_create`, `group_rename`, `group_delete`, `group_members` |
| Root key | `root_key_changed`, `recovery_file_created` |
| Certificate | `certificate_created` |
| Housekeeping | `audit_pruned`, `audit_check_failed`, `audit_problem_accepted` |

`reveal` covers every way a value leaves the server: the "show" button in
the web UI (`via=web` - opening a secret's page alone isn't a reveal), the
single-secret API endpoint (`via=api`), and `GET /api/v1/env`
(`voidgrid-secrets run` and the agent, `via=env`, one entry per secret).
An agent check that finds nothing changed reveals nothing and isn't
recorded. `access_denied` is a machine token asking for a secret it isn't
granted.

Each entry has:

- **When**, in the time zone chosen on the **settings** page (UTC by default).
- **Actor**: you (`user`), a machine token, `anonymous` (failed sign-ins,
  setup and recovery attempts, rejected tokens), or `system` (the server
  itself, or the break-glass `recover` command).
- **Action** and **resource**, with the secret's or token's name where it
  still exists.
- **Details**, such as why a sign-in failed (`wrong password`,
  `wrong TOTP code`, `unknown user`, `not the account owner`, ...), the
  permission a grant gave, a rename's old and new names, or the
  environment variable name a token read a secret under.
- **Where from**: the connecting address (`ip`), plus the
  `X-Forwarded-For` header and user agent as received. Behind a reverse
  proxy, `ip` is the proxy; `forwarded_for` is whatever the proxy (or, if
  it doesn't set one, the client) sent, so treat it as a hint. `plain_http`
  marks a request that came over plain HTTP
  ([deployment.md](deployment.md#allowing-plain-http-while-you-move-containers)).

Secret values, passwords, tokens, TOTP codes and recovery codes are never
recorded. Failure reasons appear only here, never to whoever is signing
in.

## Viewing and filtering

The viewer shows the newest 100 entries, with a link to older ones. Filter
by action, or by machine token (entries where that token acted or was
acted on); clicking an action or a token in the table filters by it. A
token's page links to its audit trail. The API takes the same filters as
query parameters - `action`, `token_id` - and pages with `before` (the
`next_before` of the previous page).

## Was the log changed?

Every entry is chained to the one before it with a key kept in the database,
encrypted by the root key. Changing, removing or adding an entry outside the
app breaks the chain. The server checks it at startup and once a day; the
audit page shows the result, and a problem is also in the server's log as
`AUDIT LOG PROBLEM`. To check now:

```sh
docker compose exec voidgrid-secrets voidgrid-secrets check-audit
```

- Deleting old entries on schedule is normal and doesn't break it.
- Entries from before the upgrade to v1 aren't covered, because nothing can
  show whether they were changed. The page says how many there are.
- A problem stays on the page until you accept it, even after the entry is
  deleted for its age. If you know the cause, start over from here with
  `check-audit -accept`. The entries stay, no longer covered, and accepting
  is recorded.

It can't catch someone who controls the running server or has the root key,
since they can write a valid chain, and it can't tell that the whole database
was replaced by an older copy.

## Limits

- A value is never revealed unrecorded: if writing the `reveal` entry
  fails, the request fails. For other actions, the change has already
  happened by the time it's recorded, so a failure to record is logged to
  the server's stderr instead.
- The log lives in the same database as everything else, so anyone who
  can write to the database directly can alter it. The check above notices,
  but can't undo it.
