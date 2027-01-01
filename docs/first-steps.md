# First steps

You've finished the setup wizard and are signed in. This walks one secret
all the way to a container using it.

## 1. Add a secret

Go to **secrets** and choose **new secret**. Give it a name (`db-password`)
and a value. Tick any **groups** it belongs to, or type a new group name.
To let a token read or write it straight away, tick the tokens and pick
**read** or **write**. **save** returns to the list; **save and add
another** keeps the groups ticked and gives you a blank form (the token
ticks reset). The list shows names only; open a secret and press **show**
to reveal its value (each reveal is recorded in the
[audit log](audit-log.md)). On a secret's page you can also change its
value, rename it, or delete it. Deleting a secret also removes every token grant on it.

## 2. Create a token for the service

Go to **tokens**, press **new token**, enter a description (`myapp`) and
**create token**. Leave **expires** blank for a token that never expires; a
date means the end of that day in the time zone chosen on the **settings**
page (UTC until you choose one). The
next screen shows the token **once** - press **copy** and save it to a file
the service can read (for example `./myapp-voidgrid-token`). Never commit
that file. Give each service its own token.

## 3. Grant it the secret

Press **add secrets** on that screen, or open the token later from the list.
The add screen shows only the secrets the token doesn't have yet: tick the
ones it needs, leave permission on **read**, optionally set the environment
variable name (`MYAPP_DB_PASSWORD`), and press **add selected**. A blank name
is derived from the secret's name (`db-password` becomes `DB_PASSWORD`) and
shown in grey. A save is all or nothing - if a name is invalid or clashes
with another, nothing changes and you keep what you typed.

The token's page lists only what it can use. Change a permission or name
there and press **save**. To take access away, use **remove secrets**.

A revoked or expired token can be deleted for good with **delete**. An active
token has to be revoked first.

You can also start from the secret: on a secret's page, **add to a token**
lists the tokens that can still take it (not revoked or expired, and without
a grant on it yet).

`run` reads its secrets when the container starts, so restart the container
to drop one; the agent removes the file on its next poll. Revoking the
token cuts off everything at once.

### Groups

If several tokens need the same handful of secrets, make a **group** (the
**groups** page) and tick its secrets. On a token's add screen, each group
appears as a quick-select checkbox: ticking it ticks the group's secrets the
token doesn't have yet, and you can still untick any of them before adding. A secret can be in several
groups, and you can set them when you add the secret. Groups only help you
tick things in the web UI. Grants, tokens and the API never refer to them, so changing or deleting a group changes no
access.

## 4. Use it from a container

Check the token works from the host, through your reverse proxy:

```sh
curl -s -H "Authorization: Bearer $(cat ./myapp-voidgrid-token)" https://secrets.example.com/api/v1/env
```

Then give the container its secrets at startup with
`voidgrid-secrets run`, which puts them into the container's environment
without writing them to disk or to `docker inspect`. Setting this up takes
three small compose edits - mount the binary, point the entrypoint at it,
mount the token - all shown step by step in
[runtime-injection.md](runtime-injection.md), along with file mode for
images that read `*_FILE` variables and a sidecar agent mode.

If you edit a secret's value later, restart the consuming container to
pick it up (agent mode picks changes up on its own).
