# Generating and replacing values

Every secret starts out **replaced by hand**: you get the new value from
wherever it's made, such as an app's settings or a provider's website, and
paste it on the secret's page. Nothing is ever replaced automatically.

If a value may simply be made up, such as a password only your own
containers use, the server can generate it.

## A new secret

On **secrets → new secret**, enter a value or choose what to generate:

| Kind | Size | Normally |
| --- | --- | --- |
| Letters and numbers | 16-128 characters | 32 |
| Letters, numbers and symbols | 16-128 characters | 32 |
| Hex, base64 | 128-1024 bits | 256 |
| Words, joined by `-` | 6-16 words | 8 |
| SSH key pair (Ed25519) | | |
| WireGuard key pair | | |

The symbols are `! * + , - . : = ? @ ^ _ ~`. Quotes, `$`, `#` and the like
are left out, because they break compose files, `.env` files and scripts.

## Replacing a value

**By hand:** paste the new value under **change value**. The value it replaces
is kept for 30 days.

**Generated:** press **allow generating** once, on the secret's page. Only do
that if the value may be made here. Don't for:

- a key the app makes itself, or one an outside service gives you;
- a key that encrypts an app's data: with a new one, the app can no longer
  read what it stored.

Then choose how the new value is put to use:

- **Generate and use now**, for a value only your containers need. They get it
  the next time they fetch.
- **Generate and hold**, for a value that is also set somewhere else, such as a
  database password. Your containers keep getting the old one. Press **show**,
  set the new value in the other place, then press **use it now**.

A container started with `voidgrid-secrets run` fetches only when it starts, so
restart it. The agent fetches by itself, but most apps still have to restart
to read the new value.

**tokens with access** shows which tokens have fetched the current value. That
doesn't mean the app uses it already, and if containers share a token it shows
only the first one.

Once everything works, press **done**. The old value is kept until then, and
for 30 days after.

## Old values

The last three are kept, listed on the secret's page. The last one that was
known to work stays even if you generate several times before pressing
**done**. Each one can be:

- **shown**, which the audit log records like any other reveal;
- **restored**, which makes it current at once and keeps the value it replaces;
- **deleted** right away. Do this if it leaked.

Old and waiting values are encrypted like current ones, and
[changing the root key](deployment.md#changing-the-root-key) covers them.
Backups and the copies made before an upgrade still contain them after
they're deleted here.

## Key pairs

A key pair is two secrets: `backup_ssh` holds the private key, and
`backup_ssh_pub` the public one. They always change together, whichever you
start from, and deleting one deletes both. Access is given to each separately,
so a container that needs only the public key never gets the private one.

To store a key you already have, choose **key pair from a private key you
have**. The public key is worked out from it. An SSH key has to be Ed25519 and
have no passphrase; store any other kind as two ordinary secrets.

## From a script

These take a session or a [machine token](deployment.md#using-secrets-from-other-containers):

| Request | Token needed |
| --- | --- |
| `POST /api/v1/secrets` with `{"name": "db", "generate": {"kind": "hex", "size": 256}}` | provisioning |
| `POST /api/v1/secrets/{id}/generate` with `{}`, or `{"hold": true}` | write access, and generating allowed |
| `POST /api/v1/secrets/{id}/held/use` | write access, and generating allowed |

`kind` is `alphanumeric`, `symbols`, `hex`, `base64` or `words`, or for a new
secret `ssh` or `wireguard`. Left out, it repeats what was generated last. The
reply contains the new value only if the token may read that secret.

Allowing generating, pressing done, and everything about old values need you
to be signed in. The full list is at `/docs` on your server.
