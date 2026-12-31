# Sesame Mail engine

This is the mail server behind Sesame Mail. It receives, stores and sends the
mail, and [the web app](https://github.com/usesesame/sesame-mail) and other mail
apps connect to it.

It is a modified copy of [Stalwart](https://github.com/stalwartlabs/stalwart)
1.2.3 by Stalwart Labs LLC, with a small set of changes that connect it to a
Sesame account. Sesame is not affiliated with Stalwart Labs. If you want a mail
server for your own use, use Stalwart itself, which has documentation and
support.

Sesame Mail is still being built. Nobody independent has reviewed the changes
made here.

## What is different from Stalwart

- People sign in with their Sesame account, and mail apps use app passwords made
  there. Addresses, storage limits and public keys come from the account too.
- New mail is normally encrypted with the person's public key before it is stored.
- The account server decides whether a message may be sent. It gets the sender
  and the recipients, and never the text.
- When someone deletes their account, the engine removes their mailbox and their
  waiting mail.
- When a message arrives with fake check results in this server's name, the
  engine removes them.
- The spam rules are part of the image, so setup doesn't download them.
- The build leaves out Stalwart's paid features and its web admin.

[NOTICE](NOTICE) lists the changes, and
`scripts/fork-boundary-check.mjs` fails when a file outside the agreed list
differs from Stalwart. To see all of it, compare with the release it is based on:

```sh
git diff a0b3c630c1dab5b43ab83e9c64246b3bc1b9850e
```

## Build it

You need Docker with Buildx. The first build compiles everything and takes a long
time.

```sh
docker build -t sesame-mail-engine:local .
```

## Run it

You need Docker Compose, a running
[sesame-server](https://github.com/usesesame/sesame-server) with Mail turned on,
and a certificate for the mail host name.

```sh
cd deploy/compose
cp .env.example .env
```

Fill in `.env`, put `tls.crt` and `tls.key` in `secrets/`, and run:

```sh
./apply-config.sh
```

That sets up PostgreSQL and the engine and starts both. Run it again after you
change `.env`. Receiving mail from the internet also needs port 25 and DNS
records for your domain.

If someone may have copied the keys that sign outgoing mail, replace them. Mail
stops briefly each time.

```sh
./apply-config.sh add-signing-keys
```

Add the TXT records it prints to DNS and check that they answer. Then switch to
the new keys and delete the old records it names:

```sh
./apply-config.sh use-signing-keys
```

[tests/sesame/README.md](tests/sesame/README.md) explains how to try the whole
thing on one computer with made-up people.

## Project structure

- `crates/` is Stalwart's code. The Sesame parts are mostly in
  `crates/directory/src/backend/sesame/` and
  `crates/services/src/sesame_deletions/`.
- `deploy/compose/` holds the setup for one server.
- `tests/sesame/` holds the tests that run the engine with an account server.
- `resources/spam-filter/` holds the spam rules.
- `CHANGELOG.md`, `UPGRADING/` and `install.sh` come from Stalwart and describe
  or install Stalwart, not this version.

[CONTRIBUTING.md](CONTRIBUTING.md) explains the tests and which changes belong
here.

## Licence and security

The engine is licensed under the
[GNU Affero General Public License v3.0 only](LICENSES/AGPL-3.0-only.txt). If you
run a changed version for other people, that licence asks you to offer them its
source code.

Some files and marked sections from Stalwart are only under the
[Stalwart Enterprise License](LICENSES/LicenseRef-SEL.txt), which is not an open
source licence. Sesame doesn't build or use them. Each file says at the top which
licence it has.

Report security problems through [SECURITY.md](SECURITY.md), not a public issue.
