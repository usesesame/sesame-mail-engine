# Sesame Mail engine

This is the mail server behind Sesame Mail. It receives, stores and sends the
mail, and the [web app](https://github.com/usesesame/sesame-mail) and other mail
apps connect to it.

It is [Stalwart](https://github.com/stalwartlabs/stalwart) 1.2.3 by Stalwart Labs
LLC, with a small set of changes that connect it to a Sesame account. Sesame is
not affiliated with Stalwart Labs. If you want a mail server for yourself, use
Stalwart itself, which has documentation and support.

Sesame Mail is still being built, and nobody independent has reviewed the changes
made here.

## What is different from Stalwart

- People sign in with their Sesame account, and their addresses, storage limits
  and public keys come from it.
- New mail is normally encrypted with the person's public key before it is
  stored.
- The account server decides whether a message may be sent. It gets the sender
  and the recipients, and never the text.
- Deleting an account also removes its mailbox and waiting mail.
- Fake check results in this server's name are removed from incoming mail.
- The spam rules are built in, so setup doesn't download them.
- Stalwart's paid features and its web admin are left out.

[NOTICE](NOTICE) has the full list of changes.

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

1. Make the settings file and fill it in.

   ```sh
   cd deploy/compose
   cp .env.example .env
   ```

2. Put `tls.crt` and `tls.key` in `secrets/`.
3. Set up and start the database and the engine.

   ```sh
   ./apply-config.sh
   ```

Run the last command again after you change `.env`. To receive mail from the
internet, you also need port 25 and DNS records for your domain.

The [setup guide](deploy/compose/README.md) explains how to replace the keys that
sign outgoing mail.

## Read more

- [Try it on one computer](tests/sesame/README.md) with made-up people.
- [Contributing](CONTRIBUTING.md): where things are, the tests, and which changes
  belong here.
- [Security](SECURITY.md): how to report a problem.

`CHANGELOG.md`, `UPGRADING/` and `install.sh` come from Stalwart and are about
Stalwart, not this version.

## Licence

The engine is under the
[GNU Affero General Public License v3.0 only](LICENSES/AGPL-3.0-only.txt). If you
run a changed version for other people, that licence asks you to offer them its
source code.

Some files and marked sections from Stalwart are only under the
[Stalwart Enterprise License](LICENSES/LicenseRef-SEL.txt), which is not an open
source licence. Sesame doesn't build or use them. Each file says at the top which
licence it has.
