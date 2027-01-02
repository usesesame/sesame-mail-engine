<h1 align="center">
  <img src="docs/hero.png" alt="The Sesame logo and the words The post office">
</h1>

<p align="center">
  <b>Every letter in Sesame Mail passes through here.</b><br>
  This server receives the mail, keeps it and sends it on.<br>
  The <a href="https://github.com/usesesame/sesame-mail">web app</a> and other mail apps pick it up.
</p>

Sesame Mail is still being built. Nobody independent has reviewed the changes made
here.

## Standing on Stalwart's shoulders

This is [Stalwart](https://github.com/stalwartlabs/stalwart) 1.2.3 by Stalwart Labs
LLC, a very good mail server, with a small set of changes that connect it to a
Sesame account. Looking for a mail server of your own? Use Stalwart itself. It has
documentation and support. Sesame is not affiliated with Stalwart Labs.

## What we changed

- **One account.** People sign in with their Sesame account, and mail apps use app
  passwords made there. Addresses, storage limits and public keys come from it too.
- **Sealed in the mailbox.** New mail first waits in the queue as it arrived. The copy
  in the mailbox is normally encrypted with the person's own key.
- **The text isn't part of the question.** The account server decides whether a message may go out.
  It gets the sender and the recipients, and never the text.
- **When an account goes, its mail goes too.** The engine removes the mailbox and the
  mail that still waits. Backups you made before keep their copy.
- **No borrowed trust.** Fake check results in this server's name are removed from
  incoming mail.
- **Spam rules come in the box,** so setup doesn't download them.
- Stalwart's paid features and its web admin are left out.

[NOTICE](NOTICE) has a summary. To see every difference, compare with the release it
is based on:

```sh
git diff a0b3c630c1dab5b43ab83e9c64246b3bc1b9850e
```

## Build it

You need Docker with Buildx. The first build compiles everything, so give it time.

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

## Find your way

| You want to | Go to |
| --- | --- |
| Try it on one computer with made-up people | [Local test](tests/sesame/README.md) |
| Replace the keys that sign outgoing mail | [Setup guide](deploy/compose/README.md) |
| Fix or improve something | [Contributing](CONTRIBUTING.md) |
| Report a security problem | [Security](SECURITY.md) |

`CHANGELOG.md`, `UPGRADING/` and `install.sh` come from Stalwart and are about
Stalwart, not this version.

## Licence

The engine is under the
[GNU Affero General Public License v3.0 only](LICENSES/AGPL-3.0-only.txt). If you
run a changed version for other people, that licence asks you to offer them its
source code.

Some files and marked sections from Stalwart are only under the
[Stalwart Enterprise License](LICENSES/LicenseRef-SEL.txt), which is not an open
source licence. Sesame doesn't build or use them. Most source files name their
licence at the top, and marked sections name their own.
