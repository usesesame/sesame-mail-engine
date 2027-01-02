# Contributing to the Sesame Mail engine

This repository stays as close to [Stalwart](https://github.com/stalwartlabs/stalwart)
as it can, so that its updates are easy to take. Open an issue before you start,
so we can agree on where the change belongs.

- A bug that also happens in Stalwart belongs there. Read Stalwart's own rules
  before you report or fix it.
- A change to sign-in, addresses or limits often belongs in
  [sesame-server](https://github.com/usesesame/sesame-server).
- A change to the screens belongs in
  [sesame-mail](https://github.com/usesesame/sesame-mail).
- Anything that connects the engine to a Sesame account belongs here.

## Never commit secrets

Real mail, addresses, keys, certificates, passwords and logs stay out of the
repository and out of pull requests. Tests use invented people at `example.test`
addresses.

If a secret reaches a branch, replace it. Amending the commit does not make it
private again.

## Where things are

- `crates/` is Stalwart's code. The Sesame parts are mostly in
  `crates/directory/src/backend/sesame/` and
  `crates/services/src/sesame_deletions/`.
- `deploy/compose/` holds the setup for one server.
- `tests/sesame/` holds the tests that run the engine with an account server.
- `resources/spam-filter/` holds the spam rules.

To see every change, compare with the Stalwart release it is based on:

```sh
git diff a0b3c630c1dab5b43ab83e9c64246b3bc1b9850e
```

## Stay inside the agreed files

`scripts/fork-boundary-check.mjs` lists every file that may differ from Stalwart.
Put new code in the Sesame folders when you can. If you need another Stalwart
file, add its exact path to the list and explain why in the pull request.

Never turn on the `enterprise` or `exchange` features, and never copy code marked
`LicenseRef-SEL` into another file. The check fails when a build or a workflow
turns either one on.

Add a line to [NOTICE](NOTICE) when you change what the engine does.

## Run the tests

You need Node.js 26.13.1, Rust, a C compiler and libclang. Run the ones near your
change. A pull request runs all of them.

```sh
node --test scripts/fork-boundary-check.mjs
node --test deploy/compose/*.test.mjs
cargo test --locked -p directory -p common -p services --no-default-features \
  --features "directory/sqlite directory/postgres" -- sesame cache::directory
```

The boundary check compares with a Stalwart commit, so it needs the full Git
history and not a shallow clone. The tests in `tests/sesame/` also need `age`.

[tests/sesame/README.md](tests/sesame/README.md) explains the test that starts the
engine with an account server and sends real messages between made-up people.

## Code

- Add a test that fails without your change.
- Never put a subject, a message or a password in an error or a log.
- Keep Stalwart's copyright and licence lines in every file.

## What CI checks

`sesame-ci.yml` runs on every pull request with read-only access and no secrets.
It runs the boundary check, the Rust tests for the Sesame parts, and the full test
with an account server. That last one can take a few hours.
