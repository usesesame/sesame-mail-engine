# Test Mail locally

Use a disposable Linux Docker host with the loopback ports in [first-run.mjs](first-run.mjs) and [the Compose overlay](compose.test.yaml) free, including port 25. Run one journey at a time. Both runs need Go, Node, OpenSSL, Docker Compose and the engine image built from the checkout. The protocol run also needs GnuPG.

From the engine root, set the path to your account server checkout and run the protocol checks.

```sh
export SESAME_SERVER_DIR=/path/to/sesame-server
export SESAME_MAIL_ENGINE_IMAGE=sesame-mail-engine:local
docker build -t "$SESAME_MAIL_ENGINE_IMAGE" .
node tests/sesame/first-run.mjs
```

The test stops its own account API and replaces its engine container. It holds a transaction lock on the disposable blob table to force a retry. Allow several minutes for the normal retry interval. The queue checks read the pinned fork's PostgreSQL keys for messages and scheduled events. Keep those queries in sync with the store layout.

The run also deletes an account and checks that its mailbox, stored bodies and waiting mail leave the engine. The waiting mail is a delayed message, an automatic reply and a forward, and somebody else's reply has to stay. It puts an unreadable row in the queue to check that the deletion is not reported while that row is in doubt. It holds deletions, stops the account server, answers 404 in its place, kills the engine partway and repeats the same deletion. It moves the recorded removal time back in the disposable database, so it does not wait the hour that open uploads get, and it leaves its own uploaded script out of the body check. The account server checkout must have the mail deletion routes.

For Chrome, install the locked dependencies in the Mail client and the account server's `web/account` directory first. Use an existing Playwright installation and a compatible browser.

```sh
export SESAME_MAIL_DIR=/path/to/sesame-mail
export PLAYWRIGHT_MODULE=/path/to/node_modules/playwright-core/index.mjs
export CHROME_BIN=/path/to/chrome
node tests/sesame/first-run.mjs --browser
```

The browser run builds both apps into a temporary directory. It uses two fictional invitees, turns off account email and drops a reply response after acceptance. It checks attachment bytes, locks, drafts, the warning and mailbox counts after reconnecting. Both runs use local services and temporary databases. Leave `SESAME_KEEP_FIRST_RUN` unset so the harness removes its temporary files, including test keys.

## Rehearse a restore

Use the Chrome settings above and put age and age-keygen on PATH. The snapshot tests and the restore journey use temporary keys.

```sh
node --test tests/sesame/snapshot.test.mjs
node tests/sesame/first-run.mjs --restore
```

The journey stops both writers during the reply's undo window. It encrypts two PostgreSQL custom dumps and the fixture settings, retains their digests in memory and stops both database containers. Each replacement cluster must have a different identifier. The test tries a truncated import in one transaction, checks that the public schema stayed empty, restores the full dump and refuses a second import. It checks the original queue event before starting the apps.

Both users sign in with fresh browser storage and their own keys. The test checks the attachment bytes, reply, retained draft and folder counts, then restarts the engine and checks the counts again. The reported time runs from stopping the writers to draining the queue. The test removes its keys even if SESAME_KEEP_FIRST_RUN is set.

This lab runs on one machine with the same binaries. It handles small fictional fixtures only, with a 64 MiB limit on each command output. It does not import arbitrary archives or test offsite storage, key custody or recovery of the public host.

## Check image readiness

After building the image, run `node tests/sesame/image-health.mjs` with `SESAME_MAIL_ENGINE_IMAGE` set. The test starts an isolated container without configuration. It runs the image probe with and without explicit recovery mode. A setup listener must never satisfy the normal Mail check. The normal probe requires responsive storage on the configured listener. The public gateway deployment supplies its own certificate and readiness check.

## Rehearse a hosted configuration rollback

Use a disposable Linux Docker environment with local images, a bridge reachable from the host, Compose, OpenSSL, curl 8 or later, GNU tar, setfacl and the browser and snapshot prerequisites above. The gateway runs as UID 1000, so run as that user. The two private networks need 172.30.211.0/29 and 172.30.212.0/29 free. Keep the engines, provisioner, Caddy templates and account image from the same test deployment. The infrastructure inputs are the directories with public.yaml and prepare.py. Use only trusted local checkouts. The lab runs their build and provisioning code.

```sh
export SESAME_INFRA_WEB=/path/to/infra/web
export SESAME_ACCESS_DIR=/path/to/infra/access
export SESAME_ACCOUNT_IMAGE=local-account-image:trial
node --test tests/sesame/*.test.mjs
node tests/sesame/host-restore.mjs
```

The drill builds a local image with a broken startup path and two clients with reserved test origins. It generates an independent issuer, credentials and TLS material. It uses private Docker networks and maps the four origins to the fixture gateway in Chrome. It publishes no ports. It stops the gateway and writers with an accepted reply in the queue, then encrypts the two dumps and generated deployment files. The temporary receipt history and decryption key stay in a separate owner directory.

The test uploads only the encrypted files and a final completion record to a loopback HTTPS fixture. It uses signed requests and separate credentials for upload, monitoring and recovery. Each receipt records the snapshot time, ciphertext hashes, sizes and exact object versions. A separate process checks those versions and their retention without fetching file contents. It accepts snapshots up to 26 hours old and requires compliance retention for at least 89 days from capture and 88 days from the check. Only then does the drill publish the receipt and discard the spool.

Recovery uses the newest recorded receipt. It stops on a damaged receipt or a version mismatch. It checks the completion record and all ciphertext hashes before making the download available. The metadata check alone cannot detect corruption that leaves the size unchanged. A lost upload response can leave an extra version in storage. The drill never retries automatically.

The candidate must fail readiness when the configuration is absent and exit when the file is malformed. The source project and its files are removed before the restore. The replacement must start from the original images on new clusters with the same queued event. The browser checks the reply, attachment, draft and counts after recovery. The restore preserves the recorded file modes inside the private directory so the engine can read its configuration even when the operator uses umask 077. No database or archive from outside this run is accepted.

The drill uses a local certificate authority and synthetic data on one computer. It does not cover public certificate issuance, remote storage, a version downgrade, concurrent writes after cutover or recovery of an actual server. Never roll back an active service to an earlier dump without reconciling later writes.
