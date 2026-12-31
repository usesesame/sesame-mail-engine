#!/bin/sh
set -eu

cd "$(dirname "$0")"

secrets_dir=${SESAME_MAIL_SECRETS_DIR:-}
if [ -z "$secrets_dir" ] && [ -r .env ]; then
	secrets_dir=$(sed -n 's/^SESAME_MAIL_SECRETS_DIR=//p' .env | tail -n 1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/")
fi
secrets_dir=${secrets_dir:-./secrets}

for file in tls.crt tls.key; do
	if [ ! -r "$secrets_dir/$file" ]; then
		echo "Mail setup stopped. $secrets_dir/$file is missing." >&2
		exit 1
	fi
done

SESAME_MAIL_SETUP_PASSWORD=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
export SESAME_MAIL_SETUP_PASSWORD

cleanup() {
	docker compose --profile setup rm --force --stop mail-setup mail-provision >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

failed=0
docker compose stop mail-engine >/dev/null 2>&1 || true
docker compose up --detach --wait postgres
docker compose --profile setup run --rm mail-provision node /provision/provision.mjs "$@" || failed=$?
if [ "$failed" -ne 0 ] && [ "$#" -eq 0 ]; then
	exit "$failed"
fi
cleanup
trap - EXIT INT TERM

unset SESAME_MAIL_SETUP_PASSWORD
docker compose up --detach --wait
exit "$failed"
