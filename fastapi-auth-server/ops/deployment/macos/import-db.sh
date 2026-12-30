#!/usr/bin/env bash
# Run on the Mac from this directory, after export-db.sh output was copied here.
# Restores roles (same password hashes, so DATABASE_URL keeps working) and
# auth_db with its original owner and grants into an EMPTY postgres volume.
#   SSO_MAC_SECRETS=~/sso-mac/secure SSO_IMAGE=wiseacct-sso-fastapi:cutover-76db0ec \
#     ./import-db.sh ~/sso-mac/secure/mac-move-20261231-0900
set -euo pipefail

dir=${1:?usage: import-db.sh <directory from export-db.sh>}
here=$(cd "$(dirname "$0")" && pwd)
compose=(docker compose -f "$here/compose.yml")
psql_in=("${compose[@]}" exec -T postgres)

(cd "$dir" && { sha256sum -c SHA256SUMS 2>/dev/null || shasum -a 256 -c SHA256SUMS; })

"${compose[@]}" up -d --wait postgres

if [ "$("${psql_in[@]}" psql -U postgres -Atc "SELECT count(*) FROM pg_database WHERE datname='auth_db'")" != "0" ]; then
  echo "auth_db already exists on the Mac; remove the pgdata volume first if this is a fresh import" >&2
  exit 1
fi

# The postgres superuser already exists with its own password; restore every other role.
grep -v -E '^(CREATE|ALTER) ROLE postgres( |;)' "$dir/roles.sql" \
  | "${psql_in[@]}" psql -U postgres -d postgres -v ON_ERROR_STOP=1 -q
"${psql_in[@]}" pg_restore -U postgres --create --exit-on-error -d postgres < "$dir/auth_db.dump"

"$here/count-rows.sh" "${psql_in[@]}" > "$dir/counts.mac.txt"
if diff -u "$dir/counts.txt" "$dir/counts.mac.txt"; then
  echo "row counts match"
else
  echo "row counts differ: stop and check" >&2
  exit 1
fi
