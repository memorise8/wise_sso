#!/usr/bin/env bash
# Run on the Ubuntu host (docker group). Writes roles and auth_db to a private
# directory. The files contain personal data and password hashes: copy them to
# the Mac with scp, never through chat or shared documents, and delete them after import.
#   ./export-db.sh ~/sso-deploy/secure/mac-move-$(date +%Y%m%d-%H%M)
set -euo pipefail

out=${1:?usage: export-db.sh <new private directory>}
pg=${SSO_PG_CONTAINER:-auth-server-postgres-1}
umask 077
mkdir -p "$out"

docker exec "$pg" pg_dumpall -U postgres --roles-only > "$out/roles.sql"
docker exec "$pg" pg_dump -U postgres -d auth_db -Fc > "$out/auth_db.dump"
"$(dirname "$0")/count-rows.sh" docker exec -i "$pg" > "$out/counts.txt"
(cd "$out" && { sha256sum roles.sql auth_db.dump 2>/dev/null || shasum -a 256 roles.sql auth_db.dump; } > SHA256SUMS)

ls -l "$out"
cat "$out/counts.txt"
