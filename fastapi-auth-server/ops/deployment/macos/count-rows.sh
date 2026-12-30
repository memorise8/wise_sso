#!/usr/bin/env bash
# Print row counts only (no personal data) so source and copy can be compared.
#   count-rows.sh docker exec -i auth-server-postgres-1
#   count-rows.sh docker compose -f compose.yml exec -T postgres
set -euo pipefail
[ "$#" -gt 0 ] || { echo "usage: count-rows.sh <command prefix that reaches psql>" >&2; exit 2; }

out=$("$@" psql -U postgres -d auth_db -At -v ON_ERROR_STOP=1 <<'SQL'
SELECT 'User', count(*) FROM "User"
UNION ALL SELECT 'UserRole', count(*) FROM "UserRole"
UNION ALL SELECT 'Role', count(*) FROM "Role"
UNION ALL SELECT 'PasswordCredential', count(*) FROM "PasswordCredential"
UNION ALL SELECT 'SocialAccount', count(*) FROM "SocialAccount"
UNION ALL SELECT 'CustomerPhone', count(*) FROM "CustomerPhone"
UNION ALL SELECT 'OidcAccessPolicy', count(*) FROM "OidcAccessPolicy"
UNION ALL SELECT 'AuditLog', count(*) FROM "AuditLog"
UNION ALL SELECT '_prisma_migrations', count(*) FROM "_prisma_migrations";
SQL
)
[ "$(printf '%s\n' "$out" | grep -c '|')" -eq 9 ] || { echo "row count query returned no result" >&2; exit 1; }
printf '%s\n' "$out"
