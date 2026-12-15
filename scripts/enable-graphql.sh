#!/usr/bin/env bash
# Offer to enable the pg_graphql extension on the Supabase project in SUPABASE_URL (the API-01 check needs it
# for the GraphQL half). Safe to run many times: it skips when the extension exists.
# `pnpm run bootstrap` sets SUPABASE_URL for this script. To run it alone, set SUPABASE_URL in the shell, or have
# it in .env.local. For a local platform stack, set SUPABASE_PROJECT_REF and MGMT_URL (the Management API base
# URL) instead; they take precedence (`pnpm run bootstrap:local` sets them).
# Asks before it changes anything, and only with a terminal. Set ENABLE_GRAPHQL=1 to enable without asking, or
# ENABLE_GRAPHQL=0 to skip.
# Needs: curl, node, and an experimental API token (SUPABASE_ACCESS_TOKEN).
set -euo pipefail
cd "$(dirname "$0")/.."

[ "${ENABLE_GRAPHQL:-}" != 0 ] || { echo "ENABLE_GRAPHQL=0. Skipped." >&2; exit 0; }

url="${SUPABASE_URL:-}"
if [ -z "$url" ] && [ -f .env.local ]; then
  url="$(grep -E '^SUPABASE_URL=' .env.local | tail -n 1 | cut -d= -f2- | sed -E 's/^"(.*)"$/\1/' || true)"
fi
host="${url#*://}"
host="${host%%/*}"
ref="${SUPABASE_PROJECT_REF:-${host%%.*}}"
[ -n "$ref" ] || { echo "SUPABASE_URL is not set and .env.local has none. Set SUPABASE_URL (for example https://<ref>.supabase.co) or run 'pnpm run bootstrap'." >&2; exit 1; }
case "$host" in
  *.supabase.red) mgmt=https://api.supabase.green ;;
  *) mgmt=https://api.supabase.com ;;
esac
[ -z "${MGMT_URL:-}" ] || mgmt="${MGMT_URL%/}"
[ -n "${SUPABASE_ACCESS_TOKEN:-}" ] || { echo "Enabling pg_graphql on project $ref needs a Supabase access token. Set SUPABASE_ACCESS_TOKEN." >&2; exit 1; }

sql() {
  node -e 'process.stdout.write(JSON.stringify({ query: process.argv[1] }))' "$1" |
    curl -sS --max-time 30 -w $'\n%{http_code}' -X POST \
      -H "Authorization: Bearer $SUPABASE_ACCESS_TOKEN" \
      -H 'Content-Type: application/json' \
      --data-binary @- \
      "$mgmt/v1/projects/$ref/database/query" 2>&1
}

graphql_warning() {
  echo "WARNING: pg_graphql not enabled; the GraphQL half of API-01 will fail. $1" >&2
  echo "Enable it later with \`pnpm run enable-graphql\`, or run \`create extension if not exists pg_graphql;\` in the SQL editor." >&2
}

out="$(sql "select exists (select 1 from pg_extension where extname = 'pg_graphql') as ok")" || { graphql_warning "Could not check the extension: $out"; exit 0; }
code="${out##*$'\n'}"
body="${out%$'\n'*}"
[[ "$code" =~ ^2[0-9][0-9]$ ]] || { graphql_warning "Checking the extension returned HTTP $code: $body"; exit 0; }
if [[ "$body" =~ \"ok\"[[:space:]]*:[[:space:]]*true ]]; then
  echo "pg_graphql is already enabled. Skipped." >&2
  exit 0
fi

if [ "${ENABLE_GRAPHQL:-}" = 1 ]; then
  answer=y
elif [ ! -t 0 ]; then
  graphql_warning "No terminal to ask for confirmation."
  exit 0
else
  read -r -p "pg_graphql is not enabled on $ref. Enable it? [y/N] " answer || answer=""
fi
[[ "$answer" =~ ^[Yy]$ ]] || { graphql_warning "Declined."; exit 0; }

out="$(sql "create extension if not exists pg_graphql")" || { graphql_warning "curl failed: $out"; exit 0; }
code="${out##*$'\n'}"
body="${out%$'\n'*}"
if [[ "$code" =~ ^2[0-9][0-9]$ ]]; then
  echo "pg_graphql enabled." >&2
else
  graphql_warning "HTTP $code: $body"
fi
