#!/usr/bin/env bash
# Apply supabase/migrations to a project on a local platform stack (`mise fullstack` in the platform repo).
# Safe to run many times: it skips the migrations when public.whoami_vercel() and public.countries exist.
# It does not touch the IPv4 add-on, JIT or the cross-tenant targets (see scripts/bootstrap.sh).
# Needs: node, curl.
# Set SUPABASE_ACCESS_TOKEN and SUPABASE_PROJECT_REF (or pass the ref as the first argument).
# MGMT_URL is the local Management API (default http://localhost:8080).
# It then deploys supabase/functions with scripts/deploy-functions.sh (SKIP_FUNCTIONS=1 skips this).
# It then sets SUPABASE_MANAGEMENT_API_URL on the linked Vercel project (production, preview, development) to
# VERCEL_MGMT_URL, or to MGMT_URL when that is not set. Vercel functions cannot reach localhost, so set VERCEL_MGMT_URL
# to a public tunnel URL of the local Management API. Set SKIP_VERCEL=1 to skip this step. Needs the vercel CLI and
# `vercel link`. Redeploy afterwards: a deployment only sees the variables that existed when it was built.
set -euo pipefail
cd "$(dirname "$0")/.."

mgmt="${MGMT_URL:-http://localhost:8080}"
mgmt="${mgmt%/}"
ref="${1:-${SUPABASE_PROJECT_REF:-}}"

for cmd in node curl; do
  command -v "$cmd" >/dev/null || { echo "Install $cmd first." >&2; exit 1; }
done
[ -n "${SUPABASE_ACCESS_TOKEN:-}" ] || { echo "Set SUPABASE_ACCESS_TOKEN to an access token from the local stack." >&2; exit 1; }
[[ "$ref" =~ ^[a-z0-9]+$ ]] || { echo "Set SUPABASE_PROJECT_REF (or pass it as the first argument) to the project ref in the local stack." >&2; exit 1; }

echo "Management API $mgmt, project $ref" >&2

# Fail early with a clear message when the token or the ref is wrong.
code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 -H "Authorization: Bearer $SUPABASE_ACCESS_TOKEN" "$mgmt/v1/projects/$ref" || true)"
case "$code" in
  200) ;;
  000) echo "Cannot reach $mgmt. Is the local stack running (mise fullstack)? Set MGMT_URL if it listens elsewhere." >&2; exit 1 ;;
  401|403) echo "$mgmt rejected the token (HTTP $code). Use an access token created in the local stack." >&2; exit 1 ;;
  404) echo "$mgmt has no project $ref (HTTP 404)." >&2; exit 1 ;;
  *) echo "$mgmt/v1/projects/$ref returned HTTP $code." >&2; exit 1 ;;
esac

check_body='{"query":"select to_regclass('"'"'public.countries'"'"') is not null and to_regprocedure('"'"'public.whoami_vercel()'"'"') is not null as ok"}'
check_out="$(curl -sS --max-time 30 -X POST \
  -H "Authorization: Bearer $SUPABASE_ACCESS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d "$check_body" \
  "$mgmt/v1/projects/$ref/database/query" 2>/dev/null || true)"
if [[ "$check_out" =~ \"ok\"[[:space:]]*:[[:space:]]*true ]]; then
  echo "public.whoami_vercel() and public.countries already exist. Skipped." >&2
  schema_present=1
fi

for file in supabase/migrations/*.sql; do
  [ -z "${schema_present:-}" ] || break
  base="${file##*/}"
  name="${base%.sql}"
  name="${name#*_}"
  out="$(node -e 'process.stdout.write(JSON.stringify({ query: require("fs").readFileSync(process.argv[1], "utf8"), name: process.argv[2] }))' "$file" "$name" |
    curl -sS --fail-with-body -X POST \
      -H "Authorization: Bearer $SUPABASE_ACCESS_TOKEN" \
      -H 'Content-Type: application/json' \
      --data-binary @- \
      "$mgmt/v1/projects/$ref/database/migrations")" || { echo "Migration $base failed: $out" >&2; exit 1; }
  echo "Applied $base" >&2
done
[ -n "${schema_present:-}" ] || echo "Schema created." >&2

echo >&2
echo "==> Edge Functions" >&2
if [ -n "${SKIP_FUNCTIONS:-}" ]; then
  echo "SKIP_FUNCTIONS is set. Skipped." >&2
else
  MGMT_URL="$mgmt" bash scripts/deploy-functions.sh "$ref"
fi

echo >&2
echo "==> Vercel: SUPABASE_MANAGEMENT_API_URL" >&2
if [ -n "${SKIP_VERCEL:-}" ]; then
  echo "SKIP_VERCEL is set. Skipped." >&2
  exit 0
fi
command -v vercel >/dev/null || { echo "Install the vercel CLI first, or set SKIP_VERCEL=1." >&2; exit 1; }
[ -f .vercel/project.json ] || [ -f .vercel/repo.json ] || { echo "Run 'vercel link' first, or set SKIP_VERCEL=1." >&2; exit 1; }
vercel_mgmt="${VERCEL_MGMT_URL:-$mgmt}"
vercel_mgmt="${vercel_mgmt%/}"
case "$vercel_mgmt" in
  http://*|https://*) ;;
  *) echo "VERCEL_MGMT_URL must start with http:// or https://." >&2; exit 1 ;;
esac
case "$vercel_mgmt" in
  *://localhost*|*://127.*|*://0.0.0.0*|*://\[::1\]*)
    echo "Warning: $vercel_mgmt is a local address. Vercel functions cannot reach it. Set VERCEL_MGMT_URL to a public tunnel URL if the deployed app must use it." >&2 ;;
esac
if [ -t 0 ]; then
  read -r -p "Set SUPABASE_MANAGEMENT_API_URL=$vercel_mgmt on the linked Vercel project (production, preview, development)? [y/N] " answer
  [[ "$answer" =~ ^[Yy]$ ]] || { echo "Skipped." >&2; exit 0; }
fi
vercel env add SUPABASE_MANAGEMENT_API_URL --environment production,preview,development --value "$vercel_mgmt" --type config --force --yes
echo "SUPABASE_MANAGEMENT_API_URL set. Redeploy for it to take effect, and run 'vercel env pull .env.local --yes' for local runs." >&2
