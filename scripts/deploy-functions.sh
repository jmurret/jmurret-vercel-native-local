#!/usr/bin/env bash
# Deploy the Edge Functions in supabase/functions to a project through the Management API
# (POST /v1/projects/<ref>/functions/deploy). It works against the hosted API and against a local platform stack.
# Safe to run many times: the endpoint creates the function when it is missing and updates it otherwise.
# Needs: curl.
# Set SUPABASE_ACCESS_TOKEN and SUPABASE_PROJECT_REF (or pass the ref as the first argument).
# MGMT_URL is the Management API (default http://localhost:8080, the local stack).
# Pass function names as further arguments to deploy only those. The default is every directory in supabase/functions.
# verify_jwt comes from supabase/config.toml ([functions.<name>]); it is true when the section or the key is missing.
set -euo pipefail
cd "$(dirname "$0")/.."

mgmt="${MGMT_URL:-http://localhost:8080}"
mgmt="${mgmt%/}"
ref="${1:-${SUPABASE_PROJECT_REF:-}}"
[ "$#" -eq 0 ] || shift

command -v curl >/dev/null || { echo "Install curl first." >&2; exit 1; }
[ -n "${SUPABASE_ACCESS_TOKEN:-}" ] || { echo "Set SUPABASE_ACCESS_TOKEN to an access token." >&2; exit 1; }
[[ "$ref" =~ ^[a-z0-9]+$ ]] || { echo "Set SUPABASE_PROJECT_REF (or pass it as the first argument) to the project ref." >&2; exit 1; }

if [ "$#" -gt 0 ]; then
  names=("$@")
else
  names=()
  for dir in supabase/functions/*/; do
    [ -f "${dir}index.ts" ] && names+=("$(basename "$dir")")
  done
fi
[ "${#names[@]}" -gt 0 ] || { echo "No functions found in supabase/functions." >&2; exit 1; }

# verify_jwt for one function: the value in its [functions.<name>] section, else true.
verify_jwt() {
  awk -v section="[functions.$1]" '
    /^\[/ { in_section = ($0 == section) }
    in_section && /^[[:space:]]*verify_jwt[[:space:]]*=/ { gsub(/[[:space:]]/, "", $0); sub(/^verify_jwt=/, "", $0); print $0; found = 1; exit }
    END { if (!found) print "true" }
  ' supabase/config.toml
}

echo "Management API $mgmt, project $ref" >&2
for name in "${names[@]}"; do
  dir="supabase/functions/$name"
  [ -f "$dir/index.ts" ] || { echo "$dir/index.ts does not exist." >&2; exit 1; }
  jwt="$(verify_jwt "$name")"
  metadata="{\"entrypoint_path\":\"index.ts\",\"name\":\"$name\",\"verify_jwt\":$jwt}"
  out="$(curl -sS --fail-with-body --max-time 120 -X POST \
    -H "Authorization: Bearer $SUPABASE_ACCESS_TOKEN" \
    -F "metadata=$metadata" \
    -F "file=@$dir/index.ts;filename=index.ts" \
    "$mgmt/v1/projects/$ref/functions/deploy?slug=$name")" || { echo "Deploying $name failed: $out" >&2; exit 1; }
  echo "Deployed $name (verify_jwt=$jwt)" >&2
done
