#!/usr/bin/env bash
# Set up the linked Vercel project and a project on a local platform stack (`mise fullstack` in the platform repo).
# Safe to run many times. It is the local-stack counterpart of scripts/bootstrap.sh.
# Needs: node, curl, and (unless SKIP_VERCEL=1) the vercel CLI and `vercel link`.
# Set SUPABASE_ACCESS_TOKEN and SUPABASE_PROJECT_REF (or pass the ref as the first argument).
# MGMT_URL is the local Management API (default http://localhost:8080).
# Steps:
#   Step 1  Finds the Supabase resource connected to the linked Vercel project. Sets MARKETPLACE_RESOURCE_ID,
#           VERCEL_INTEGRATION_ID, VERCEL_INTEGRATION_INSTALLATION_ID and SUPABASE_RESOURCE_ID, and pulls a new .env.local.
#   Step 2  Applies supabase/migrations, unless public.whoami_vercel(), public.countries and public.realtime_probe exist.
#   Step 3  Deploys supabase/functions with scripts/deploy-functions.sh (SKIP_FUNCTIONS=1 skips this).
#   Step 3b Offers to enable the pg_graphql extension (the GraphQL half of API-01) with scripts/enable-graphql.sh.
#   Step 4  Offers to enable the IPv4 add-on when db.<project host> has no A record. Skipped for local addresses.
#   Step 5  Enables JIT with scripts/enable-jit.sh.
#   Step 6  Sets SUPABASE_ANON_KEY to the legacy anon key of the project and asks for optional CROSS_TENANT_TARGETS.
#   Step 7  Sets SUPABASE_MANAGEMENT_API_URL on the linked Vercel project (production, preview, development) to
#           VERCEL_MGMT_URL, or to MGMT_URL when that is not set. Vercel functions cannot reach localhost, so set
#           VERCEL_MGMT_URL to a public tunnel URL of the local Management API.
#   Step 8  Redeploys production. A deployment only sees the variables that existed when it was built.
# SKIP_VERCEL=1 skips every step that changes the Vercel project (1, the Vercel part of 6, 7 and 8).
# A failure in step 3 through 8 only prints a warning. A failure in step 1 or 2 stops the script.
set -euo pipefail
cd "$(dirname "$0")/.."

environments="production,preview,development"
secrets=(
  SUPABASE_JWT_SECRET SUPABASE_SECRET_KEY SUPABASE_SERVICE_ROLE_KEY
  POSTGRES_URL POSTGRES_PRISMA_URL POSTGRES_URL_NON_POOLING POSTGRES_PASSWORD
)
hl="" reset=""
if [ -t 2 ]; then hl=$'\033[1;33m'; reset=$'\033[0m'; fi

mgmt="${MGMT_URL:-http://localhost:8080}"
mgmt="${mgmt%/}"
ref="${1:-${SUPABASE_PROJECT_REF:-}}"
use_vercel=1
[ -z "${SKIP_VERCEL:-}" ] || use_vercel=""

for cmd in node curl; do
  command -v "$cmd" >/dev/null || { echo "Install $cmd first." >&2; exit 1; }
done
if [ -n "$use_vercel" ]; then
  command -v vercel >/dev/null || { echo "Install the vercel CLI first, or set SKIP_VERCEL=1." >&2; exit 1; }
  [ -f .vercel/project.json ] || [ -f .vercel/repo.json ] || { echo "Run 'vercel link' first, or set SKIP_VERCEL=1." >&2; exit 1; }
fi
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

set_config_env() {
  vercel env add "$1" --environment "$environments" --value "$2" --type config --force --yes
}
env_value() {
  local name
  [ -f .env.local ] || return 0
  for name in "$@"; do
    grep -E "^$name=" .env.local | tail -n 1 | cut -d= -f2- | sed -E 's/^"(.*)"$/\1/' || true
  done | head -n 1
}

project="" project_id="" org_id="" names=""

echo >&2
echo "==> Step 1: Vercel project" >&2
if [ -z "$use_vercel" ]; then
  echo "SKIP_VERCEL is set. Skipped." >&2
else
  info="$(vercel integration list --integration supabase --json | node -e '
    const fs = require("fs");
    let p;
    if (fs.existsSync(".vercel/project.json")) {
      p = require("./.vercel/project.json");
    } else {
      const links = require("./.vercel/repo.json").projects || [];
      const l = links.find((x) => x.directory === ".") || (links.length === 1 && links[0]);
      if (!l) {
        console.error("Cannot find the linked project for this directory in .vercel/repo.json. Run vercel link again.");
        process.exit(1);
      }
      p = { projectName: l.name, projectId: l.id, orgId: l.orgId };
    }
    const all = JSON.parse(require("fs").readFileSync(0, "utf8")).resources || [];
    const mine = all.filter((r) => (r.projects || []).includes(p.projectName));
    if (mine.length !== 1) {
      console.error(`Expected 1 Supabase resource connected to ${p.projectName}, found ${mine.length}.`);
      for (const r of all) console.error(`  ${r.id}  ${r.name}  projects: ${(r.projects || []).join(", ")}`);
      process.exit(1);
    }
    console.log([p.projectName, p.projectId, p.orgId, mine[0].id, mine[0].configurationId || "-", `${mine[0].name} (${mine[0].product})`].join("\t"));
  ')"
  IFS=$'\t' read -r project project_id org_id id installation_id label <<<"$info"
  [ "$installation_id" != "-" ] || installation_id=""

  team_query=""
  case "$org_id" in team_*) team_query="?teamId=$org_id" ;; esac
  integration_id=""
  if [ -n "$installation_id" ]; then
    integration_id="$(vercel api "/v1/integrations/configuration/$installation_id$team_query" --raw 2>/dev/null | node -e '
      const s = require("fs").readFileSync(0, "utf8");
      const i = s.indexOf("{");
      if (i < 0) process.exit(0);
      try { console.log(JSON.parse(s.slice(i)).integrationId || ""); } catch {}
    ' || true)"
  fi
  [[ "$installation_id" =~ ^icfg_[A-Za-z0-9]+$ ]] || installation_id=""
  [[ "$integration_id" =~ ^oac_[A-Za-z0-9]+$ ]] || integration_id=""

  cat >&2 <<EOF
Target:
  Vercel project  $project ($project_id, team $org_id)
  Resource        $id $label
  Supabase ref    $ref (local stack, $mgmt)
Changes in $environments:
  set     MARKETPLACE_RESOURCE_ID=$id
  set     VERCEL_INTEGRATION_ID=${integration_id:-(not found, skipped)}
  set     VERCEL_INTEGRATION_INSTALLATION_ID=${installation_id:-(not found, skipped)}
  set     SUPABASE_RESOURCE_ID=$ref
  replace .env.local with the Development variables (optional, for local development)
EOF
  if [ -t 0 ]; then
    read -r -p "Continue? [y/N] " answer
    [[ "$answer" =~ ^[Yy]$ ]] || { echo "Stopped. Nothing changed." >&2; exit 1; }
  fi

  set_config_env MARKETPLACE_RESOURCE_ID "$id"
  for pair in "VERCEL_INTEGRATION_ID:$integration_id" "VERCEL_INTEGRATION_INSTALLATION_ID:$installation_id" "SUPABASE_RESOURCE_ID:$ref"; do
    if [ -n "${pair#*:}" ]; then
      set_config_env "${pair%%:*}" "${pair#*:}"
    else
      echo "${hl}Warning: cannot find the value for ${pair%%:*}. Skipped.${reset}" >&2
    fi
  done
  names="$(vercel env ls 2>/dev/null | awk '{print $1}' || true)"
  present="$(printf '%s\n' "$names" | grep -Fx -f <(printf '%s\n' "${secrets[@]}") | sort -u | tr '\n' ' ' || true)"
  if [ -n "$present" ]; then
    echo "${hl}Warning: static secrets are set on $project: $present${reset}" >&2
    echo "  An OIDC-only Supabase resource must not sync them. Bootstrap does not remove them." >&2
  fi
  rm -f .env.local
  vercel env pull .env.local --yes
fi

echo >&2
echo "==> Step 2: Supabase schema" >&2
check_body='{"query":"select to_regclass('"'"'public.countries'"'"') is not null and to_regprocedure('"'"'public.whoami_vercel()'"'"') is not null and to_regclass('"'"'public.realtime_probe'"'"') is not null as ok"}'
check_out="$(curl -sS --max-time 30 -X POST \
  -H "Authorization: Bearer $SUPABASE_ACCESS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d "$check_body" \
  "$mgmt/v1/projects/$ref/database/query" 2>/dev/null || true)"
if [[ "$check_out" =~ \"ok\"[[:space:]]*:[[:space:]]*true ]]; then
  echo "public.whoami_vercel(), public.countries and public.realtime_probe already exist. Skipped." >&2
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
echo "==> Step 3: Edge Functions" >&2
if [ -n "${SKIP_FUNCTIONS:-}" ]; then
  echo "SKIP_FUNCTIONS is set. Skipped." >&2
elif ! MGMT_URL="$mgmt" bash scripts/deploy-functions.sh "$ref"; then
  echo "WARNING: Edge Functions not deployed. Fix the error above and run pnpm run deploy-functions." >&2
fi

echo >&2
echo "==> Step 3b: pg_graphql extension" >&2
if ! SUPABASE_PROJECT_REF="$ref" MGMT_URL="$mgmt" bash scripts/enable-graphql.sh; then
  echo "WARNING: pg_graphql not enabled. Fix the error above and run pnpm run enable-graphql." >&2
fi

# The project URL comes from SUPABASE_URL or from the pulled .env.local. It may be empty.
url="${SUPABASE_URL:-}"
[ -n "$url" ] || url="$(env_value SUPABASE_URL NEXT_PUBLIC_SUPABASE_URL)"
url="${url%/}"
host="${url#*://}"
host="${host%%/*}"
host_name="${host%%:*}"

echo >&2
echo "==> Step 4: IPv4 address for the direct database host" >&2
ipv4_warning() {
  echo "WARNING: IPv4 add-on not enabled. $1" >&2
  cat >&2 <<EOF
Enable it later with:
  curl -X PATCH "$mgmt/v1/projects/$ref/billing/addons" -H "Authorization: Bearer \$SUPABASE_ACCESS_TOKEN" -H "Content-Type: application/json" -d '{"addon_type":"ipv4","addon_variant":"ipv4_default"}'
EOF
}
case "$host_name" in
  "") echo "No project URL (set SUPABASE_URL, or connect the integration to Development). Skipped." >&2 ;;
  localhost|*.localhost|*.local|127.*|0.0.0.0|\[::1\]) echo "$host_name is a local address. Skipped." >&2 ;;
  *)
    if node -e 'require("node:dns").promises.resolve4(process.argv[1]).then((a) => process.exit(a.length ? 0 : 1), () => process.exit(1))' "db.$host_name" >/dev/null 2>&1; then
      echo "IPv4 address for the direct host exists. Skipped." >&2
    else
      echo "${hl}The direct database host has only an IPv6 address. Vercel functions cannot reach it, so the direct login check is skipped. The IPv4 add-on adds an IPv4 address (paid).${reset}" >&2
      if [ ! -t 0 ]; then
        ipv4_warning "No terminal to ask for confirmation."
      else
        read -r -p "Enable the IPv4 add-on? [y/N] " answer || answer=""
        if [[ ! "$answer" =~ ^[Yy]$ ]]; then
          ipv4_warning "Declined."
        else
          rc=0
          out="$(curl -sS --max-time 30 -X PATCH \
            -H "Authorization: Bearer $SUPABASE_ACCESS_TOKEN" \
            -H 'Content-Type: application/json' \
            -d '{"addon_type":"ipv4","addon_variant":"ipv4_default"}' \
            -w $'\n%{http_code}' \
            "$mgmt/v1/projects/$ref/billing/addons" 2>&1)" || rc=$?
          code="${out##*$'\n'}"
          body="${out%$'\n'*}"
          if [ "$rc" -ne 0 ]; then
            ipv4_warning "curl failed (exit $rc): $out"
          elif [[ "$code" =~ ^2[0-9][0-9]$ ]]; then
            echo "IPv4 add-on requested. The A record can take some minutes to appear." >&2
          else
            ipv4_warning "HTTP $code: $body"
          fi
        fi
      fi
    fi
    ;;
esac

echo >&2
echo "==> Step 5: JIT access" >&2
if ! SUPABASE_PROJECT_REF="$ref" MGMT_URL="$mgmt" bash scripts/enable-jit.sh </dev/null; then
  echo "WARNING: JIT is not enabled; the JIT checks will fail. scripts/enable-jit.sh failed." >&2
  echo "Run \`SUPABASE_PROJECT_REF=$ref MGMT_URL=$mgmt pnpm run enable-jit\` later." >&2
fi

echo >&2
echo "==> Step 6: Anon key and cross-tenant targets" >&2
org_of() {
  curl -s --max-time 15 -H "Authorization: Bearer $SUPABASE_ACCESS_TOKEN" "$mgmt/v1/projects/$1" 2>/dev/null |
    node -e 'try { const o = JSON.parse(require("fs").readFileSync(0, "utf8")).organization_id; if (typeof o === "string") console.log(o); } catch {}' || true
}
legacy_anon_key() {
  curl -s --max-time 15 -H "Authorization: Bearer $SUPABASE_ACCESS_TOKEN" "$mgmt/v1/projects/$1/api-keys" 2>/dev/null |
    node -e '
      try {
        const keys = JSON.parse(require("fs").readFileSync(0, "utf8"));
        for (const k of Array.isArray(keys) ? keys : []) {
          if (k.name !== "anon" || typeof k.api_key !== "string") continue;
          const p = JSON.parse(Buffer.from(k.api_key.split(".")[1] || "", "base64url").toString("utf8"));
          if (p.role === "anon" && (p.ref === undefined || p.ref === process.argv[1])) {
            process.stdout.write(k.api_key);
            break;
          }
        }
      } catch {}
    ' "$1" || true
}
publishable_key() {
  curl -s --max-time 15 -H "Authorization: Bearer $SUPABASE_ACCESS_TOKEN" "$mgmt/v1/projects/$1/api-keys" 2>/dev/null |
    node -e '
      try {
        const keys = JSON.parse(require("fs").readFileSync(0, "utf8"));
        const k = (Array.isArray(keys) ? keys : []).find((k) => k.type === "publishable" && /^sb_publishable_[A-Za-z0-9_-]+$/.test(k.api_key ?? ""));
        if (k) process.stdout.write(k.api_key);
      } catch {}
    ' || true
}
is_legacy_anon_key() {
  printf '%s' "$1" | node -e '
    try {
      const p = JSON.parse(Buffer.from(require("fs").readFileSync(0, "utf8").split(".")[1] || "", "base64url").toString("utf8"));
      process.exit(p.role === "anon" && (p.ref === undefined || p.ref === process.argv[1]) ? 0 : 1);
    } catch {
      process.exit(1);
    }
  ' "$2"
}
s3_control_warning() {
  echo "${hl}Warning: $1 The Storage S3 cross-tenant check will be inconclusive until SUPABASE_ANON_KEY holds the legacy anon key of $ref.${reset}" >&2
}

if [ -z "$use_vercel" ]; then
  echo "SKIP_VERCEL is set. Skipped." >&2
else
  if printf '%s\n' "$names" | grep -Fx SUPABASE_ANON_KEY >/dev/null; then
    echo "SUPABASE_ANON_KEY is already set. The Storage S3 control uses it, so it must be the legacy anon key of $ref." >&2
  else
    own_anon="$(legacy_anon_key "$ref")"
    if [ -z "$own_anon" ]; then
      s3_control_warning "The token cannot read a legacy anon key for $ref (legacy keys may be disabled)."
    elif set_config_env SUPABASE_ANON_KEY "$own_anon"; then
      echo "SUPABASE_ANON_KEY set to the legacy anon key of $ref." >&2
    else
      s3_control_warning "SUPABASE_ANON_KEY was not set. The Vercel CLI failed."
    fi
  fi

  if [ ! -t 0 ]; then
    echo "No terminal. Skipped. Set CROSS_TENANT_TARGETS on the Vercel project to enable the cross-tenant checks." >&2
  else
    if printf '%s\n' "$names" | grep -Fx CROSS_TENANT_TARGETS >/dev/null; then
      echo "CROSS_TENANT_TARGETS is already set. Leave the first ref empty to keep it. Any target you enter replaces it." >&2
    fi
    echo "Cross-tenant targets are other projects in the same local stack. The checks send this project's token to them and expect a rejection." >&2
    own_org="$(org_of "$ref")"
    targets="" entered=" "
    while true; do
      read -r -p "Cross-tenant project ref (leave empty to skip): " t_ref || t_ref=""
      [ -n "$t_ref" ] || break
      if [[ ! "$t_ref" =~ ^[a-z0-9]+$ ]]; then
        echo "A project ref is lowercase letters and digits." >&2
        continue
      elif [ "$t_ref" = "$ref" ]; then
        echo "$t_ref is this project. A cross-tenant target must be another project." >&2
        continue
      elif [[ "$entered" == *" $t_ref "* ]]; then
        echo "$t_ref is already entered." >&2
        continue
      fi
      t_key="$(publishable_key "$t_ref")"
      if [ -n "$t_key" ]; then
        echo "Found the publishable key for $t_ref." >&2
      else
        read -r -p "Publishable key for $t_ref: " t_key || t_key=""
      fi
      if [ -z "$t_key" ]; then
        echo "The publishable key is required." >&2
        continue
      fi
      t_org="$(org_of "$t_ref")"
      if [ -z "$t_org" ] || [ -z "$own_org" ]; then
        echo "Organization not visible to your token for $t_ref or this project." >&2
      elif [ "$t_org" = "$own_org" ]; then
        echo "$t_ref is in the same organization as this project." >&2
      else
        echo "$t_ref is in a different organization than this project." >&2
      fi
      t_anon=""
      if is_legacy_anon_key "$t_key" "$t_ref"; then
        echo "The key for $t_ref is a legacy anon key. The Storage S3 check uses it." >&2
      else
        t_anon="$(legacy_anon_key "$t_ref")"
        if [ -n "$t_anon" ]; then
          echo "Found the legacy anon key for $t_ref." >&2
        else
          echo "The Storage S3 check needs the legacy anon key of $t_ref as the S3 secret." >&2
          while true; do
            read -rs -p "Legacy anon key for $t_ref (input hidden, leave empty to skip): " t_anon || t_anon=""
            echo >&2
            [ -n "$t_anon" ] || break
            is_legacy_anon_key "$t_anon" "$t_ref" && break
            echo "That is not the legacy anon key of $t_ref (a JWT with role anon). Try again, or leave empty to skip." >&2
          done
          [ -n "$t_anon" ] || echo "No legacy anon key for $t_ref. The Storage S3 check will be inconclusive for it." >&2
        fi
      fi
      targets="${targets:+$targets,}$t_ref=$t_key${t_anon:+:$t_anon}"
      entered="$entered$t_ref "
      read -r -p "Add another target? [y/N] " more || more=""
      [[ "$more" =~ ^[Yy]$ ]] || break
    done
    if [ -z "$targets" ]; then
      echo "No target entered. CROSS_TENANT_TARGETS is unchanged." >&2
    elif set_config_env CROSS_TENANT_TARGETS "$targets"; then
      echo "CROSS_TENANT_TARGETS set." >&2
    else
      echo "WARNING: CROSS_TENANT_TARGETS was not set. The Vercel CLI failed." >&2
    fi
  fi
fi

echo >&2
echo "==> Step 7: Vercel: SUPABASE_MANAGEMENT_API_URL" >&2
if [ -z "$use_vercel" ]; then
  echo "SKIP_VERCEL is set. Skipped." >&2
else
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
  answer=y
  if [ -t 0 ]; then
    read -r -p "Set SUPABASE_MANAGEMENT_API_URL=$vercel_mgmt on the linked Vercel project (production, preview, development)? [y/N] " answer || answer=""
  fi
  if [[ ! "$answer" =~ ^[Yy]$ ]]; then
    echo "Skipped." >&2
  elif set_config_env SUPABASE_MANAGEMENT_API_URL "$vercel_mgmt"; then
    echo "SUPABASE_MANAGEMENT_API_URL set. Run 'vercel env pull .env.local --yes' for local runs." >&2
  else
    echo "WARNING: SUPABASE_MANAGEMENT_API_URL was not set. The Vercel CLI failed." >&2
  fi
fi

echo >&2
echo "==> Step 8: Redeploy production" >&2
redeploy_warning() {
  echo "WARNING: Production was not redeployed. $1" >&2
  echo "Run \`vercel redeploy <production deployment url> --environment production\` later." >&2
}
if [ -z "$use_vercel" ]; then
  echo "SKIP_VERCEL is set. Skipped." >&2
else
  scope=""
  case "$org_id" in team_*) scope="&teamId=$org_id" ;; esac
  dep_url="$(vercel api -X GET "/v6/deployments?projectId=$project_id&target=production&state=READY&limit=1$scope" --raw 2>/dev/null |
    node -e 'try { const d = (JSON.parse(require("fs").readFileSync(0, "utf8")).deployments || [])[0]; if (d) console.log(d.url); } catch {}')" || dep_url=""
  if [ -z "$dep_url" ]; then
    redeploy_warning "Could not find a Ready production deployment."
  elif ! vercel redeploy "$dep_url" --environment production; then
    redeploy_warning "The Vercel CLI failed."
  fi
fi
