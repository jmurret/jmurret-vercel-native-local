# supabase-vercel-secretless-daignostics

## Set up

Use a Vercel project that has the Supabase Marketplace integration. Then do these steps:

1. Link the project: `vercel link`.
2. Run `pnpm run bootstrap`. The script is safe to run again. It does this:
   - Sets `MARKETPLACE_RESOURCE_ID` to the Supabase resource that is connected to the linked project.
   - Sets `VERCEL_INTEGRATION_ID` (the `oac_…` ID of the integration), `VERCEL_INTEGRATION_INSTALLATION_ID` (the `icfg_…` installation ID) and `SUPABASE_RESOURCE_ID` (the Supabase project ref). The checks use them for exact matches. If the script cannot find a value, it prints a warning and skips that variable.
   - Warns if `SUPABASE_JWT_SECRET`, `SUPABASE_SECRET_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `POSTGRES_URL`, `POSTGRES_PRISMA_URL`, `POSTGRES_URL_NON_POOLING` or `POSTGRES_PASSWORD` is set on the project. An OIDC-only resource must not sync these static secrets. The script does not remove them, so the `no_static_secret` check can show a resource that syncs them.
   - Reads the Supabase project ref and the integration slug from the Vercel store of the resource. It does not need any Supabase variable value, so the Supabase integration does not need to be connected to the Development environment. The slug `supabase` selects production. The slug `supabase-staging` selects staging. For any other slug, the script asks the Management API with your access token. Without a token, it uses production and prints a warning. To skip this lookup, set `SUPABASE_URL` (for example `https://<ref>.supabase.co`) in the shell before you run the script.
   - Replaces `.env.local` with the Development variables. You need them only to run the app locally. If the integration is not connected to Development, `.env.local` has no Supabase values. The script warns if `POSTGRES_POOLER_HOST` or `SUPABASE_PROJECT_REF` is not set on the Vercel project.
   - Applies the files in `supabase/migrations` (`public.whoami_vercel()`, `public.countries`, and the test matrix fixtures `public.realtime_probe` and the `vercel-oidc-probe` bucket). It skips them only when the functions and tables all exist; the migrations are safe to apply again. It asks once for a Supabase access token. Use an experimental API token. The token is hidden and is not saved. Press Enter to skip it, or set `SUPABASE_ACCESS_TOKEN` to skip the prompt. The schema step checks if the schema exists with the token. Without a token, it checks with the publishable key in `.env.local`, or skips the check. It needs the token to apply the migrations.
   - Deploys the Edge Functions in `supabase/functions` (`whoami-vercel`, `verify-vercel`, `verify-supabase`, `echo-headers` and `echo-headers-jwt`) through the Management API with `scripts/deploy-functions.sh`. It takes `verify_jwt` for each function from [`supabase/config.toml`](./supabase/config.toml). It needs the access token. If it fails or you skipped the token, the script only prints a warning. Then run `pnpm run deploy-functions`. To run it by hand, set `SUPABASE_ACCESS_TOKEN`, `SUPABASE_PROJECT_REF` and, for a local stack, `MGMT_URL`. You can pass function names as extra arguments to deploy only those. Set `SKIP_FUNCTIONS=1` to skip this step. `pnpm run bootstrap:local` runs the same script.
   - Offers to enable the `pg_graphql` extension with `scripts/enable-graphql.sh` (the GraphQL half of `API-01` fails without it). It checks `pg_extension` with the access token and asks `Enable it? [y/N]` only with a terminal and only when the extension is missing. If you decline, have no terminal or no token, or the request fails, the script only prints a warning. Then run `pnpm run enable-graphql`. Set `ENABLE_GRAPHQL=1` to enable without asking, or `ENABLE_GRAPHQL=0` to skip. `pnpm run bootstrap:local` runs the same script.
   - Offers to enable the Supabase IPv4 add-on when `db.<project host>` has no IPv4 address. The add-on is paid. Without it, the direct login check is skipped on Vercel. If the request fails, the script only prints a warning and the manual command.
   - Enables JIT access and SSL enforcement with the same token, until CTRL-2145 and CTRL-2146 are done. If this fails or you skipped the token, the script only prints a warning. Then run `pnpm run enable-jit`. See [Enable JIT by hand](#enable-jit-by-hand-temporary).
   - With an access token, reads the legacy anon key of this project from the Management API (`GET /v1/projects/<ref>/api-keys`) and sets `SUPABASE_ANON_KEY` to it. It does not change `SUPABASE_ANON_KEY` if the Vercel project already has it. If the key cannot be read (for example, legacy keys are disabled), the script prints a warning. The Storage S3 check is then inconclusive. The script never prints the key.
   - With a terminal, asks for optional cross-tenant targets and sets `CROSS_TENANT_TARGETS`. For each target, it asks for a project ref. With an access token, it reads the publishable key of the target from the Management API. If the token cannot read it, the script asks for the key. It checks that the project accepts the key in the same environment (production or staging) as this project. With an access token, it also prints if the target is in the same organization. Then it gets the legacy anon key of the target for the Storage S3 check. It reads the key with the access token. If the token cannot read it, the script asks for the key. The input is hidden. Leave it empty to skip. The script adds the key to the entry as `<ref>=<key>:<legacy anon key>`. Leave the first ref empty to skip. If `CROSS_TENANT_TARGETS` is already set, an empty answer keeps it. See [Cross-tenant checks](#cross-tenant-checks).
   - Redeploys the latest Ready production deployment, because a deployment only sees the variables that existed when it was built. If this fails, the script only prints a warning and the manual command.

For a project on a local platform stack (`mise fullstack`), run `pnpm run bootstrap:local` instead. It runs the same steps against the local Management API (`MGMT_URL`, default `http://localhost:8080`), with a token from the local stack in `SUPABASE_ACCESS_TOKEN` and the project ref in `SUPABASE_PROJECT_REF`. It also sets `SUPABASE_MANAGEMENT_API_URL` on the Vercel project (`VERCEL_MGMT_URL` overrides the value, for example with a public tunnel URL). It skips the IPv4 add-on for local addresses. Set `SKIP_VERCEL=1` to skip every step that changes the Vercel project, and `SKIP_FUNCTIONS=1` to skip the Edge Functions.

## Test matrix

The dashboard leads with the **test matrix**: 57 rows (`DB-01`…`DB-06`, `API-01`…`API-07`, `TX-01`…`TX-07c` and `TX-09`, the negative rows `N-01`…`N-13` and `X-02`…`X-09`, the branching, credential-mode and regression rows `B-01`…`B-04`, `M-01`, `M-02` and `R-01`…`R-04`, and the signing-key rotation rows `K-01`…`K-04`, `K-07`, `K-10` and `K-11`, defined in [`matrix.js`](./matrix.js)). Each row shows its id and a pass, warning, fail, skipped or manual pill, with the test and the expected result. A row passes only when every check that serves it passes; a skipped check makes the row skipped. Open a row to see its checks. The other checks are under "Supporting checks". Every check lists its rows in `matrix`, and `checks.matrix` in the JSON gives the rolled-up status of each row.

| Row | Check ids | Notes |
|---|---|---|
| `DB-01` | `jit_postgres_login` | Pooler port 6543 as `postgres.<ref>`, token as password, `sslmode=require`, `--jit=true`; reads `public.countries` and writes inside a rolled-back transaction |
| `DB-02` | `jit_postgres_login_session` | Same login on the session-mode port 5432 |
| `DB-03` | `db_read_only_role` | Mints `?role=supabase_read_only_user`; the resource must allow that role (`invalid_role` fails with a hint). Reads succeed, the write fails with `42501` or `25006` |
| `DB-04` | `jit_prisma_transaction_mode` | Real Prisma 6 client, `pgbouncer=true`. Needs `prisma generate` (runs in `postinstall`) |
| `DB-05` | `soak_pool_token_refresh` | [`/api/soak`](#post-apisoak-and-get-apisoakrunidrunidfromn) |
| `DB-06` | `jit_direct_login` | Direct login to `db.<project host>:5432` as `postgres` with the JIT token. Skipped on Vercel when the host has only an IPv6 address (no IPv4 add-on) |
| `API-01` | `api_rest_graphql_rows` | REST and GraphQL rows equal the rows read with the exchanged token. A secretless project has no static `service_role` key, so the exchanged `service_role` JWT is the reference |
| `API-02` | `api_storage_round_trip` | List, upload, download (same bytes) and delete in the private bucket `vercel-oidc-probe` |
| `API-03` | `api_storage_s3` | S3 `ListBuckets` with SigV4; needs the legacy anon key in `SUPABASE_ANON_KEY` (warns without it) |
| `API-04` | `api_realtime_postgres_changes` | Subscribes to inserts on `public.realtime_probe`, inserts over REST and waits 8 s for the event. Each subscription filters on the note of its own insert, so it cannot take the insert of `API-07` |
| `API-05` | `api_rest_graphql_exchanged` | REST and GraphQL with the exchanged token, on api-gateway v1 and v2. The rows must equal each other and the rows read with the Vercel token in `API-01` (compared as SHA-256 digests) |
| `API-06` | `api_storage_round_trip_exchanged` | The `API-02` round trip with the exchanged token |
| `API-07` | `api_realtime_postgres_changes_exchanged` | The `API-04` subscription and insert with the exchanged token |
| `TX-01` | `token_exchange_ok` | Also asserts `expires_in` ≤ 900 |
| `TX-02` | `token_exchange_claims`, `token_exchange_signature` | Claims incl. `act.sub`, `act.iss`, `act.aud`; signature verified against `/auth/v1/.well-known/jwks.json` by `kid` (RS256 and ES256; a legacy HS256 project warns) |
| `TX-03` | `token_exchange_ttl_bound`, `soak_exchange_near_expiry` | The exchanged token never outlives its source on every run; the 5-minutes-left exchange runs in `/api/soak` |
| `TX-04` | `service_auth_admin_list_users` | |
| `TX-05` | `service_edge_function` | |
| `TX-06` | `service_edge_function_self_verify` | `verify-vercel` (`verify_jwt` off) verifies the resource token itself with `jose` |
| `TX-07a` | `service_auth_admin_list_users`, `gateway_accepts_extra_claims` | Runs on api-gateway v1 and on v2 (through `sb-forward-traffic`). A refusal names the gateway and its `sb-gateway-version`, or Auth's own `error_code` |
| `TX-07b` | `service_edge_function_header_echo` | A running app cannot switch `verify_jwt` (that needs a Management API token), so the same echo code is deployed twice: `echo-headers` (off) and `echo-headers-jwt` (on). The echo returns SHA-256 hashes, not the headers. A 401 without the `x-echo-function` header means the Functions ingress refused the call. v1 only |
| `TX-07c` | none (manual) | Asking Networking for the dry-run diffs is a human step. The row lists the requests of the run (project ref, time, `sb-gateway-version`, request ids) to send them |
| `TX-09` | `service_edge_function_self_verify_exchanged` | `verify-supabase` (`verify_jwt` off) verifies the exchanged token itself with `jose` against `<SUPABASE_URL>/auth/v1/.well-known/jwks.json`, and requires `ref` = this project and `role` `service_role`. A project on the legacy HS256 secret warns. `TX-08` is reserved in the verification plan |
| `N-01` | `jit_default_role_rejected`, `neg_pooler_default_role` | The Management API JIT request and a pooler login as `postgres.<ref>` with the default-role (`service_role`) token are refused |
| `N-03` | `neg_pooler_read_only_as_postgres` | A token minted for `supabase_read_only_user` cannot log in as `postgres` (CTRL-2127) |
| `N-04` | `jit_postgres_login_no_jit` | Pooler login without `--jit=true`. It warns until CTRL-2151 is done |
| `N-05` | every `cross_tenant_*` check, including `cross_tenant_exchange` | Needs `CROSS_TENANT_TARGETS`. The exchange of the other tenant must return `invalid_target` |
| `N-07` | `soak_expired_token_refused` | Runs at the end of [`/api/soak`](#post-apisoak-and-get-apisoakrunidrunidfromn), when the first tokens have expired (a run of 17 minutes or more): pooler, REST, Storage, Realtime and the exchange refuse them. A token with `nbf` in the future cannot be made here |
| `N-08` | `db_tampered_rejected`, `neg_tampered_refused` | A tampered signature on the Data API, the pooler, Storage, Realtime and the exchange (`invalid_grant`). A staging token on production cannot be made here |
| `N-09` | `neg_postgres_role_on_apis` | The JIT token (role `postgres`) on REST (401/403), Storage (any 3xx/4xx), and a private Realtime channel join (`CHANNEL_ERROR`; the broadcast endpoint answers 202 before it authorizes, so it cannot show a refusal) |
| `N-10` | `neg_mgmt_api_outside_jit` | `GET /v1/projects/<ref>/api-keys` with the resource token and with the exchanged token must return 403 (a 401 warns) |
| `N-12` | `neg_resource_token_project_jwt_only` | The resource token on Auth admin (`GET /auth/v1/admin/users`, api-gateway v1 and v2) must get 401 or 403, and on `echo-headers-jwt` (`verify_jwt` on) a 401 without the `x-echo-function` header (the Functions ingress refused it). A 2xx on v2 fails too: this check does not treat v2 as a known issue. Each refusal is inconclusive when the same service did not accept the exchanged token (`TX-04`, `TX-07a`, `TX-07b`) |
| `N-13` | `neg_exchanged_token_database` | The exchanged token as the password of a pooler login (`postgres.<ref>`, `--jit=true`) and of a direct login must fail with `28P01`, and the JIT route must answer 401 or 403. A `403 Token role does not match requested role` warns: mgmt-api authenticated the project-signed token and only the role check refused it. The direct login is skipped where `jit_direct_login` is |
| `X-02` | `exchange_bad_params` | A wrong `grant_type`, `subject_token_type` or `requested_token_type` returns `unsupported_grant_type`, `unsupported_token_type` or `invalid_request`; `error_description` has no stack frame, path, SQL or network error, and is at most 300 characters |
| `X-03` | `exchange_audience_mismatch` | A random `audience` returns `invalid_target` |
| `X-04` | `exchange_non_service_role_subject` | The JIT token and the read-only token as the subject are refused, and no token is issued |
| `X-05` | `exchange_untrusted_issuer` | The raw Vercel OIDC token and a Supabase-signed JWT as the subject return `invalid_grant` |
| `X-07` | `exchange_unknown_ref` | A random ref in the path returns 404 (a deleted ref cannot be made here) |
| `X-08` | `burst_exchange_rate_limit` | Only from [`/api/negative-burst`](#get-apinegative-burst) |
| `X-09` | `burst_unknown_kid` | Only from [`/api/negative-burst`](#get-apinegative-burst). The count of Vercel JWKS fetches is not visible to the app: read it in the server logs |
| `B-01` | `branch_claims_point_at_branch` | Preview deployments only (skipped elsewhere). The resource token `sub` (and `ref`, if present) is the project in `SUPABASE_URL`, not `BRANCH_PARENT_PROJECT_REF`; the `environment` claim is `preview`. The same check runs the checks of `DB-01`, `API-01` and `TX-01`, so Postgres, the Data API and the exchange must work against the branch. Warns without `BRANCH_PARENT_PROJECT_REF` |
| `B-02` | `branch_no_static_secrets` | Preview deployments only. No secret key or Postgres password env vars. With `VERCEL_API_TOKEN` (and the system `VERCEL_PROJECT_ID`) it also lists the Vercel project env vars (names and targets, never values) and fails if a static secret is assigned to preview or to a custom environment (CTRL-2164). Warns without the token |
| `B-03` | `branch_sibling_refused` | Needs `BRANCH_SIBLING_TARGET`. The sibling is probed with the [cross-tenant checks](#cross-tenant-checks) (every service on both gateways, the exchange, the Management API JIT route and the pooler). A preview deployment tests branch token → production; a production deployment tests production token → branch. Run it on both deployments for the two directions |
| `B-04` | `custom_environment_rules` | Custom Vercel environments only (`VERCEL_TARGET_ENV` is not `production`, `preview` or `development`). The rules of `B-01` and `B-02`. The `environment` claim may be `preview` or the environment slug; anything else warns, because the claim of a custom environment is not documented |
| `M-01` | `credential_mode_static` | Needs `EXPECTED_CREDENTIAL_TYPES=static` (or `none` for no `credentialTypes`). The full static set is synced (`SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_JWT_SECRET`, `POSTGRES_URL`, `POSTGRES_PRISMA_URL`, `POSTGRES_URL_NON_POOLING`, `POSTGRES_PASSWORD`) and minting returns `409 resource_oidc_not_enabled` |
| `M-02` | `credential_mode_static_and_oidc` | Needs `EXPECTED_CREDENTIAL_TYPES=static,oidc`. The static set is synced, a token is minted, and the checks of `DB-01` and `API-01` pass with the minted token while the checks of `R-01` pass with the static secrets. Expected to fail until the guidance honors `oidc` |
| `R-01` | `static_postgres_url_login`, `static_service_role_rest` | Login with `POSTGRES_URL` (reads, and a write that is rolled back) and a REST read of `public.countries` with `SUPABASE_SERVICE_ROLE_KEY`. Skipped when the variables are unset or the declared mode has no `static` |
| `R-02` | `static_rotation_changed` | Two steps: copy the fingerprints that the dashboard shows (`data.static_fingerprints`) into `ROTATION_BASELINE`, request the rotation, redeploy. The check passes when every baseline secret changed and the checks of `R-01` still pass. Skipped without a baseline |
| `R-03` | `static_branch_env_consistent` | Preview or custom environment with static secrets. Every Supabase env var that embeds a project ref (URLs, Postgres URLs, `POSTGRES_USER`, `POSTGRES_HOST`, `ref` claim of the JWT keys) names the same project, and it is not `BRANCH_PARENT_PROJECT_REF` |
| `R-04` | `jit_login_pat`, `jit_login_oauth` | The Management API JIT route and a pooler login with `--jit=true`, using the token in `JIT_PAT` (a personal access token) and in `JIT_OAUTH_TOKEN` (an OAuth or trusted-partner access token). Each is skipped without its token. Test-only: do not keep these tokens on a secretless production project |
| `K-01` | `rotation_publish_no_impact` | Only from [`/api/rotation`](#signing-key-rotation-k-rows). Between the first sight of a new key in Vercel's JWKS and the first token signed with it, every fresh token works on JIT (pooler login), REST, Storage, Realtime and the exchange. Whether the new kid reached mgmt-api and the TPA worker is not visible to the app: read their logs |
| `K-02` | `rotation_new_kid_accepted` | Only from `/api/rotation`. After Vercel signs with the new key, no request with a new-kid token is refused on any surface |
| `K-03` | `rotation_removed_kid_refused` | Only from `/api/rotation`. The watcher holds the last token signed with the old key. After the old key leaves the JWKS, JIT and the exchange refuse it within 300 s (the JWKS `max-age`), and REST, Storage and Realtime within `ROTATION_ACCEPT_WITHIN_S`. Skipped when the held token expired before the removal: use a grace period of 10 minutes or less |
| `K-04` | `rotation_activation_latency` | Only from `/api/rotation`. JIT and the exchange accept the new kid on the first check; REST, Storage and Realtime within `ROTATION_ACCEPT_WITHIN_S` (default 300). The staging trigger signs at least 10 minutes after it publishes, so this approximates a brand-new key |
| `K-07` | `rotation_service_disruption` | Only from `/api/rotation`. Every check samples REST once a second for 20 s and holds a Realtime socket. Errors that recover warn (known until CTRL-2244 and CTRL-2246); errors that do not recover fail |
| `K-10` | `burst_jit_unknown_kid` | Only from [`/api/negative-burst`](#get-apinegative-burst). 100 JIT route requests with random `kid` values (20 at a time) must all return 403, with no 5xx and flat latency. The count of JWKS fetches is only in the mgmt-api logs |
| `K-11` | `neg_crafted_unknown_kid` | Part of every `/api/diagnostics` run. A token with `alg` HS256, a wrong `iss` or a past `exp`, each with an unknown `kid`, is refused on the JIT route (401 or 403) and on the exchange (`invalid_grant`). That the JWKS is not fetched is only visible in the mgmt-api logs |

Not in the matrix, because one deployment cannot make them: `R-05` (the time to create a warm Vercel-managed project, OIDC against static, CTRL-2406 and CTRL-2407), `N-02` (a token with no role claim), `N-06` (a token of another Vercel installation), `N-11` (a removed team member), `X-01` (the exchange flag off), `X-06` (a token of another environment) and `X-10` (reading the exchange logs). `TX-08` (supabase-js support for the exchange) is reserved in the verification plan. The signing-key rotation cases `K-05`, `K-06`, `K-08`, `K-09` and `K-12` to `K-15` need control of mgmt-api, the JWKS URL, a cron or the alerts: their manual steps are under [Signing-key rotation](#signing-key-rotation-k-rows).

Each negative check passes only when the request is refused. A 2xx answer fails the check as a regression. A network error, a 5xx or a rate limit warns, because it proves nothing. The checks of the exchange also warn when the control exchange (`token_exchange_ok`) did not return 200, and the pooler checks warn when the control login (`jit_postgres_login`) did not succeed. The checks use no token in their output: results hold statuses, OAuth error codes and error texts cut to 200 characters. Every run of `/api/diagnostics` sends 13 more exchange requests (the limit is 60 a minute per project), 4 pooler logins, 4 JIT route requests (3 for `K-11`, 1 for `N-13`) and 1 direct login (`N-13`). The exchanged-token probes (`API-05` to `API-07`, `TX-09`, `N-13`) reuse the one exchanged token, so they add no exchange request.

`pnpm run bootstrap` applies `supabase/migrations/20261214000000_add-test-matrix-fixtures.sql` (sample countries, `public.realtime_probe`, the bucket) and deploys the Edge Functions, including `verify-vercel`, `verify-supabase` and the two echo functions.

### Branching, credential-mode and regression rows

These rows depend on how the deployment was provisioned, so each deployment declares what it is and the rows that do not apply are skipped. One deployment shows one case; the rows cover the others when you run them on each deployment.

| Env var | Used by | Meaning |
|---|---|---|
| `EXPECTED_CREDENTIAL_TYPES` | `M-01`, `M-02`, `R-01` | What the resource was provisioned with: `oidc`, `static`, `static,oidc`, or `none` (no `credentialTypes`, which behaves like `static`). Unset: the deployment is treated as before (OIDC only), `M-01` and `M-02` are skipped. When it names `static`, `no_static_secret` and `auth_path` are skipped; when it has no `oidc`, `mint_ok` is skipped |
| `BRANCH_PARENT_PROJECT_REF` | `B-01`, `B-04`, `R-03` | Project ref of the production (parent) Supabase project |
| `BRANCH_SIBLING_TARGET` | `B-03` | One `<ref>=<publishable key>[:<legacy anon key>]` entry: the production project on a preview deployment, the branch on the production deployment. Same format as `CROSS_TENANT_TARGETS`. Run [`/api/cross-tenant`](#get-apicross-tenant) |
| `VERCEL_API_TOKEN` | `B-02`, `B-04` | Optional. A Vercel token that can read the project env vars |
| `ROTATION_BASELINE` | `R-02` | JSON of the secret fingerprints before the rotation |
| `JIT_PAT`, `JIT_OAUTH_TOKEN` | `R-04` | Optional test tokens |

Procedures:

- `B-01`, `B-02`, `B-04`: open a pull request (or deploy to a custom environment) on the Vercel project and load `/` on that deployment. `VERCEL_ENV` and `VERCEL_TARGET_ENV` decide which rows run. The page header shows the environment and the git branch.
- `B-03`: set `BRANCH_SIBLING_TARGET` on the preview deployment (the production project) and on the production deployment (the branch). Open the dashboard on each.
- `M-01`, `M-02`: provision a resource with `credentialTypes: ["static"]` (and then without `credentialTypes`, and then `["static", "oidc"]`), set `EXPECTED_CREDENTIAL_TYPES` to match, and load the dashboard.
- `R-02`: load the dashboard and copy "Static secret fingerprints" into `ROTATION_BASELINE`. Request the rotation in Vercel, redeploy, and load the dashboard again.
- The fingerprints are the first 8 hex characters of the SHA-256 of each secret. They are shown in `data.static_fingerprints` of `/api/diagnostics`; keep the deployment behind Vercel Authentication.

### `GET /api/negative-burst`

Handled by [`api/negative-burst.js`](./api/negative-burst.js) (`maxDuration` 300 in `vercel.json`). Press "Run burst (X-08, X-09, K-10)" on the dashboard, or `curl -N '<url>/api/negative-burst'`. It streams newline-delimited JSON (progress lines, then the result). The run takes about 90 seconds and has four steps:

0. `K-10`: 100 JIT route requests (`POST /v1/projects/<ref>/database/jit`) with the `postgres` token and a random `kid`, 20 at a time. Each must return 403, with no 5xx and a p95 latency within 3 times the first 5 calls, and all 100 must go out within 10 s (the throttle interval). They do not count against the exchange limit. Skipped without a JIT token.
1. `X-09`: 30 exchanges whose subject token has a random `kid` (5 at a time). Each must return `invalid_grant`, with no 5xx and a p95 latency within 3 times the first 5 calls.
2. It waits 65 seconds, so step 1 does not count against the limit of step 3.
3. `X-08`: 70 exchanges for this project (10 at a time) must return `temporarily_unavailable` at least once (the limit is 60 a minute). Then it sends exchanges for random project refs (20 at a time, up to 650) until the per-address limit trips. If it does not trip, the check warns: an unknown ref may be answered with 404 before the limiter.

The run rate-limits the exchange of this project for about a minute, so `TX-01`, `TX-04` and `TX-05` can fail if `/api/diagnostics` runs right after it. The per-address traffic leaves from the shared egress of Vercel, so the limit can also trip because of other traffic. Until the burst runs, `X-08`, `X-09` and `K-10` show "Not run".

### `POST /api/soak` and `GET /api/soak?runId=<runId>&from=<n>`

The soak runs as a [Vercel Workflow](https://workflow-sdk.dev) ([`workflows/soak.mjs`](./workflows/soak.mjs)), not inside one request, because a function cannot run past 800 s (`maxDuration`) and the soak needs 17 minutes or more. Press "Run 30-min soak" on the dashboard. The dashboard starts a run, polls it every 5 seconds, and keeps the run id in `localStorage`, so closing the tab does not stop the run and a reload resumes it.

- `POST /api/soak?minutes=<1..30>` starts a run (default 30) and returns `{ "runId", "minutes" }`. While a run is pending or running, it answers `409` with that run's `runId`.
- `GET /api/soak?runId=<runId>&from=<n>` returns `{ status, progress, next, result? }`: `progress` are the `{ login, exchange }` records of the legs from index `n` on, and `next` is the `from` of the next poll. `status` is `pending`, `running`, `completed`, `failed` or `cancelled`. `result` (`{ data, checks }`, with the `soak_pool_token_refresh`, `soak_exchange_near_expiry` and `soak_expired_token_refused` checks) is present when the run is `completed`.

From a shell, with a deployment behind Deployment Protection:

```sh
vercel curl "/api/soak?minutes=18" -- -X POST          # prints {"runId": "wrun_..."}
vercel curl "/api/soak?runId=wrun_..."                 # poll until "status": "completed"
```

One leg per minute: a step mints a new token through a pooler login (a new connection, a password minted per connection), and when the subject token has about 5 minutes left, exchanges it. At the end of a run of 17 minutes or more (when the first tokens expired at least a minute ago), it sends the first, expired tokens to the pooler, REST, Storage, Realtime and the exchange (`N-07`, `soak_expired_token_refused`). A run shorter than the token lifetime (15 minutes) warns. Until the soak runs, `DB-05`, `TX-03` and `N-07` show "Not run".

The first tokens stay in the run state until the expired-token probes run, and they live 15 minutes. Inspect runs with `npx workflow inspect runs --backend vercel --project <project> --team <team>`.

A preview deployment runs in the `preview` environment, and the Supabase side rejects its tokens (`Vercel OIDC token environment not allowed`), so run the soak on a production-target deployment.

### Signing-key rotation (K rows)

Vercel signs resource tokens with a key it rotates. [`/api/rotation`](./server/api/rotation.post.ts) watches a rotation from the deployment's side as a [Vercel Workflow](https://workflow-sdk.dev) ([`workflows/rotation.mjs`](./workflows/rotation.mjs), logic in [`rotation.js`](./rotation.js)). Each check:

- fetches `<resource token iss>/jwks.json` without a cache and records the kids;
- mints fresh tokens (never from the app's cache) and records the `kid` Vercel signs with;
- probes JIT (a pooler login), REST, Storage, Realtime (a join of a public channel) and the exchange with the fresh tokens, and, once Vercel signs with a new key, with the **held** token: the last one signed with the old key;
- samples REST once a second for 20 s and holds a Realtime socket (`K-07`).

It checks every 30 s within 20 minutes of an event (new key published, new key signing, old key removed) and every 2 minutes otherwise. It ends after `hours`, or 20 minutes after the old key leaves the JWKS. A held token lives 15 minutes, so activate the new key with a grace period of 10 minutes or less, or `K-03` is skipped.

- `POST /api/rotation?hours=<n>` starts a run (default 2, at most 48) and returns `{ "runId", "hours" }`. While a run is pending or running, it answers `409` with that run's `runId`.
- `GET /api/rotation?runId=<runId>&from=<n>` returns `{ status, progress, next, result? }`, like `/api/soak`. `progress` has one record per check (the phase, the signing kid, the kids in the JWKS, what each surface answered, the events so far). `result` (`{ data, checks }`, with the checks of `K-01` to `K-04` and `K-07`) is present when the run is `completed`.

| Env var | Used by | Meaning |
|---|---|---|
| `ROTATION_ACCEPT_WITHIN_S` | `K-03`, `K-04` | Seconds that REST, Storage and Realtime have to accept a new key, or refuse a removed one. Default 300 (one JWKS `max-age`). CTRL-2523 has not agreed a time. Slower warns; never fails. JIT and the exchange always have 300 s (`K-03`) or must accept at once (`K-04`) |

The probes assume that Realtime answers `CHANNEL_ERROR` to a public-channel join with a token that no key verifies. Confirm it on the first run in staging: a `K-02` refusal on `realtime` before the first rotation would point at the probe, not at Vercel.

**Manual steps**

*Run the watcher (K-01 to K-04, K-07), staging only (Vercel lets us trigger a rotation there):*

1. Press "Watch rotation (K-01 to K-04, K-07)" on the dashboard, or `vercel curl "/api/rotation?hours=2" -- -X POST`. Wait until the progress line shows the signing kid and the JWKS kids.
2. In Vercel's settings for the integration, choose *Rotate Resource Token Signing Key* with **Manual** activation. Manual activation lets you choose the grace period of the old key when you activate the new one, which `K-03` needs. Automatic activation (signing starts in about 10 minutes) works for `K-01`, `K-02`, `K-04` and `K-07`.
3. Wait until the progress line shows `published` (up to 5 minutes, for the CDN cache). Then wait at least 10 minutes: Vercel does not allow activating a new key sooner.
4. Activate the new key. Choose a grace period of 10 minutes or less for the old key, so the held token is still valid when the old key is removed (`K-03`).
5. Leave the run going until it ends, 20 minutes after `removed`. Closing the tab does not stop it, and a reload resumes the polling.
6. Copy the status of `K-01` to `K-04` and `K-07` into the Staging column of the verification plan, and file an issue for every fail. `K-04` is an approximation of an out-of-band rotation (see the row).
7. Read the mgmt-api and TPA worker logs for the JWKS refetch that followed `published`: the app cannot see it (`K-01`).

*K-07 by hand.* During the run, watch the project's API logs for PostgREST restarts and the Realtime logs for disconnects. Check that the user docs describe both: the app cannot.

*K-10 and K-11, the JWKS fetch count.* After "Run burst" (`K-10`) and a diagnostics run (`K-11`), count the Vercel JWKS fetches in the mgmt-api logs for the time window of the run (the request ids are in the results). `K-10` allows at most one fetch per throttle interval (10 s) per pod. `K-11` allows none.

*Cases the app cannot run.* Each needs control of mgmt-api, the JWKS URL, a cron or the alerts. Ask a platform on-call, or a staging admin where noted:

- `K-05` (how mgmt-api and the TPA worker cache the JWKS): read their JWKS cache code or config, and confirm in the logs that both refetch on `Cache-Control: max-age`. Today mgmt-api ignores it. JIT and the exchange must behave the same, or be one client.
- `K-06` (JWKS endpoint unreachable): in staging, block the JWKS URL (an egress rule or a DNS override). Cached keys must keep working up to the agreed limit, then fail. The warning must fire after 1 hour of failed refreshes and the page after 6 hours. The TPA worker keeps its keys after 24 hours and pages: a known deviation until P2 (CTRL-2528, CTRL-2527).
- `K-08` (rotate across every project): after a rotation in staging, use the Hex dashboard to record when the last project, preview branch and read replica accepted the new key. The time goes into CTRL-2245.
- `K-09` (out-of-band runbook): follow the runbook of CTRL-2524: force a refresh in mgmt-api and in the TPA rows, and remove a key by hand while the JWKS is unreachable.
- `K-12` (TPA refresh cron stopped): stop the TPA refresh cron for 1 hour. A page must fire (CTRL-2528).
- `K-13` and `K-14` (a failing JWKS URL): point the JWKS URL at a stub that returns, in turn, `403` with `x-vercel-mitigated` and an HTML body; `200` with `{"keys":[]}`; `200` with HTML; and `429` with `Retry-After: 120`. Each must count as a failed refresh. Cached keys must stay in use, and the logs must show the status, `x-vercel-id` and `x-vercel-mitigated`. JIT and the exchange must return 503, not 403, once they have no valid copy. After a 429 there must be no retry before 120 s, then retries with a backoff and jitter (CTRL-2527, CTRL-2528).
- `K-15` (an mgmt-api pod restarts while the JWKS is unreachable): restart a pod while the JWKS is blocked. It must become ready. JIT and the exchange must verify from the last good key set if it is less than 24 hours old, and return 503 if it is older. Other routes must not be affected (CTRL-2527).

### `checks`

[`checks.js`](./checks.js) validates `data` against the Vercel Marketplace OIDC (secretless) spec:

```json
{
  "spec": "Vercel Marketplace OIDC (spec updated Nov 18)",
  "summary": { "status": "fail", "passed": 19, "warned": 1, "failed": 2, "skipped": 3 },
  "results": [
    { "id": "resource_role", "group": "resource_token", "description": "...",
      "status": "fail", "expected": "service_role", "actual": null, "detail": "..." }
  ]
}
```

Each result is `pass`, `warn`, `fail` or `skip` (skipped because an earlier step failed
or the runtime cannot run the check). `summary.status` is the worst of `fail`, `warn` and `pass`.
`skip` results do not change `summary.status`. `/api/diagnostics` runs all groups except `cross_tenant`.
`/api/cross-tenant` runs the `cross_tenant` group without `cross_tenant_storage_s3`. `/api/cross-tenant-s3` runs only
`cross_tenant_storage_s3`. The `summary` of each response covers only its own checks.

| Group | Checks |
|---|---|
| `config` | `supabase_url`, `apikey_public` (no secret/service-role key in the `apikey` header), `resource_id` (`store_…` / `ir_…`), `pooler_host` (`POSTGRES_POOLER_HOST` is a host name only and contains `.pooler.`), `project_ref` (`SUPABASE_PROJECT_REF` is 20 lowercase letters and equals the ref in `SUPABASE_URL`) |
| `path` | `auth_path` (OIDC path in use), `gateway_v2_forwarding` (every request with `sb-forward-traffic: true` was answered by api-gateway v2; warns otherwise, for example on a staging deployment without forwarding), `no_static_secret` (fail if `POSTGRES_URL`, `POSTGRES_PRISMA_URL`, `POSTGRES_URL_NON_POOLING` or `POSTGRES_PASSWORD` is set; warn if a service-role/secret key or `SUPABASE_JWT_SECRET` is set, under any env var name; reports env var names only) |
| `vercel_oidc` | `oidc_present`, `oidc_iss`, `oidc_alg_kid` (RS256 + kid), `oidc_not_expired`, `oidc_owner_project`, `oidc_team` (`VERCEL_TEAM_ID`, if set, = `owner_id`) |
| `mint` | `mint_ok` (with hints for spec error codes such as `resource_oidc_not_enabled`) |
| `resource_token` | `resource_alg_kid`, `resource_required_claims` (aud, sub, act, iat, nbf, exp), `resource_iss`, `resource_aud`, `resource_sub`, `resource_sub_project` (sub = project ref in `SUPABASE_URL`), `resource_role` (`service_role`), `resource_act` (act.sub = deployment OIDC sub), `resource_environment`, `resource_time` (60 s tolerance), `resource_lifetime` (≤ 15 min), `resource_size` (≤ 4 KB), `resource_signature` (verified against `<iss>/jwks.json`) |
| `database` | `db_accepted` (PGRST301 → add the issuer as a Custom OIDC third-party provider), `db_role` (runs as `service_role`), `db_claims_match`, `db_rls_bypass` (`service_role` bypasses RLS), `db_table_access`, `db_anon_control` (apikey only → `anon`), `db_tampered_rejected` (tampered token → `401 PGRST301`). Each check runs on api-gateway v1 and v2. |
| `token_exchange` | `token_exchange_ok` (the exchange returns a Bearer `access_token` with `issued_token_type` access_token; warns when the grant is off, `404 Unsupported grant_type`; fails with a hint on `invalid_grant`, `invalid_target`, `temporarily_unavailable`), `exchange_bad_params`, `exchange_audience_mismatch`, `exchange_non_service_role_subject`, `exchange_untrusted_issuer`, `exchange_unknown_ref` (the `X-xx` rows; they send 9 more exchange requests), `token_exchange_claims` (`iss` `supabase`, `ref` = project ref, `role` `service_role`, `act.sub` and `environment` as in the resource token, `expires_in` ≤ 15 min) |
| `services` | `service_auth_admin_list_users` (`auth.admin.listUsers()` accepts the exchanged token), `service_edge_function` (an Edge Function with `verify_jwt` on accepts the exchanged token; warns if the function is not deployed), `service_edge_function_no_token` (control: the same function rejects a request with an invalid JWT with `401`), `service_storage_list` (`storage.listBuckets()` accepts the resource token), `gateway_accepts_extra_claims` (the token carries `act` and `environment` claims and the gateway accepted it), `api_rest_graphql_exchanged` (API-05). Each of these checks runs on api-gateway v1 and v2. `service_edge_function_self_verify` (TX-06), `service_edge_function_self_verify_exchanged` (TX-09) and `service_edge_function_header_echo` (TX-07b) run on v1 only. The PostgREST select is `db_table_access`. |
| `negative` | `neg_pooler_default_role`, `neg_pooler_read_only_as_postgres`, `neg_tampered_refused`, `neg_postgres_role_on_apis`, `neg_mgmt_api_outside_jit`, `neg_resource_token_project_jwt_only`, `neg_exchanged_token_database` (see the `N-xx` rows of the test matrix) |
| `jit` | `jit_token_role` (the token minted with `?role=postgres` has the role `postgres`), `jit_management_api` (Management API grants JIT access), `jit_default_role_rejected` (Management API rejects JIT access for the default-role token with `403 Token role does not match requested role`), `jit_postgres_login` (pooler login to `POSTGRES_POOLER_HOST:6543` as `postgres.<SUPABASE_PROJECT_REF>` with the JIT token and `--jit=true` runs as `postgres`), `jit_postgres_login_no_jit` (pooler login without `--jit=true`; this check warns until CTRL-2151 is done), `jit_direct_login` (DB-06; direct login runs as `postgres`; uses the IPv4 address when the host has one, else IPv6; skipped when the host has only an IPv6 address and the runtime has no IPv6 route) |
| `branching` | `branch_claims_point_at_branch` (B-01), `branch_no_static_secrets` (B-02), `branch_sibling_refused` (B-03, from `/api/cross-tenant`), `custom_environment_rules` (B-04). See [Branching, credential-mode and regression rows](#branching-credential-mode-and-regression-rows) |
| `credential_mode` | `credential_mode_static` (M-01), `credential_mode_static_and_oidc` (M-02), `static_postgres_url_login`, `static_service_role_rest` (R-01), `static_rotation_changed` (R-02), `static_branch_env_consistent` (R-03). `jit_login_pat` and `jit_login_oauth` (R-04) are in the `jit` group |
| `cross_tenant` | `cross_tenant_targets` (`CROSS_TENANT_TARGETS` entries are valid and are other tenants), `cross_tenant_rest`, `cross_tenant_auth_admin`, `cross_tenant_storage`, `cross_tenant_realtime`, `cross_tenant_storage_s3`, `cross_tenant_realtime_ws` (other tenants reject this tenant's resource token), `cross_tenant_mgmt_jit` (the Management API does not grant JIT access to another tenant for this tenant's JIT token), `cross_tenant_exchange` (the token exchange of another tenant refuses this tenant's resource token with `invalid_target`), `cross_tenant_pooler_login` (the pooler of another tenant does not accept a login as `postgres.<target ref>` with this tenant's JIT token and `--jit=true`), `cross_tenant_gateway_coverage` (for each target, the v1 requests reached api-gateway `v1` and the v2 requests reached api-gateway `v2`). See [Cross-tenant checks](#cross-tenant-checks). |

### api-gateway v1 and v2 in `/api/diagnostics`

api-gateway v1 forwards a request with the header `sb-forward-traffic` to api-gateway v2 (see [api-gateway v1 and v2](#api-gateway-v1-and-v2)). The `database` checks use requests to the project api-gateway, so `/api/diagnostics` sends each of these requests twice: once without the header (`v1`, results in `server_credential`) and once with `sb-forward-traffic: true` (`v2`, results in `gateway_v2`).

Each `database` check runs on the `v1` results and on the `v2` results. If the `sb-gateway-version` header of a `v2` request that the check uses is not `v2`, the `v2` result is a warning with the detail `request was not forwarded to api-gateway v2`. The status of the check is the worst of the two results: `fail`, then `warn`, then `pass`. A check that passes on `v1` and fails on `v2` is a known issue: the `v2` result becomes a warning (with `known_issue: true` in `variants.v2`), not a failure. A `v1` failure stays a failure. The check is skipped only when both results are skipped. The detail shows the two results, for example `v1 pass, v2 warn (request was not forwarded to api-gateway v2)`. `actual` is `{ "v1": ..., "v2": ... }`, and `variants` has the full `v1` and `v2` results.

The checks that do not use the project api-gateway do not change: the Vercel OIDC token, the mint, the resource token claims, the Management API JIT requests and the Postgres logins. `end_user` (sent only with an `Authorization` header) is not sent to v2, because no check uses it.

The Supabase integration syncs these non-secret Postgres env vars to the Vercel project. The pooler checks use them:

- `POSTGRES_POOLER_HOST`: the pooler host name, for example `aws-0-us-east-1.pooler.supabase.com`.
- `SUPABASE_PROJECT_REF`: the project ref (20 lowercase letters).
- `POSTGRES_DATABASE`: the database name (`postgres`).
- `POSTGRES_HOST`: the direct host (`db.<ref>.supabase.co`).

The pooler connection string is `postgres://postgres.<SUPABASE_PROJECT_REF>:<token>@<POSTGRES_POOLER_HOST>:6543/<POSTGRES_DATABASE>?sslmode=require`.
OIDC-only resources do not get `POSTGRES_URL`, `POSTGRES_PRISMA_URL`, `POSTGRES_URL_NON_POOLING` or `POSTGRES_PASSWORD`.

`pnpm run bootstrap` sets these env vars for exact matches. Without them, the check only validates the format and warns:

- `VERCEL_INTEGRATION_ID` (`oac_…`) → expected `iss` = `https://integrations.vercel.com/<id>`
- `VERCEL_INTEGRATION_INSTALLATION_ID` (`icfg_…`) → expected `aud`
- `SUPABASE_RESOURCE_ID` → expected `sub`

## Cross-tenant checks

These checks make sure that a resource token for this deployment's tenant (tenant A) gives no access to other tenants. They send the default-role (`service_role`) resource token, the same token that the Data API checks use, to the endpoints of other Supabase projects. Each request sends `apikey: <target key>` and `Authorization: Bearer <token>`. The target key lets the request pass the gateway apikey check, so only the Bearer token decides.

Set `CROSS_TENANT_TARGETS` to a comma-separated list of `<target>=<key>[:<legacy anon key>]` entries:

- `<target>` is a project ref or a full `https://` URL. For a project ref, the URL is `https://<ref>.` plus the domain of this deployment's `SUPABASE_URL` without its first label. For example, on staging the domain is `supabase.green`.
- `<key>` is the publishable or anon key of that project. It is a public key.
- `<legacy anon key>` is the legacy anon key of that project. It is optional. Only the Storage S3 check uses it. Put it after a `:`.

```sh
CROSS_TENANT_TARGETS="abcdefghijklmnopqrst=sb_publishable_...:eyJ...,https://zyxwvutsrqponmlkjihg.supabase.co=eyJ..."
```

The legacy anon key is a JWT. Its payload has `role` `anon`. If the payload has a `ref`, the `ref` must be the target ref. Other keys after the `:` are an entry error. If `<key>` is itself a legacy anon key, the S3 check uses it, and the second key is not needed. A target without a legacy anon key is not probed by the Storage S3 check. Its result is inconclusive.

The Storage S3 check also needs `SUPABASE_ANON_KEY` (or `NEXT_PUBLIC_SUPABASE_ANON_KEY`) on this deployment. It must hold the legacy anon key of this project. The S3 control on this tenant uses it. Without it, the control is not sent and the S3 result is inconclusive.

`pnpm run bootstrap` can build this list for you. If `CROSS_TENANT_TARGETS` is not set, all cross-tenant checks are skipped. An entry for this deployment's own project ref is a configuration error, because it is not a cross-tenant test.

### `GET /api/cross-tenant`

Handled by [`api/cross-tenant.js`](./api/cross-tenant.js), with the same handler style as `/api/diagnostics`. The probes can take up to 20 seconds, because of the JIT pooler discovery. Because of this, they are not part of `/api/diagnostics`.

The response is `{ "data": {...}, "checks": {...} }`:

- `data.cross_tenant` has the results of the cross-tenant probes and of the control probes on this project. Keys and tokens are not included, and a `2xx` response body is not kept.
- `data.jit` has `management_api` and `postgres_login`, the two JIT results that the cross-tenant checks use as controls.
- `checks` has the `cross_tenant` group without `cross_tenant_storage_s3`. `checks.summary` counts only these checks.

The query parameter `pooler_hints` is a list of `<target ref>:<pooler host>` entries, separated by commas. The pooler check tries these hosts first. The dashboard saves the hosts that answered and sends them on the next load.

For each target, `data.cross_tenant.targets[].jit_pooler` has the pooler host that answered (`pooler_host`) and its region (`region`, from `aws-<n>-<region>.pooler...`). The dashboard sends this region to `/api/cross-tenant-s3`.

### `GET /api/cross-tenant-s3`

Handled by [`api/cross-tenant-s3.js`](./api/cross-tenant-s3.js), with the same handler style. It runs only the `cross_tenant_storage_s3` probes, because the SigV4 signature needs the region of the target, and the region is known only after the pooler search of `/api/cross-tenant`.

The query parameter `regions` is a list of `<target ref>:<region>` entries, separated by commas, for example `?regions=zyxwvutsrqponmlkjihg:eu-west-2`. The endpoint keeps only the regions in the list of Supabase AWS regions (`POOLER_REGIONS` in [`pooler-discovery.js`](./pooler-discovery.js)) and only well-formed refs. A region for a ref that is not in `CROSS_TENANT_TARGETS` is not used, and `data.cross_tenant_s3.ignored_regions` lists the ref. A target without a valid region is not probed: its result is inconclusive with the reason `target region unknown`. The endpoint does not guess a region. The control on this tenant uses the region of `POSTGRES_POOLER_HOST`. If that host does not name a region, the control is not sent and the results are inconclusive.

The response is `{ "data": { "cross_tenant_s3": {...} }, "checks": {...} }`. `checks` has only `cross_tenant_storage_s3` (group `cross_tenant`). `data.cross_tenant_s3` has the same form as `data.cross_tenant`, with the region of each target (`targets[].region`) and of this tenant (`own.region`). The endpoint also sends `GET /auth/v1/health` to each target.

The probes are:

| Check | Request | Rejection |
|---|---|---|
| `cross_tenant_rest` | `GET /rest/v1/countries?select=*&limit=1` | `401` or `403` |
| `cross_tenant_auth_admin` | `GET /auth/v1/admin/users?per_page=1` | `401` or `403` |
| `cross_tenant_storage` | `GET /storage/v1/bucket` | any `3xx` or `4xx` (Storage can send `400` with an error body) |
| `cross_tenant_realtime` | `POST /realtime/v1/api/broadcast` with one private message on topic `cross-tenant-probe` | any `3xx` or `4xx` |

Two more checks use the default-role token in a different way. They show the same fields for each target, with the same redaction, target health check and control on this tenant. `cross_tenant_storage_s3` goes through the api-gateway and has a v1 and a v2 request, as the checks above. `cross_tenant_realtime_ws` sends only a v1 request, and `cross_tenant_gateway_coverage` ignores it. The Node.js `WebSocket` can send the `sb-forward-traffic` header, but the client cannot read the headers of the websocket upgrade response. Because of this, the check cannot tell which gateway answered. The v2 path of Realtime is checked by `cross_tenant_realtime` (the broadcast request).

| Check | Request | Rejection |
|---|---|---|
| `cross_tenant_storage_s3` | `GET /storage/v1/s3/` (S3 `ListBuckets`, path style) signed with AWS SigV4. The access key id is the target ref. The secret access key is the legacy anon key of the target. The token is the session token (`x-amz-security-token`). | `401` or `403` with an S3 error, such as `AccessDenied`. The S3 error code is in the result. `InvalidAccessKeyId`, `SignatureDoesNotMatch` and `InvalidSignature` give a warning, because the target rejected the key or signature before it checked the token. A `2xx` response fails the check. |
| `cross_tenant_realtime_ws` | Websocket join of a private channel `vercel-oidc-xtenant-<random>` with `@supabase/supabase-js`. The client uses the target key, and `realtime.setAuth` sets the token. | `CHANNEL_ERROR`. The error message is in the result. `SUBSCRIBED` fails the check. No answer in 8 seconds (`TIMED_OUT`) is inconclusive. |

For `cross_tenant_storage_s3`, the signature uses the region of the project. The target region comes from the `regions` query parameter of [`/api/cross-tenant-s3`](#get-apicross-tenant-s3) (`region_source` `regions`). The control region comes from `POSTGRES_POOLER_HOST` (`control_region_source` `own_pooler_host`). Without a target region, the result is inconclusive (`target region unknown`). The control uses the same request on this tenant, with the legacy anon key from `SUPABASE_ANON_KEY` as the secret. Storage S3 accepts only the legacy anon key as the secret, so a publishable key gives `SignatureDoesNotMatch`. A target without a legacy anon key, or a missing key for this tenant, is not probed. The result is inconclusive and states which key to add.

For `cross_tenant_realtime_ws`, the control joins a private channel on this tenant. It can fail with `CHANNEL_ERROR` if this project has no policy on `realtime.messages` for the token. The control error shows the message.

Two more checks use the JIT token (role `postgres`, the same token as the `jit` checks). They are in the same group. They do not use the gateway version, and `cross_tenant_gateway_coverage` ignores them. They are skipped when the JIT token was not minted. They show the same fields for each target. The JIT token is removed from all error text.

| Check | Request | Rejection |
|---|---|---|
| `cross_tenant_mgmt_jit` | `POST <management api>/v1/projects/<target ref>/database/jit`, with the same body as `jit_management_api` | `401`, `403` or `404`. A `2xx` response fails the check. The control is the `jit_management_api` result. If it did not succeed, the result is inconclusive. |
| `cross_tenant_pooler_login` | Pooler login as `postgres.<target ref>` with the JIT token as the password and `--jit=true`, then `select current_user` | An authentication error (`28P01`, `28000` or `password authentication failed`). A login that connects fails the check. The control is the `jit_postgres_login` result. If it did not run as `postgres`, the result is inconclusive. It is skipped when `POSTGRES_POOLER_HOST` is not set. |

A pooler knows only the projects of its own region. The pooler check first tries `POSTGRES_POOLER_HOST`. If the pooler answers `Tenant or user not found` or the host does not exist, it tries other regional pooler hosts with the same suffix, `aws-0-` and `aws-1-` names, four at a time, for at most 20 seconds. It stops at the first host that connects or gives an authentication error. If no host gives such an answer, the result is inconclusive (`target not found on any regional pooler tried`). If `POSTGRES_POOLER_HOST` does not have the form `aws-<n>-<region>.pooler.<suffix>`, only that host is tried. The host that answered is cached for the life of the function instance. The dashboard also keeps it in `localStorage` and sends it as `?pooler_hints=<ref>:<host>,...`. The server uses a hint only when it is one of the hosts it would try itself. The result shows the host that answered, how many hosts were tried and whether the host came from the cache, a hint or the search.

### api-gateway v1 and v2

api-gateway v1 forwards a request that has the header `sb-forward-traffic` (any value except `false`) to api-gateway v2. Production has forwarding configured, so v2 can be reached on every project, also when v2 serves no project directly. Staging can have no forwarding.

Each check that goes through the api-gateway over HTTP (`cross_tenant_rest`, `cross_tenant_auth_admin`, `cross_tenant_storage`, `cross_tenant_realtime` and `cross_tenant_storage_s3`) sends two requests to each target:

- `v1`: the request without the header.
- `v2`: the same request with `sb-forward-traffic: true`. For Storage S3, the header is signed with the other headers.

The control on this tenant also has a `v1` and a `v2` request. The `v1` target result uses the `v1` control, and the `v2` target result uses the `v2` control. The target health check runs once for each target.

The `sb-gateway-version` response header shows which gateway answered. If the answer to a `v2` request does not show `v2` (it shows `v1`, or there is no header), the `v2` result is inconclusive with the reason `request was not forwarded to api-gateway v2`. If the `v2` control was not forwarded, a `v2` rejection that depends on the control is inconclusive for the same reason. A `2xx` answer is a regression on any gateway.

For each target, `actual` has `result` and `variants: { v1: {...}, v2: {...} }`. Each variant has `status`, `error`, `result`, `reason`, `gateway_version`, `control_status`, `control_error` and `control_gateway_version`. `result` is the worst variant result: `accepted` (fail), then `inconclusive` (warn), then `rejected` (pass). The check status is the worst result of all targets. The detail shows each variant, for example `<ref>: v1 rejected (401), v2 inconclusive (request was not forwarded to api-gateway v2)`.

### Results

Each check shows, for each target: the target ref, the gateway version, the control status, the target status and the result. For the gateway checks, these fields are in each variant.

- A `2xx` response from another tenant means that the tenant accepted tenant A's token. The check fails with `regression: <service> on <ref> accepted tenant <A>'s token (v1 ..., v2 ...)`. For `cross_tenant_realtime_ws`, the text is `regression: <service> on <ref> (gateway unknown) accepted tenant <A>'s token`.
- A network error or a `5xx` response is inconclusive. The check warns.
- A `401` response from a target with the message `Vercel OIDC token not issued for this project` is a definitive rejection by the api-gateway. The result is `rejected` with the reason `api-gateway rejected the token: Vercel OIDC token not issued for this project`, also when the target health check or the control on this tenant fails.
- Each target also gets `GET /auth/v1/health` with its key as `apikey`. If this is not `2xx`, the target ref or key is not valid in this environment (wrong ref, wrong key, paused project, or a project in the other environment, such as a staging project on a production deployment). A rejection from such a target proves nothing, so the result for that target is inconclusive and the check warns. A `2xx` response to the token is still a regression.
- The same probes go to this deployment's own project (own URL and own publishable or anon key) as a positive control. If the control does not return `2xx` for a service, this tenant does not accept the token for that service either, so a rejection by a target proves nothing. The result for that service is inconclusive and the check warns. The REST probe reads the `public.countries` table, which this project creates in its migrations. Auth admin can be inconclusive if Supabase Auth does not accept resource tokens on this tenant. The control error, such as `PGRST301: ...`, shows why.

The gateway version comes from the `sb-gateway-version` response header. The values `1` and `1.0` become `v1`, and `2` and `2.0` become `v2`. If the header is missing, the version is `unknown`. `cross_tenant_gateway_coverage` passes when, for each target, every `v1` request was answered by `v1` and every `v2` request was answered by `v2`. Otherwise it warns and names the targets and the gateways that answered, for example `<ref>: v2 requests were answered by v1`. It uses the requests of `/api/cross-tenant`, so `cross_tenant_storage_s3` is not part of it. `actual` has, for each target, the versions that answered the `v1` and the `v2` requests, and `missing` (the variants that did not reach their gateway).

Vercel mints resource tokens only for teams on an allow list. Tenant A (this deployment's Vercel team) must be on an allow-listed team, or no token is minted and the cross-tenant checks are skipped.

## Enable JIT by hand (temporary)

The JIT checks need JIT access and SSL enforcement on the Supabase project. The platform will enable both automatically for Vercel Marketplace resources, but it does not do this yet:

- [CTRL-2146](https://linear.app/supabase/issue/CTRL-2146/configure-jit-when-creating-vercel-marketplace-resources): configure JIT when Vercel Marketplace resources are created.
- [CTRL-2145](https://linear.app/supabase/issue/CTRL-2145/support-backfill-on-existing-projects): backfill existing projects.
- [CTRL-2151](https://linear.app/supabase/issue/CTRL-2151/make-pooler-jit-login-work-without-the-jittrue-client-option): pooler JIT login without the `--jit=true` client option.

`pnpm run bootstrap` enables both when it has an access token. To run only this step, for example after you skipped the token:

1. Set `SUPABASE_URL` in the shell (for example `https://<ref>.supabase.co`, or `https://<ref>.supabase.red` for staging), or have it in `.env.local`.
2. Run `pnpm run enable-jit`.

The script needs an experimental API token. It enables SSL enforcement, then JIT access, and waits until the change is applied. It is safe to run again.

The pooler can need some minutes more before it accepts JIT logins.

Until CTRL-2151 is done, apps must send `options=--jit=true` through the pooler. The `jit_postgres_login_no_jit` check warns until then when the pooler rejects the password. Other errors fail. Without the Supabase IPv4 add-on, the direct host is IPv6 only. Vercel functions have no IPv6 route, so the direct check is skipped there unless the project has the IPv4 add-on. `pnpm run bootstrap` offers to enable the add-on.
