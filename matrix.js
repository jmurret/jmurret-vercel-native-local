// The test matrix. The ids are the primary thing the dashboard shows. Each check in checks.js lists the rows it
// serves in `matrix`. `manual` rows are not checks: a person has to do them.
const CATALOG = [
  { id: 'DB-01', test: 'Mint with role: postgres; connect to the pooler on 6543 as postgres.<ref>, token as password, sslmode=require, options=--jit=true', expected: 'Login succeeds; reads and writes run' },
  { id: 'DB-02', test: 'DB-01 on session-mode port 5432', expected: 'Login succeeds' },
  { id: 'DB-03', test: 'Mint with role: supabase_read_only_user and connect as that user', expected: 'Reads succeed; writes fail with a permission error' },
  { id: 'DB-04', test: 'Prisma in transaction mode with &pgbouncer=true', expected: 'Queries succeed' },
  { id: 'DB-05', test: 'A pooler login whose password is minted on every connection (password: () => getIntegrationToken(...)), repeated every minute for 30 minutes', expected: 'Connections opened after the first token expires still log in', soak: true },
  { id: 'DB-06', test: 'DB-01 against the direct host db.<project host> (the value of POSTGRES_HOST) on port 5432 as postgres, token as password', expected: 'Login succeeds as postgres' },
  { id: 'API-01', test: 'Data API select over REST and GraphQL, token as bearer, publishable key in apikey', expected: '200, same rows as with service_role' },
  { id: 'API-02', test: 'Storage list, upload and download over REST with the token', expected: 'All succeed' },
  { id: 'API-03', test: 'Storage over the S3 protocol with the token', expected: 'Request succeeds' },
  { id: 'API-04', test: 'Realtime subscription with the token and apikey', expected: 'Channel joins and receives changes' },
  { id: 'API-05', test: 'Data API select over REST and GraphQL with the exchanged token, on api-gateway v1 and v2', expected: '200, same rows as with the Vercel token' },
  { id: 'API-06', test: 'Storage list, upload, download and delete over REST with the exchanged token', expected: 'All succeed' },
  { id: 'API-07', test: 'Realtime subscription with the exchanged token and apikey', expected: 'Channel joins and receives changes' },
  { id: 'TX-01', test: 'POST /v1/projects/{ref}/oauth/token with a service_role Vercel token', expected: '200 with access_token, token_type: Bearer and expires_in of 900 or less' },
  { id: 'TX-02', test: 'Decode the issued JWT', expected: "Carries iss: supabase, ref, role: service_role, act (sub, iss, aud) and environment; verifies with the project's signing key and kid" },
  { id: 'TX-03', test: 'Exchange a subject token with 5 minutes left', expected: 'expires_in is about 300: the issued token never outlives its source', soak: true },
  { id: 'TX-04', test: 'auth.admin.listUsers() with the exchanged token', expected: 'Succeeds' },
  { id: 'TX-05', test: 'Edge Function with verify_jwt on, called with the exchanged token', expected: '200' },
  { id: 'TX-06', test: 'Edge Function with verify_jwt off that verifies the Vercel token itself', expected: 'Succeeds with no exchange' },
  { id: 'TX-07a', test: 'Call Auth admin with the exchanged JWT on a project served by gateway v1, then on one routed to v2', expected: "Both succeed, with sb-gateway-version 1 and then 2; the act and environment claims trip neither gateway. On a refusal, a gateway error carries sb-gateway-version and the gateway's body; an Auth error comes back in Auth's own format" },
  { id: 'TX-07b', test: 'Deploy a test function with verify_jwt off that echoes the Authorization and sb-api-key headers it receives; call it with the exchanged JWT, then turn verify_jwt on and repeat', expected: 'The echo shows Authorization holds the exchanged JWT unchanged, and the call returns 200 with verify_jwt on. A 401 with no function log entry means the Functions ingress refused it. Functions go through v1 only today' },
  { id: 'TX-07c', test: 'After the runs, ask Networking for the v1/v2 dry-run diffs for our test project refs', expected: 'No mismatches on requests that carry a Vercel token or an exchanged JWT', manual: true },
  // TX-08 is reserved in the verification plan (supabase-js support for the exchange).
  { id: 'TX-09', test: "Edge Function with verify_jwt off that verifies the exchanged token itself against the project's JWKS", expected: 'Succeeds: the signature verifies, ref is this project and role is service_role' },
  { id: 'N-01', test: 'Postgres login with a token minted with the default service_role', expected: '403, login refused' },
  { id: 'N-03', test: 'Token minted for supabase_read_only_user, connecting as postgres', expected: 'Login refused: the Postgres user must match the role claim (CTRL-2127)' },
  { id: 'N-04', test: 'Pooler connection without --jit=true', expected: 'Fails with password authentication failed (known gap; re-test once the option is no longer needed)' },
  { id: 'N-05', test: "Project A's token against project B on Postgres, Data API, Storage, Realtime and the exchange", expected: 'Every surface refuses; the exchange returns invalid_target' },
  { id: 'N-07', test: 'Expired token on Postgres, the Data API, Storage, Realtime and the exchange (after the 30-minute soak)', expected: 'Refused on every surface', soak: true },
  { id: 'N-08', test: 'Token with a tampered signature on Postgres, Storage, Realtime and the exchange', expected: 'Refused on every surface; the exchange returns invalid_grant' },
  { id: 'N-09', test: 'Data API, Storage or Realtime with a token whose role is postgres', expected: 'Refused: the token\'s role cannot be assumed (REST, Storage), and Realtime refuses the private channel join' },
  { id: 'N-10', test: 'Management API call outside JIT with the resource token, then with the exchanged token', expected: '403 for both' },
  { id: 'N-12', test: 'The Vercel token on Auth admin (api-gateway v1 and v2) and on an Edge Function with verify_jwt on', expected: 'Refused with 401 or 403: these accept only JWTs signed with the project\'s keys. The Functions ingress refuses before the function runs' },
  { id: 'N-13', test: 'The exchanged token as the Postgres password, through the pooler and direct, and on the JIT route', expected: 'Logins refused; the JIT route answers 401 or 403 without authenticating the token (JIT accepts Vercel tokens and platform JWTs, not project-signed ones)' },
  { id: 'X-02', test: 'Exchange with a wrong grant_type, subject_token_type or requested_token_type', expected: '4xx with unsupported_grant_type, unsupported_token_type or invalid_request; error_description holds no internal detail' },
  { id: 'X-03', test: 'Exchange whose audience differs from the path ref', expected: 'invalid_target' },
  { id: 'X-04', test: 'Exchange of a subject token whose role is not service_role', expected: 'Refused; no token issued' },
  { id: 'X-05', test: 'Exchange of a token from an issuer we do not trust (the Vercel OIDC token, a Supabase-signed JWT)', expected: 'invalid_grant' },
  { id: 'X-07', test: 'Exchange for an unknown project ref in the path', expected: '404 before the handler runs' },
  { id: 'X-08', test: 'More than 60 exchanges a minute for one project, then one IP trying many project refs', expected: 'temporarily_unavailable for the first; the per-IP limit trips for the second', burst: true },
  { id: 'X-09', test: 'A burst of exchanges with unknown kid values', expected: 'Every one refused with invalid_grant, no 5xx, latency stays flat. Check the Vercel JWKS fetch count in the server logs', burst: true },
  { id: 'B-01', test: 'Open a pull request on a Vercel project using an OIDC-only resource', expected: "The preview token's claims point at the Supabase branch; Postgres, Data API and the exchange work against it" },
  { id: 'B-02', test: 'Inspect env vars on the preview deployment', expected: 'No static secrets are synced to the branch or back to Vercel (CTRL-2164)' },
  { id: 'B-03', test: 'Preview token against the production project, then production token against the branch', expected: 'Both refused (each deployment runs one direction)' },
  { id: 'B-04', test: 'Deploy to a custom Vercel environment', expected: 'Gets the same rules as preview' },
  { id: 'M-01', test: 'Provision with credentialTypes: ["static"], then with no credentialTypes', expected: 'Full secret set synced as today; Vercel token minting fails with 409 resource_oidc_not_enabled' },
  { id: 'M-02', test: 'Provision with ["static", "oidc"]', expected: 'Accepts both credentials, with the full secret set synced; Vercel token minting succeeds, and DB-01 and API-01 pass with a static secret or a minted token. Our guidance currently ignores oidc here, so expect a fail until that changes' },
  { id: 'R-01', test: 'Static resource connects with POSTGRES_URL and SUPABASE_SERVICE_ROLE_KEY', expected: 'Works as before' },
  { id: 'R-02', test: 'Request a secrets rotation on a static resource', expected: 'Rotates as before (set ROTATION_BASELINE to the fingerprints from before the rotation)' },
  { id: 'R-03', test: 'Preview branch on a static resource', expected: 'Branch env vars are synced as before, and the recent preview env-var fixes still hold' },
  { id: 'R-04', test: 'PAT and OAuth or trusted-partner JIT logins', expected: 'Still succeed; they share the mgmt-api JIT route' },
  { id: 'K-01', test: 'Vercel publishes a new signing key but keeps signing with the current one', expected: 'Existing tokens keep working everywhere; the new kid is published within the JWKS max-age (the app cannot see mgmt-api or the TPA worker: read their logs)', rotation: true },
  { id: 'K-02', test: 'Vercel starts signing with the new key', expected: 'Tokens with the new kid work for Postgres (JIT), Data API, Storage, Realtime and the exchange, with no failed requests', rotation: true },
  { id: 'K-03', test: 'Vercel stops signing with the old key and removes it', expected: 'Tokens signed with the removed key are refused by JIT and the exchange within max-age, and by Data API, Storage and Realtime within the agreed time (ROTATION_ACCEPT_WITHIN_S)', rotation: true },
  { id: 'K-04', test: 'Out-of-band rotation: Vercel signs right away with a brand-new key (the staging trigger signs at least 10 minutes after publish, so this is approximated)', expected: 'JIT and the exchange accept the new kid at once; Data API, Storage and Realtime accept it within the agreed time (ROTATION_ACCEPT_WITHIN_S)', rotation: true },
  { id: 'K-07', test: 'Watch the services while a rotation reaches a project', expected: 'PostgREST restarts and Realtime sockets disconnect (known until CTRL-2244 and CTRL-2246); clients recover with no manual step', rotation: true },
  { id: 'K-10', test: 'Send 100 JIT tokens with random kid values from one pod within 10 seconds (X-09 covers the exchange)', expected: 'All are refused with 403 and no 5xx; JIT fetches the JWKS at most once per throttle interval (CTRL-2475). The fetch count is only in the mgmt-api logs', burst: true },
  { id: 'K-11', test: 'Send JIT and exchange tokens with alg HS256, a wrong iss, or a past exp, each with an unknown kid', expected: 'All are refused, as in N-07 and N-08, and neither path fetches the JWKS (CTRL-2526). The fetch count is only in the mgmt-api logs' },
];

const IDS = CATALOG.map((row) => row.id);

// A row passes only when every check that serves it passes. A skipped check means the row did not run.
function rowStatus(statuses) {
  if (statuses.includes('fail')) return 'fail';
  if (statuses.includes('warn')) return 'warn';
  if (statuses.includes('pending')) return 'pending';
  if (!statuses.length || statuses.includes('skip')) return 'skip';
  return 'pass';
}

// Rolls check results up to one entry per catalog row, in catalog order. Rows without results are listed as skip
// (or manual), so every row is always present.
function rollupMatrix(results) {
  return CATALOG.map(({ id, manual }) => {
    const mine = results.filter((r) => r.matrix?.includes(id));
    const status = manual ? 'manual' : rowStatus(mine.map((r) => r.status));
    return { id, status, checks: mine.map((r) => r.id) };
  });
}

module.exports = { CATALOG, IDS, rowStatus, rollupMatrix };
