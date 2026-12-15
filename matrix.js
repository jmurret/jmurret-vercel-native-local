// The test matrix. The ids are the primary thing the dashboard shows. Each check in checks.js lists the rows it
// serves in `matrix`. `manual` rows are not checks: a person has to do them.
const CATALOG = [
  { id: 'DB-01', test: 'Mint with role: postgres; connect to the pooler on 6543 as postgres.<ref>, token as password, sslmode=require, options=--jit=true', expected: 'Login succeeds; reads and writes run' },
  { id: 'DB-02', test: 'DB-01 on session-mode port 5432', expected: 'Login succeeds' },
  { id: 'DB-03', test: 'Mint with role: supabase_read_only_user and connect as that user', expected: 'Reads succeed; writes fail with a permission error' },
  { id: 'DB-04', test: 'Prisma in transaction mode with &pgbouncer=true', expected: 'Queries succeed' },
  { id: 'DB-05', test: 'Connection pool using password: () => getIntegrationToken(...), left running for 30 minutes', expected: 'Connections opened after the first token expires still log in', soak: true },
  { id: 'API-01', test: 'Data API select over REST and GraphQL, token as bearer, publishable key in apikey', expected: '200, same rows as with service_role' },
  { id: 'API-02', test: 'Storage list, upload and download over REST with the token', expected: 'All succeed' },
  { id: 'API-03', test: 'Storage over the S3 protocol with the token', expected: 'Request succeeds' },
  { id: 'API-04', test: 'Realtime subscription with the token and apikey', expected: 'Channel joins and receives changes' },
  { id: 'TX-01', test: 'POST /v1/projects/{ref}/oauth/token with a service_role Vercel token', expected: '200 with access_token, token_type: Bearer and expires_in of 900 or less' },
  { id: 'TX-02', test: 'Decode the issued JWT', expected: "Carries iss: supabase, ref, role: service_role, act (sub, iss, aud) and environment; verifies with the project's signing key and kid" },
  { id: 'TX-03', test: 'Exchange a subject token with 5 minutes left', expected: 'expires_in is about 300: the issued token never outlives its source', soak: true },
  { id: 'TX-04', test: 'auth.admin.listUsers() with the exchanged token', expected: 'Succeeds' },
  { id: 'TX-05', test: 'Edge Function with verify_jwt on, called with the exchanged token', expected: '200' },
  { id: 'TX-06', test: 'Edge Function with verify_jwt off that verifies the Vercel token itself', expected: 'Succeeds with no exchange' },
  { id: 'TX-07a', test: 'Call Auth admin with the exchanged JWT on a project served by gateway v1, then on one routed to v2', expected: "Both succeed, with sb-gateway-version 1 and then 2; the act and environment claims trip neither gateway. On a refusal, a gateway error carries sb-gateway-version and the gateway's body; an Auth error comes back in Auth's own format" },
  { id: 'TX-07b', test: 'Deploy a test function with verify_jwt off that echoes the Authorization and sb-api-key headers it receives; call it with the exchanged JWT, then turn verify_jwt on and repeat', expected: 'The echo shows Authorization holds the exchanged JWT unchanged, and the call returns 200 with verify_jwt on. A 401 with no function log entry means the Functions ingress refused it. Functions go through v1 only today' },
  { id: 'TX-07c', test: 'After the runs, ask Networking for the v1/v2 dry-run diffs for our test project refs', expected: 'No mismatches on requests that carry a Vercel token or an exchanged JWT', manual: true },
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
