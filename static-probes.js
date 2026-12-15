// Probes for the static credential rows of the test matrix (R-01, M-02) and the JIT logins with a PAT or an OAuth
// token (R-04). They never throw and never return a secret: results carry statuses, roles, counts and scrubbed errors.
const { Client } = require('pg');

const PROBE_TIMEOUT_MS = 8000;
const MAX_ERROR_CHARS = 300;

const scrub = (text, secrets) =>
  secrets.filter(Boolean).reduce((out, s) => out.split(s).join('<redacted>'), String(text)).slice(0, MAX_ERROR_CHARS);

// Splits a Postgres URL into pg options. The URL is parsed here so the TLS options are ours (the pooler certificate
// chain is not in the Node trust store) and sslmode in the query string cannot change them.
function parsePostgresUrl(url) {
  const u = new URL(url);
  return {
    host: u.hostname,
    port: Number(u.port) || 5432,
    user: decodeURIComponent(u.username),
    password: decodeURIComponent(u.password),
    database: decodeURIComponent(u.pathname.replace(/^\//, '')) || 'postgres',
  };
}

// R-01: login with POSTGRES_URL. `queries(client)` runs on the connection (read and a rolled-back write).
async function loginStatic(url, { queries, ClientImpl = Client, timeoutMs = PROBE_TIMEOUT_MS } = {}) {
  if (!url) return { skipped: 'POSTGRES_URL is not set' };
  let config;
  try {
    config = parsePostgresUrl(url);
  } catch {
    return { error: 'POSTGRES_URL is not a valid URL' };
  }
  const started = Date.now();
  const client = new ClientImpl({ ...config, ssl: { rejectUnauthorized: false }, connectionTimeoutMillis: timeoutMs });
  client.on?.('error', () => {});
  const secrets = [config.password, url];
  try {
    await client.connect();
    const { rows } = await client.query('select current_user as u');
    const result = { endpoint: `${config.host}:${config.port}`, user: config.user, current_user: rows[0].u, ms: Date.now() - started };
    if (queries) Object.assign(result, await queries(client));
    return result;
  } catch (err) {
    return { endpoint: `${config.host}:${config.port}`, error: scrub(err.message, secrets), code: err.code ?? null, ms: Date.now() - started };
  } finally {
    await client.end().catch(() => {});
  }
}

// R-01: REST read of public.countries with the service role key as apikey and bearer.
async function restStatic(baseUrl, key, { fetchImpl = (...a) => fetch(...a) } = {}) {
  if (!key) return { skipped: 'SUPABASE_SERVICE_ROLE_KEY is not set' };
  if (!baseUrl) return { skipped: 'Supabase URL is not set' };
  const started = Date.now();
  try {
    const res = await fetchImpl(`${baseUrl}/rest/v1/countries?select=*&limit=1`, {
      headers: { apikey: key, authorization: `Bearer ${key}`, prefer: 'count=exact' },
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    const text = await res.text();
    const total = /\/(\d+)$/.exec(res.headers.get('content-range') ?? '')?.[1];
    const result = { status: res.status, ms: Date.now() - started };
    if (res.status >= 200 && res.status < 300) result.row_count = total === undefined ? null : Number(total);
    else result.error = scrub(text, [key]);
    return result;
  } catch (err) {
    return { status: null, error: scrub(err.message, [key]), ms: Date.now() - started };
  }
}

async function runStaticProbes({ env = process.env, baseUrl, queries, fetchImpl, ClientImpl } = {}) {
  const [postgresUrl, rest] = await Promise.all([
    loginStatic(env.POSTGRES_URL, { queries, ClientImpl }),
    restStatic(baseUrl, env.SUPABASE_SERVICE_ROLE_KEY, { fetchImpl }),
  ]);
  return { postgres_url: postgresUrl, rest_service_role: rest };
}

// R-04: the JIT route and a pooler login with a PAT or an OAuth (trusted-partner) access token. Each is skipped
// without its token. requestJit(token) and login(token) come from diagnostics-core.
async function runJitLoginProbes({ pat, oauth, requestJit, login }) {
  const one = async (token, name) => {
    if (!token) return { skipped: `${name} is not set` };
    const secrets = [token];
    const clean = (r) => (r?.error ? { ...r, error: scrub(r.error, secrets) } : r);
    const [api, pooler] = await Promise.all([requestJit(token), login(token)]);
    return { management_api: clean(api), postgres_login: clean(pooler) };
  };
  const [patResult, oauthResult] = await Promise.all([one(pat, 'JIT_PAT'), one(oauth, 'JIT_OAUTH_TOKEN')]);
  return { pat: patResult, oauth: oauthResult };
}

module.exports = { parsePostgresUrl, loginStatic, restStatic, runStaticProbes, runJitLoginProbes };
