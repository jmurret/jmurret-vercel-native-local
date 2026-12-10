const { GATEWAY_HEADER, variantHeaders, normalizeGatewayVersion } = require('./gateway-variants');

const PROBE_TIMEOUT_MS = 8000;
const DEFAULT_EDGE_FUNCTION = 'whoami-vercel';
// Not a JWT. Sent as the bearer token of the Edge Function control.
const INVALID_TOKEN = 'not.a.jwt';
const FUNCTION_NAME_RE = /^[A-Za-z0-9_-]{1,64}$/;

// Calls one Supabase service through the project api-gateway (`variant` v1 or v2) with the resource token.
// A null token sends the apikey only. Never returns the token or a 2xx body; it keeps only the parsed shape.
async function callService({ baseUrl, apikey, token, variant, method = 'GET', path, body, fetchImpl = fetch }) {
  const started = Date.now();
  try {
    const res = await fetchImpl(`${baseUrl}${path}`, {
      method,
      headers: {
        apikey,
        ...(token && { Authorization: `Bearer ${token}` }),
        ...(body !== undefined && { 'content-type': 'application/json' }),
        ...variantHeaders(variant),
      },
      ...(body !== undefined && { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    const text = await res.text();
    let parsed = null;
    try {
      parsed = JSON.parse(text);
    } catch {}
    const out = {
      status: res.status,
      gateway_version: normalizeGatewayVersion(res.headers.get(GATEWAY_HEADER)),
      ms: Date.now() - started,
    };
    if (res.status >= 200 && res.status < 300) return { ...out, parsed };
    const message = parsed?.msg ?? parsed?.message ?? parsed?.error_description ?? parsed?.error ?? text;
    return { ...out, error_code: parsed?.code ?? parsed?.error_code ?? null, error: String(message).slice(0, 300) };
  } catch (err) {
    return { status: null, gateway_version: 'unknown', error: err.message, ms: Date.now() - started };
  }
}

const dropBody = ({ parsed, ...rest }) => rest;

// auth.admin.listUsers() is GET /auth/v1/admin/users.
async function authAdminListUsers(args) {
  const r = await callService({ ...args, path: '/auth/v1/admin/users?per_page=1' });
  if (r.error) return r;
  const ok = Array.isArray(r.parsed?.users);
  return { ...dropBody(r), ...(ok ? { user_count: r.parsed.users.length } : { error: 'response has no users array' }) };
}

// storage.listBuckets() is GET /storage/v1/bucket.
async function storageList(args) {
  const r = await callService({ ...args, path: '/storage/v1/bucket' });
  if (r.error) return r;
  const ok = Array.isArray(r.parsed);
  return { ...dropBody(r), ...(ok ? { bucket_count: r.parsed.length } : { error: 'response is not a list of buckets' }) };
}

// An Edge Function with verify_jwt on. The control sends INVALID_TOKEN: the function must reject it. A request with
// no Authorization header is not a valid control, because the gateway turns a valid publishable apikey into a JWT.
async function edgeFunction(args, name) {
  const r = await callService({ ...args, method: 'POST', path: `/functions/v1/${name}`, body: {} });
  return { function: name, ...dropBody(r) };
}

// Runs the service probes for one gateway variant. Storage takes the Vercel resource token. Auth admin and Edge
// Functions with verify_jwt on accept only project-signed JWTs, so they take the exchanged token (null when the
// exchange failed; those probes are then skipped). The Edge Function control sends an invalid token.
async function runServiceProbes({ baseUrl, apikey, resourceToken, exchangedToken, variant, functionName, fetchImpl }) {
  const name = FUNCTION_NAME_RE.test(functionName ?? '') ? functionName : DEFAULT_EDGE_FUNCTION;
  const base = { baseUrl, apikey, variant, fetchImpl };
  const noExchange = { skipped: 'token exchange did not return a token' };
  const [authAdmin, storage, edge, edgeNoToken] = await Promise.all([
    exchangedToken ? authAdminListUsers({ ...base, token: exchangedToken }) : noExchange,
    storageList({ ...base, token: resourceToken }),
    exchangedToken ? edgeFunction({ ...base, token: exchangedToken }, name) : noExchange,
    edgeFunction({ ...base, token: INVALID_TOKEN }, name),
  ]);
  return {
    auth_admin_list_users: authAdmin,
    storage_list: storage,
    edge_function: edge,
    edge_function_no_token: edgeNoToken,
  };
}

module.exports = { DEFAULT_EDGE_FUNCTION, runServiceProbes };
