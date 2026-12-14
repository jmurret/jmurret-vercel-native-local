const crypto = require('node:crypto');
const { GATEWAY_HEADER, variantHeaders, normalizeGatewayVersion } = require('./gateway-variants');

const PROBE_TIMEOUT_MS = 8000;
const DEFAULT_EDGE_FUNCTION = 'whoami-vercel';
// Not a JWT. Sent as the bearer token of the Edge Function control.
const INVALID_TOKEN = 'not.a.jwt';
const ECHO_HEADER = 'x-echo-function';
const VERIFY_FUNCTION = 'verify-vercel';
const ECHO_FUNCTION = 'echo-headers';
const ECHO_JWT_FUNCTION = 'echo-headers-jwt';
const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');
const FUNCTION_NAME_RE = /^[A-Za-z0-9_-]{1,64}$/;

// Calls one Supabase service through the project api-gateway (`variant` v1 or v2) with the resource token.
// A null token sends the apikey only. Never returns the token or a 2xx body; it keeps only the parsed shape.
// `body` is sent as JSON. `rawBody` is sent as is, with `contentType`. `headers` are added to the request.
async function callService({ baseUrl, apikey, token, variant, method = 'GET', path, body, rawBody, contentType, headers, fetchImpl = fetch }) {
  const started = Date.now();
  try {
    const res = await fetchImpl(`${baseUrl}${path}`, {
      method,
      headers: {
        apikey,
        ...(token && { Authorization: `Bearer ${token}` }),
        ...(rawBody !== undefined ? { 'content-type': contentType } : body !== undefined && { 'content-type': 'application/json' }),
        ...headers,
        ...variantHeaders(variant),
      },
      ...(rawBody !== undefined ? { body: rawBody } : body !== undefined && { body: JSON.stringify(body) }),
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
      request_id: res.headers.get('sb-request-id') ?? res.headers.get('x-request-id') ?? null,
      // Set by the echo functions: a 401 without it came from the Functions ingress, not from the function.
      echo_header: res.headers.get(ECHO_HEADER) === '1',
      ms: Date.now() - started,
    };
    if (res.status >= 200 && res.status < 300) return { ...out, parsed, text };
    const message = parsed?.msg ?? parsed?.message ?? parsed?.error_description ?? parsed?.error ?? text;
    // Auth answers {code, error_code, msg}. Anything else is the gateway's own body.
    const authFormat = typeof parsed?.error_code === 'string' && 'msg' in parsed;
    return { ...out, error_code: parsed?.code ?? parsed?.error_code ?? null, auth_format: authFormat, error: String(message).slice(0, 300) };
  } catch (err) {
    return { status: null, gateway_version: 'unknown', error: err.message, ms: Date.now() - started };
  }
}

const dropBody = ({ parsed, text, ...rest }) => rest;

// auth.admin.listUsers() is GET /auth/v1/admin/users.
async function authAdminListUsers(args) {
  const r = await callService({ ...args, path: '/auth/v1/admin/users?per_page=1' });
  if (r.error) return { ...r, error_origin: r.status !== null && r.auth_format ? 'auth' : 'gateway' };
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

// TX-06: a function with verify_jwt off verifies the Vercel resource token itself. No exchange.
async function edgeSelfVerify(args) {
  const r = await callService({ ...args, method: 'POST', path: `/functions/v1/${VERIFY_FUNCTION}`, body: {} });
  if (r.error) return { function: VERIFY_FUNCTION, ...r };
  return { function: VERIFY_FUNCTION, ...dropBody(r), ...(r.parsed?.verified === true ? {} : { error: 'the function did not verify the token' }) };
}

// TX-07b: a function that echoes SHA-256 hashes of the headers it received. The result says whether the
// Authorization header holds the exchanged token unchanged. Never returns the token or a hash.
async function headerEcho(args, name, exchangedToken) {
  const r = await callService({ ...args, token: exchangedToken, method: 'POST', path: `/functions/v1/${name}`, body: {} });
  if (r.error) return { function: name, ...r };
  const echoed = r.parsed ?? {};
  return {
    function: name,
    ...dropBody(r),
    authorization_matches: echoed.authorization_sha256 === sha256(exchangedToken),
    apikey_present: Boolean(args.apikey) && echoed.apikey_sha256 === sha256(args.apikey),
    sb_api_key_present: echoed.sb_api_key_present === true,
  };
}

// Runs the service probes for one gateway variant. Storage takes the Vercel resource token. Auth admin and Edge
// Functions with verify_jwt on accept only project-signed JWTs, so they take the exchanged token (null when the
// exchange failed; those probes are then skipped). The Edge Function control sends an invalid token.
async function runServiceProbes({ baseUrl, apikey, resourceToken, exchangedToken, variant, functionName, fetchImpl }) {
  const name = FUNCTION_NAME_RE.test(functionName ?? '') ? functionName : DEFAULT_EDGE_FUNCTION;
  const base = { baseUrl, apikey, variant, fetchImpl };
  const noExchange = { skipped: 'token exchange did not return a token' };
  // Functions go through api-gateway v1 only today, so these run on v1 only.
  const v1Only = { skipped: 'Functions go through api-gateway v1 only' };
  const onV1 = variant === 'v2' ? () => v1Only : (probe) => probe();
  const [authAdmin, storage, edge, edgeNoToken, selfVerify, echo, echoJwt] = await Promise.all([
    exchangedToken ? authAdminListUsers({ ...base, token: exchangedToken }) : noExchange,
    storageList({ ...base, token: resourceToken }),
    exchangedToken ? edgeFunction({ ...base, token: exchangedToken }, name) : noExchange,
    edgeFunction({ ...base, token: INVALID_TOKEN }, name),
    onV1(() => (resourceToken ? edgeSelfVerify({ ...base, token: resourceToken }) : { skipped: 'no resource token' })),
    onV1(() => (exchangedToken ? headerEcho(base, ECHO_FUNCTION, exchangedToken) : noExchange)),
    onV1(() => (exchangedToken ? headerEcho(base, ECHO_JWT_FUNCTION, exchangedToken) : noExchange)),
  ]);
  return {
    auth_admin_list_users: authAdmin,
    storage_list: storage,
    edge_function: edge,
    edge_function_no_token: edgeNoToken,
    edge_function_self_verify: selfVerify,
    header_echo: echo,
    header_echo_jwt: echoJwt,
  };
}

module.exports = { callService, dropBody, DEFAULT_EDGE_FUNCTION, VERIFY_FUNCTION, ECHO_FUNCTION, ECHO_JWT_FUNCTION, sha256, runServiceProbes };
