const crypto = require('node:crypto');
const { GATEWAY_HEADER, variantHeaders, normalizeGatewayVersion } = require('./gateway-variants');
const { REST_PATH, GRAPHQL_QUERY, restRows, graphqlRows, rowsDigest, graphqlError } = require('./data-api');

const PROBE_TIMEOUT_MS = 8000;
const DEFAULT_EDGE_FUNCTION = 'whoami-vercel';
// Not a JWT. Sent as the bearer token of the Edge Function control.
const INVALID_TOKEN = 'not.a.jwt';
const ECHO_HEADER = 'x-echo-function';
const VERIFY_FUNCTION = 'verify-vercel';
// TX-09: verify_jwt off; verifies the exchanged token against the project's JWKS itself.
const VERIFY_EXCHANGED_FUNCTION = 'verify-supabase';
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

// A function with verify_jwt off that verifies the bearer token itself and answers { verified: true }: verify-vercel
// for the Vercel resource token (TX-06), verify-supabase for the exchanged token (TX-09). No exchange happens here.
async function edgeSelfVerify(args, name = VERIFY_FUNCTION) {
  const r = await callService({ ...args, method: 'POST', path: `/functions/v1/${name}`, body: {} });
  if (r.error) return { function: name, ...r };
  return { function: name, ...dropBody(r), ...(r.parsed?.verified === true ? {} : { error: 'the function did not verify the token' }) };
}

// TX-07b: a function that echoes SHA-256 hashes of the headers it received. The result says whether the
// Authorization header holds `token` unchanged. Never returns the token or a hash. N-12 sends the resource token to
// the verify_jwt on copy, where the Functions ingress should refuse it before the function runs.
async function headerEcho(args, name, token) {
  const r = await callService({ ...args, token, method: 'POST', path: `/functions/v1/${name}`, body: {} });
  if (r.error) return { function: name, ...r };
  const echoed = r.parsed ?? {};
  return {
    function: name,
    ...dropBody(r),
    authorization_matches: echoed.authorization_sha256 === sha256(token),
    apikey_present: Boolean(args.apikey) && echoed.apikey_sha256 === sha256(args.apikey),
    sb_api_key_present: echoed.sb_api_key_present === true,
  };
}

// API-05: public.countries over REST or GraphQL. Keeps a row count and a digest of the rows, not the rows.
async function dataApiRead(args, kind) {
  const r = kind === 'graphql'
    ? await callService({ ...args, method: 'POST', path: '/graphql/v1', body: { query: GRAPHQL_QUERY } })
    : await callService({ ...args, path: REST_PATH });
  if (r.error) return r;
  const gqlError = kind === 'graphql' ? graphqlError(r) : null;
  if (gqlError) return { ...dropBody(r), error: gqlError };
  const rows = kind === 'graphql' ? graphqlRows(r.parsed) : restRows(r.parsed);
  return { ...dropBody(r), ...(rows ? { row_count: rows.length, rows_sha256: rowsDigest(rows) } : { error: 'the response has no rows' }) };
}

// Runs the service probes for one gateway variant. Storage takes the Vercel resource token. Auth admin and Edge
// Functions with verify_jwt on accept only project-signed JWTs, so they take the exchanged token (null when the
// exchange failed; those probes are then skipped). The Edge Function control sends an invalid token.
// The Data API reads (API-05) and verify-supabase (TX-09) also take the exchanged token. N-12 sends the resource
// token to Auth admin and to echo-headers-jwt, which must refuse it.
async function runServiceProbes({ baseUrl, apikey, resourceToken, exchangedToken, variant, functionName, fetchImpl }) {
  const name = FUNCTION_NAME_RE.test(functionName ?? '') ? functionName : DEFAULT_EDGE_FUNCTION;
  const base = { baseUrl, apikey, variant, fetchImpl };
  const noExchange = { skipped: 'token exchange did not return a token' };
  const noResource = { skipped: 'no resource token' };
  const withExchanged = (probe) => (exchangedToken ? probe({ ...base, token: exchangedToken }) : noExchange);
  // Functions go through api-gateway v1 only today, so these run on v1 only.
  const v1Only = { skipped: 'Functions go through api-gateway v1 only' };
  const onV1 = variant === 'v2' ? () => v1Only : (probe) => probe();
  const [authAdmin, storage, edge, edgeNoToken, selfVerify, echo, echoJwt, restExchanged, graphqlExchanged, selfVerifyExchanged, authAdminResource, echoJwtResource] = await Promise.all([
    withExchanged(authAdminListUsers),
    storageList({ ...base, token: resourceToken }),
    withExchanged((args) => edgeFunction(args, name)),
    edgeFunction({ ...base, token: INVALID_TOKEN }, name),
    onV1(() => (resourceToken ? edgeSelfVerify({ ...base, token: resourceToken }) : noResource)),
    onV1(() => (exchangedToken ? headerEcho(base, ECHO_FUNCTION, exchangedToken) : noExchange)),
    onV1(() => (exchangedToken ? headerEcho(base, ECHO_JWT_FUNCTION, exchangedToken) : noExchange)),
    withExchanged((args) => dataApiRead(args, 'rest')),
    withExchanged((args) => dataApiRead(args, 'graphql')),
    onV1(() => withExchanged((args) => edgeSelfVerify(args, VERIFY_EXCHANGED_FUNCTION))),
    resourceToken ? authAdminListUsers({ ...base, token: resourceToken }) : noResource,
    onV1(() => (resourceToken ? headerEcho(base, ECHO_JWT_FUNCTION, resourceToken) : noResource)),
  ]);
  return {
    auth_admin_list_users: authAdmin,
    storage_list: storage,
    edge_function: edge,
    edge_function_no_token: edgeNoToken,
    edge_function_self_verify: selfVerify,
    header_echo: echo,
    header_echo_jwt: echoJwt,
    rest_exchanged: restExchanged,
    graphql_exchanged: graphqlExchanged,
    edge_function_self_verify_exchanged: selfVerifyExchanged,
    auth_admin_resource_token: authAdminResource,
    edge_function_jwt_resource_token: echoJwtResource,
  };
}

module.exports = {
  callService, dropBody, DEFAULT_EDGE_FUNCTION, VERIFY_FUNCTION, VERIFY_EXCHANGED_FUNCTION, ECHO_FUNCTION, ECHO_JWT_FUNCTION, sha256, runServiceProbes,
};
