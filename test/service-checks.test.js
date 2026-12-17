const test = require('node:test');
const assert = require('node:assert/strict');
const { runServiceProbes } = require('../service-probes');
const { REF, oidcData, check } = require('./helpers');

const ctx = { resourceToken: 'not-a-jwt' };
const OK = { status: 200, ms: 5 };
const probes = (overrides = {}) => ({
  auth_admin_list_users: { ...OK, user_count: 1 },
  storage_list: { ...OK, bucket_count: 2 },
  edge_function: { ...OK, function: 'whoami-vercel' },
  edge_function_no_token: { status: 401, error: 'Missing authorization header', function: 'whoami-vercel' },
  ...overrides,
});
const versions = (v) => ({ auth_admin_list_users: v, storage_list: v, edge_function: v, edge_function_no_token: v, database_identity: v });
const data = ({ v1 = probes(), v2 = probes(), db = { current_user: 'service_role' }, claims = { act: { sub: 's' }, environment: 'production' } } = {}) =>
  oidcData({
    server_credential: {
      auth_path: 'vercel_oidc_marketplace',
      resource_token: { claims },
      database_identity: db,
      services: v1,
    },
    gateway_v2: { database_identity: db, services: v2, gateway_versions: versions('v2') },
  });

test('service checks pass on api-gateway v1 and v2', async () => {
  for (const id of ['service_auth_admin_list_users', 'service_edge_function', 'service_edge_function_no_token', 'service_storage_list']) {
    const r = await check(id, { data: data(), ctx });
    assert.deepEqual([id, r.status, r.detail], [id, 'pass', 'v1 pass, v2 pass']);
  }
});

test('a token rejected only by api-gateway v2 is a known-issue warning', async () => {
  const rejected = { status: 401, error: 'invalid JWT' };
  for (const [id, probe] of [
    ['service_auth_admin_list_users', 'auth_admin_list_users'],
    ['service_storage_list', 'storage_list'],
    ['service_edge_function', 'edge_function'],
  ]) {
    const r = await check(id, { data: data({ v2: probes({ [probe]: rejected }) }), ctx });
    assert.deepEqual([id, r.status, r.variants.v1.status, r.variants.v2.status], [id, 'warn', 'pass', 'warn']);
    assert.match(r.variants.v2.detail, /^Known issue: /);
  }
});

test('a missing Edge Function warns with the deploy hint; a network error fails', async () => {
  const missing = { status: 404, error: 'Requested function was not found' };
  const r = await check('service_edge_function', { data: data({ v1: probes({ edge_function: missing }), v2: probes({ edge_function: missing }) }), ctx });
  assert.equal(r.status, 'warn');
  assert.match(r.variants.v1.detail, /supabase functions deploy/);
  const net = await check('service_storage_list', { data: data({ v1: probes({ storage_list: { status: null, error: 'timeout' } }) }), ctx });
  assert.equal(net.variants.v1.status, 'fail');
});

test('the edge function control fails when the function answers a request with an invalid JWT', async () => {
  const open = { status: 200, function: 'whoami-vercel' };
  const r = await check('service_edge_function_no_token', { data: data({ v1: probes({ edge_function_no_token: open }) }), ctx });
  assert.equal(r.status, 'fail');
  assert.match(r.variants.v1.detail, /invalid JWT, so verify_jwt is off/);
});

test('a v2 probe that api-gateway v1 answered is inconclusive', async () => {
  const d = data();
  d.gateway_v2.gateway_versions.storage_list = 'v1';
  const r = await check('service_storage_list', { data: d, ctx });
  assert.deepEqual([r.status, r.variants.v2.status], ['warn', 'warn']);
});

test('service checks skip without probes', async () => {
  const d = oidcData({ server_credential: { auth_path: 'vercel_oidc_marketplace', resource_token: { claims: {} } } });
  const r = await check('service_storage_list', { data: d, ctx });
  assert.equal(r.status, 'skip');
});

test('gateway_accepts_extra_claims: pass when accepted, fail when rejected, warn without the claims', async () => {
  const ok = await check('gateway_accepts_extra_claims', { data: data(), ctx });
  assert.deepEqual([ok.status, ok.detail], ['pass', 'v1 pass, v2 pass']);
  const rejected = await check('gateway_accepts_extra_claims', { data: data({ db: { error_code: 'PGRST301', error: 'bad' } }), ctx });
  assert.equal(rejected.status, 'fail');
  const none = await check('gateway_accepts_extra_claims', { data: data({ claims: { role: 'service_role' } }), ctx });
  assert.equal(none.status, 'warn');
});

test('runServiceProbes sends the token, forwarding header and apikey, and keeps no body', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, ...init });
    const edge = url.includes('/functions/');
    const unauth = !init.headers.Authorization || init.headers.Authorization === 'Bearer not.a.jwt';
    const body = edge ? (unauth ? { message: 'Invalid JWT' } : { sub: 'secret-sub' })
      : url.includes('/auth/') ? { users: [{ email: 'x@y.z' }] } : [{ id: 'b' }];
    return new Response(JSON.stringify(body), {
      status: edge && unauth ? 401 : 200,
      headers: { 'sb-gateway-version': 'v2' },
    });
  };
  const r = await runServiceProbes({ baseUrl: 'https://x.supabase.co', apikey: 'pub', resourceToken: 'tok', exchangedToken: 'xtok', variant: 'v2', fetchImpl });
  // v2: Auth admin (exchanged and resource token), Storage, the Edge Function and its control, and the exchanged-token
  // REST and GraphQL reads. The functions with verify_jwt off and the echo functions run on v1 only.
  assert.equal(calls.length, 7);
  assert.ok(calls.every((c) => c.headers.apikey === 'pub' && c.headers['sb-forward-traffic'] === 'true'));
  const bearers = (path) => calls.filter((c) => c.url.includes(path) && c.headers.Authorization).map((c) => c.headers.Authorization).sort();
  assert.deepEqual(bearers('/auth/v1/admin'), ['Bearer tok', 'Bearer xtok']);
  assert.deepEqual(bearers('/functions/v1'), ['Bearer not.a.jwt', 'Bearer xtok']);
  assert.deepEqual(bearers('/storage/v1'), ['Bearer tok']);
  assert.deepEqual(bearers('/rest/v1/countries'), ['Bearer xtok']);
  assert.deepEqual(bearers('/graphql/v1'), ['Bearer xtok']);
  assert.equal(r.auth_admin_list_users.user_count, 1);
  assert.equal(r.auth_admin_resource_token.user_count, 1);
  assert.equal(r.storage_list.bucket_count, 1);
  assert.equal(r.edge_function_no_token.status, 401);
  assert.equal(r.edge_function.gateway_version, 'v2');
  assert.equal(r.rest_exchanged.row_count, 1);
  assert.match(r.rest_exchanged.rows_sha256, /^[0-9a-f]{64}$/);
  assert.doesNotMatch(JSON.stringify(r), /secret-sub|x@y\.z|tok"/);
  const v1 = await runServiceProbes({ baseUrl: 'https://x.supabase.co', apikey: 'pub', resourceToken: 'tok', exchangedToken: 'xtok', variant: 'v1', fetchImpl });
  assert.ok(v1 && calls.slice(7).every((c) => !('sb-forward-traffic' in c.headers)));
  const v1Bearers = (path) => calls.slice(7).filter((c) => c.url.includes(path)).map((c) => c.headers.Authorization).sort();
  assert.deepEqual(v1Bearers('/functions/v1/verify-supabase'), ['Bearer xtok']);
  assert.deepEqual(v1Bearers('/functions/v1/echo-headers-jwt'), ['Bearer tok', 'Bearer xtok']);
});

test('runServiceProbes skips Auth admin and the Edge Function when the exchange gave no token', async () => {
  const fetchImpl = async () => new Response(JSON.stringify([]), { status: 200 });
  const r = await runServiceProbes({ baseUrl: 'https://x.supabase.co', apikey: 'pub', resourceToken: 'tok', exchangedToken: undefined, variant: 'v1', fetchImpl });
  assert.ok(r.auth_admin_list_users.skipped && r.edge_function.skipped);
  assert.equal(r.storage_list.status, 200);
  assert.equal(r.edge_function_no_token.status, 200);
});

test('a skipped exchange probe skips the service check', async () => {
  const skipped = { skipped: 'token exchange did not return a token' };
  const r = await check('service_auth_admin_list_users', { data: data({ v1: probes({ auth_admin_list_users: skipped }), v2: probes({ auth_admin_list_users: skipped }) }), ctx });
  assert.equal(r.status, 'skip');
});

const xdata = (exchange, claims = { act: { sub: 'owner:t:project:p:environment:production' }, environment: 'production' }) =>
  oidcData({ server_credential: { auth_path: 'vercel_oidc_marketplace', resource_token: { claims: { role: 'service_role', ...claims } } }, token_exchange: exchange });
const GOOD = {
  status: 200, ms: 40, project_ref: REF, token_type: 'Bearer', issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
  expires_in: 900,
  claims: { iss: 'supabase', ref: REF, role: 'service_role', act: { sub: 'owner:t:project:p:environment:production', iss: 'https://oidc.vercel.com/t', aud: REF }, environment: 'production' },
};

test('token_exchange_claims fails when the ref claim is another project', async () => {
  const other = await check('token_exchange_claims', { data: xdata({ ...GOOD, claims: { ...GOOD.claims, ref: 'zzzzzzzzzzzzzzzzzzzz' } }), ctx });
  assert.equal(other.status, 'fail');
  assert.match(other.detail, /ref/);
});

test('token_exchange_ok passes on a well-formed response and fails on a wrong shape', async () => {
  assert.equal((await check('token_exchange_ok', { data: xdata(GOOD), ctx })).status, 'pass');
  const type = await check('token_exchange_ok', { data: xdata({ ...GOOD, token_type: 'mac' }), ctx });
  assert.equal(type.status, 'fail');
  const long = await check('token_exchange_ok', { data: xdata({ ...GOOD, expires_in: 901 }), ctx });
  assert.equal(long.status, 'fail');
  assert.match(long.detail, /expires_in/);
});

test('token_exchange_ok: invalid_grant fails with a hint, a flag-off 404 warns, a network error fails', async () => {
  const grant = await check('token_exchange_ok', { data: xdata({ status: 400, error_code: 'invalid_grant', error: 'bad token' }), ctx });
  assert.equal(grant.status, 'fail');
  assert.match(grant.detail, /project/);
  const off = await check('token_exchange_ok', { data: xdata({ status: 404, error: 'Unsupported grant_type' }), ctx });
  assert.equal(off.status, 'warn');
  assert.match(off.detail, /enableOAuthTokenExchange/);
  const schema = await check('token_exchange_ok', {
    data: xdata({ status: 400, error: 'grant_type: Invalid option: expected one of "authorization_code"|"refresh_token"|"urn:ietf:params:oauth:grant-type:jwt-bearer",: Unrecognized keys: "subject_token", "subject_token_type"' }),
    ctx,
  });
  assert.equal(schema.status, 'warn');
  assert.match(schema.detail, /enableOAuthTokenExchange/);
  assert.equal((await check('token_exchange_ok', { data: xdata({ status: null, error: 'timeout' }), ctx })).status, 'fail');
  assert.equal((await check('token_exchange_ok', { data: xdata({ skipped: 'no resource token' }), ctx })).status, 'skip');
});

test('token_exchange_claims compares the exchanged token with the resource token', async () => {
  const env = { SUPABASE_URL: 'x' };
  assert.equal((await check('token_exchange_claims', { data: xdata(GOOD), ctx, env })).status, 'pass');
  const wrongIss = await check('token_exchange_claims', { data: xdata({ ...GOOD, claims: { ...GOOD.claims, iss: 'https://oidc.vercel.com' } }), ctx });
  assert.equal(wrongIss.status, 'fail');
  assert.match(wrongIss.detail, /iss/);
  const wrongRole = await check('token_exchange_claims', { data: xdata({ ...GOOD, claims: { ...GOOD.claims, role: 'anon' } }), ctx });
  assert.match(wrongRole.detail, /role/);
  const long = await check('token_exchange_claims', { data: xdata({ ...GOOD, expires_in: 3600 }), ctx });
  assert.match(long.detail, /expires_in/);
  assert.equal((await check('token_exchange_claims', { data: xdata({ status: 400, error: 'x' }), ctx })).status, 'skip');
});

test('token_exchange_claims fails when act.iss or act.aud is missing', async () => {
  const act = { sub: 'owner:t:project:p:environment:production' };
  const r = await check('token_exchange_claims', { data: xdata({ ...GOOD, claims: { ...GOOD.claims, act } }), ctx });
  assert.equal(r.status, 'fail');
  assert.match(r.detail, /act\.iss/);
  assert.match(r.detail, /act\.aud/);
});

const crypto = require('node:crypto');
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

function signedJwt(alg, kid = 'k1') {
  const { publicKey, privateKey } = alg === 'ES256'
    ? crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
    : crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const body = `${b64({ alg, kid, typ: 'JWT' })}.${b64({ iss: 'supabase', exp: 2000 })}`;
  const sig = alg === 'ES256'
    ? crypto.sign('sha256', Buffer.from(body), { key: privateKey, dsaEncoding: 'ieee-p1363' })
    : crypto.sign('RSA-SHA256', Buffer.from(body), privateKey);
  const jwks = { keys: [{ ...publicKey.export({ format: 'jwk' }), kid, alg }] };
  return { token: `${body}.${sig.toString('base64url')}`, jwks };
}
const jwksFetch = (jwks, urls = []) => async (url) => {
  urls.push(url);
  return { ok: true, status: 200, json: async () => jwks, headers: { get: () => null } };
};

test('token_exchange_signature verifies ES256 and RS256 tokens against the project JWKS', async () => {
  for (const alg of ['ES256', 'RS256']) {
    // The JWKS cache is per URL, so each algorithm needs its own kid.
    const { token, jwks } = signedJwt(alg, `kid-${alg}`);
    const urls = [];
    const r = await check('token_exchange_signature', { data: xdata(GOOD), ctx: { ...ctx, exchangedToken: token }, fetchImpl: jwksFetch(jwks, urls) });
    assert.equal(r.status, 'pass', alg);
    assert.equal(urls[0], `https://${REF}.supabase.co/auth/v1/.well-known/jwks.json`);
  }
});

test('token_exchange_signature fails on a tampered token and on an unknown kid, warns on HS256', async () => {
  const { token, jwks } = signedJwt('ES256');
  const [h, p, s] = token.split('.');
  const tampered = `${h}.${b64({ iss: 'supabase', exp: 9999 })}.${s}`;
  const bad = await check('token_exchange_signature', { data: xdata(GOOD), ctx: { ...ctx, exchangedToken: tampered }, fetchImpl: jwksFetch(jwks) });
  assert.equal(bad.status, 'fail');
  const other = signedJwt('ES256', 'other-kid');
  const unknown = await check('token_exchange_signature', { data: xdata(GOOD), ctx: { ...ctx, exchangedToken: other.token }, fetchImpl: jwksFetch(jwks) });
  assert.equal(unknown.status, 'fail');
  assert.match(unknown.detail, /kid/);
  const hs = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({})}.x`;
  const legacy = await check('token_exchange_signature', { data: xdata(GOOD), ctx: { ...ctx, exchangedToken: hs } });
  assert.equal(legacy.status, 'warn');
  assert.equal((await check('token_exchange_signature', { data: xdata({ status: 400, error: 'x' }), ctx })).status, 'skip');
});

test('token_exchange_ttl_bound fails when the exchanged token outlives the resource token', async () => {
  const withExp = (exchanged) => xdata({ ...GOOD, claims: { ...GOOD.claims, exp: exchanged } }, { act: { sub: 's' }, environment: 'production', exp: 1000 });
  assert.equal((await check('token_exchange_ttl_bound', { data: withExp(1000), ctx })).status, 'pass');
  assert.equal((await check('token_exchange_ttl_bound', { data: withExp(400), ctx })).status, 'pass');
  const over = await check('token_exchange_ttl_bound', { data: withExp(1500), ctx });
  assert.equal(over.status, 'fail');
  assert.match(over.detail, /500s/);
  assert.equal((await check('token_exchange_ttl_bound', { data: xdata(GOOD), ctx })).status, 'warn');
});

const echoOk = (name, over = {}) => ({ ...OK, function: name, authorization_matches: true, apikey_present: true, sb_api_key_present: false, ...over });
const withProbes = (extra) => data({ v1: probes(extra) });

test('TX-06: the self-verifying function passes on 200, warns when missing, fails when the token is refused', async () => {
  const run = (p) => check('service_edge_function_self_verify', { data: withProbes({ edge_function_self_verify: p }), ctx });
  assert.equal((await run({ ...OK, function: 'verify-vercel' })).status, 'pass');
  assert.equal((await run({ status: 404, error: 'not found' })).status, 'warn');
  const refused = await run({ status: 401, error: 'Invalid JWT' });
  assert.equal(refused.status, 'fail');
  assert.match(refused.detail, /rejected the Vercel resource token/);
  assert.equal((await run({ ...OK, error: 'the function did not verify the token' })).status, 'fail');
  assert.equal((await check('service_edge_function_self_verify', { data: data(), ctx })).status, 'skip');
});

test('TX-07b: the echo shows the exchanged JWT unchanged with verify_jwt off and on', async () => {
  const run = (off, on) => check('service_edge_function_header_echo', {
    data: withProbes({ header_echo: off, header_echo_jwt: on }), ctx,
  });
  assert.equal((await run(echoOk('echo-headers'), echoOk('echo-headers-jwt'))).status, 'pass');
  const changed = await run(echoOk('echo-headers', { authorization_matches: false }), echoOk('echo-headers-jwt'));
  assert.equal(changed.status, 'fail');
  assert.match(changed.detail, /verify_jwt off: Authorization differs/);
  const ingress = await run(echoOk('echo-headers'), { status: 401, echo_header: false, error: 'Invalid JWT', function: 'echo-headers-jwt' });
  assert.equal(ingress.status, 'fail');
  assert.match(ingress.detail, /Functions ingress refused/);
  assert.equal((await run({ status: 404 }, { status: 404 })).status, 'warn');
  const skipped = { skipped: 'Functions go through api-gateway v1 only' };
  assert.equal((await run(skipped, skipped)).status, 'skip');
});

test('the echo probes run on v1 only, and skip on v2', async () => {
  const seen = [];
  const fetchImpl = async (url) => {
    seen.push(new URL(url).pathname);
    return { status: 200, headers: { get: () => null }, text: async () => '{}' };
  };
  const args = { baseUrl: 'https://x.supabase.co', apikey: 'k', resourceToken: 'r', exchangedToken: 'e', fetchImpl };
  const v1 = await runServiceProbes({ ...args, variant: 'v1' });
  const v2 = await runServiceProbes({ ...args, variant: 'v2' });
  assert.ok(seen.includes('/functions/v1/echo-headers'));
  assert.equal(v1.header_echo.function, 'echo-headers');
  assert.match(v2.header_echo.skipped, /v1 only/);
  assert.match(v2.edge_function_self_verify.skipped, /v1 only/);
});

test('TX-07a: a refusal names the gateway and its version, or Auth and its own error code', async () => {
  const run = (over) => check('service_auth_admin_list_users', { data: data({ v1: probes({ auth_admin_list_users: over }), v2: probes() }), ctx });
  const gw = await run({ status: 401, gateway_version: 'v1', error_origin: 'gateway', error: 'Invalid authentication credentials' });
  assert.equal(gw.status, 'fail');
  assert.match(gw.detail, /api-gateway refused it \(sb-gateway-version v1\): Invalid authentication credentials/);
  const auth = await run({ status: 403, gateway_version: 'v1', error_origin: 'auth', error_code: 'not_admin', error: 'User not allowed' });
  assert.match(auth.detail, /Auth refused it \(not_admin\): User not allowed/);
});

// ---- API-05: the Data API with the exchanged token ----
const ROWS_A = 'a'.repeat(64);
const read = (over = {}) => ({ ...OK, row_count: 2, rows_sha256: ROWS_A, ...over });
const api05 = ({ v1 = {}, v2 = {}, vercelRows = ROWS_A } = {}) => {
  const d = data({ v1: probes({ rest_exchanged: read(), graphql_exchanged: read(), ...v1 }), v2: probes({ rest_exchanged: read(), graphql_exchanged: read(), ...v2 }) });
  d.gateway_v2.gateway_versions = { ...d.gateway_v2.gateway_versions, rest_exchanged: 'v2', graphql_exchanged: 'v2' };
  d.api_matrix = { rest_graphql: { rest: { ...OK, row_count: 2, rows_sha256: vercelRows } } };
  return d;
};

test('API-05 passes on v1 and v2 when REST and GraphQL return the Vercel-token rows', async () => {
  const r = await check('api_rest_graphql_exchanged', { data: api05(), ctx });
  assert.deepEqual([r.status, r.detail, r.matrix], ['pass', 'v1 pass, v2 pass', ['API-05']]);
  const noVercel = await check('api_rest_graphql_exchanged', { data: api05({ vercelRows: null }), ctx });
  assert.equal(noVercel.status, 'pass');
  assert.match(noVercel.variants.v1.detail, /only REST and GraphQL were compared/);
});

test('API-05 fails on a refusal or on rows that differ; warns when v2 was not forwarded or there are no rows', async () => {
  const graphqlDiffers = await check('api_rest_graphql_exchanged', { data: api05({ v1: { graphql_exchanged: read({ rows_sha256: 'b'.repeat(64) }) } }), ctx });
  assert.equal(graphqlDiffers.status, 'fail');
  assert.match(graphqlDiffers.variants.v1.detail, /GraphQL rows differ from the REST rows/);
  const notVercel = await check('api_rest_graphql_exchanged', { data: api05({ vercelRows: 'c'.repeat(64) }), ctx });
  assert.match(notVercel.variants.v1.detail, /differ from the rows read with the Vercel token/);
  const refused = await check('api_rest_graphql_exchanged', { data: api05({ v1: { rest_exchanged: { status: 401, error: 'PGRST301: No suitable key' } } }), ctx });
  assert.equal(refused.status, 'fail');
  assert.match(refused.variants.v1.detail, /REST: HTTP 401/);
  const d = api05();
  d.gateway_v2.gateway_versions.graphql_exchanged = 'v1';
  const notForwarded = await check('api_rest_graphql_exchanged', { data: d, ctx });
  assert.deepEqual([notForwarded.status, notForwarded.variants.v2.status], ['warn', 'warn']);
  const empty = await check('api_rest_graphql_exchanged', { data: api05({ v1: { rest_exchanged: read({ row_count: 0 }) } }), ctx });
  assert.equal(empty.variants.v1.status, 'warn');
  const skipped = { skipped: 'token exchange did not return a token' };
  const none = await check('api_rest_graphql_exchanged', { data: api05({ v1: { rest_exchanged: skipped }, v2: { rest_exchanged: skipped } }), ctx });
  assert.equal(none.status, 'skip');
});

// ---- TX-09: verify-supabase verifies the exchanged token itself ----
test('TX-09: verify-supabase passes on 200, warns when missing or on HS256, fails when it refuses the token', async () => {
  const run = (p) => check('service_edge_function_self_verify_exchanged', { data: withProbes({ edge_function_self_verify_exchanged: p }), ctx });
  const ok = await run({ ...OK, function: 'verify-supabase' });
  assert.deepEqual([ok.status, ok.matrix], ['pass', ['TX-09']]);
  assert.equal((await run({ status: 404, error: 'not found' })).status, 'warn');
  const hs = await run({ status: 401, error: 'the token is signed with the legacy HS256 JWT secret, which has no public key' });
  assert.equal(hs.status, 'warn');
  assert.match(hs.detail, /Rotate to asymmetric signing keys/);
  const refused = await run({ status: 401, error: 'ref is not this project' });
  assert.equal(refused.status, 'fail');
  assert.match(refused.detail, /verify-supabase refused the exchanged token: ref is not this project/);
  assert.equal((await run({ ...OK, error: 'the function did not verify the token' })).status, 'fail');
  assert.equal((await run({ skipped: 'token exchange did not return a token' })).status, 'skip');
});

// ---- N-12: the Vercel token where only project-signed JWTs work ----
const REFUSED_AUTH = { status: 401, error: 'invalid JWT', error_origin: 'auth', gateway_version: 'v1' };
const INGRESS_REFUSED = { status: 401, echo_header: false, error: 'Invalid JWT', function: 'echo-headers-jwt' };
const n12 = ({ v1 = {}, v2 = {} } = {}) => data({
  v1: probes({ auth_admin_resource_token: REFUSED_AUTH, edge_function_jwt_resource_token: INGRESS_REFUSED, header_echo_jwt: echoOk('echo-headers-jwt'), ...v1 }),
  v2: probes({ auth_admin_resource_token: { ...REFUSED_AUTH, gateway_version: 'v2' }, ...v2 }),
});
const runN12 = (d) => check('neg_resource_token_project_jwt_only', { data: d, ctx });

test('N-12 passes when Auth admin (v1 and v2) and the verify_jwt on function refuse the Vercel token', async () => {
  const r = await runN12(n12());
  assert.equal(r.status, 'pass', r.detail);
  assert.deepEqual(r.matrix, ['N-12']);
  assert.deepEqual(Object.keys(r.actual), ['Auth admin (v1)', 'Auth admin (v2)', 'Edge Function with verify_jwt on']);
});

test('N-12 fails on any acceptance, including one on api-gateway v2 only', async () => {
  const v2Accepts = await runN12(n12({ v2: { auth_admin_resource_token: { ...OK, gateway_version: 'v2', user_count: 1 } } }));
  assert.equal(v2Accepts.status, 'fail');
  assert.match(v2Accepts.detail, /regression: Auth admin \(v2\) accepted the Vercel resource token/);
  const edgeAccepts = await runN12(n12({ v1: { edge_function_jwt_resource_token: echoOk('echo-headers-jwt') } }));
  assert.equal(edgeAccepts.status, 'fail');
  assert.match(edgeAccepts.detail, /Edge Function with verify_jwt on accepted/);
});

test('N-12 is inconclusive when v2 was not forwarded, a control failed, or the function answered itself', async () => {
  const notForwarded = await runN12(n12({ v2: { auth_admin_resource_token: REFUSED_AUTH } }));
  assert.equal(notForwarded.status, 'warn');
  assert.match(notForwarded.detail, /Auth admin \(v2\): request was not forwarded to api-gateway v2/);
  const noControl = await runN12(n12({ v1: { auth_admin_list_users: { status: 401, error: 'bad' } } }));
  assert.equal(noControl.status, 'warn');
  assert.match(noControl.detail, /Auth admin \(TX-04\) did not accept the exchanged token \(401\), so a refusal proves nothing/);
  const functionRan = await runN12(n12({ v1: { edge_function_jwt_resource_token: { status: 500, echo_header: true, error: 'boom' } } }));
  assert.equal(functionRan.status, 'warn');
  const missing = await runN12(n12({ v1: { edge_function_jwt_resource_token: { status: 404, error: 'not found' } } }));
  assert.match(missing.detail, /echo-headers-jwt is not deployed/);
});

test('N-12 skips without the service probes', async () => {
  const d = oidcData({ server_credential: { auth_path: 'vercel_oidc_marketplace', resource_token: { claims: {} } } });
  assert.equal((await runN12(d)).status, 'skip');
});

test('the auth admin probe tells an Auth error body from a gateway body', async () => {
  const answer = (body) => async () => ({ status: 401, headers: { get: () => 'v1' }, text: async () => JSON.stringify(body) });
  const args = { baseUrl: 'https://x.supabase.co', apikey: 'k', resourceToken: 'r', exchangedToken: 'e', variant: 'v1' };
  const auth = await runServiceProbes({ ...args, fetchImpl: answer({ code: 401, error_code: 'bad_jwt', msg: 'invalid JWT' }) });
  assert.equal(auth.auth_admin_list_users.error_origin, 'auth');
  const gateway = await runServiceProbes({ ...args, fetchImpl: answer({ message: 'Invalid authentication credentials' }) });
  assert.equal(gateway.auth_admin_list_users.error_origin, 'gateway');
});
