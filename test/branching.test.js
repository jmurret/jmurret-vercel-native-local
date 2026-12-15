const test = require('node:test');
const assert = require('node:assert/strict');
const { runCrossTenant, withSibling } = require('../cross-tenant');
const { listProjectEnvVars } = require('../branching-probes');
const { REF, oidcData, check, fakeRealtime } = require('./helpers');

const PARENT = 'zyxwvutsrqponmlkjihg';
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (payload) => `${b64({ alg: 'RS256', kid: 'k' })}.${b64(payload)}.sig`;
const resourceToken = (over = {}) => jwt({ sub: REF, role: 'service_role', environment: 'preview', ...over });
const ctx = (over) => ({ resourceToken: resourceToken(over) });

const OK_RW = { read: { ok: true, rows: 3 }, write: { ok: true, rows: 1 } };
const okStep = { status: 200, row_count: 2 };
const API_OK = { rest: okStep, graphql: okStep, reference: okStep, matches_reference: { rest: true, graphql: true } };
const EXCHANGE_OK = { status: 200, token_type: 'Bearer', issued_token_type: 'urn:ietf:params:oauth:token-type:access_token', expires_in: 900 };

// Data of a healthy OIDC deployment: Postgres, the Data API and the exchange work.
const healthy = (over = {}) =>
  oidcData({
    jit: { resource_token: {}, postgres_login: { current_user: 'postgres', ...OK_RW } },
    api_matrix: { rest_graphql: API_OK },
    token_exchange: EXCHANGE_OK,
    ...over,
  });
const PREVIEW = { VERCEL_ENV: 'preview', VERCEL_TARGET_ENV: 'preview', BRANCH_PARENT_PROJECT_REF: PARENT };

test('existing OIDC checks stay the same without a declared mode', async () => {
  const r = await check('no_static_secret', { env: { POSTGRES_URL: 'postgres://u:p@h/db' } });
  assert.equal(r.status, 'fail');
  assert.equal((await check('auth_path')).status, 'pass');
});

test('a declared static mode makes the OIDC-only checks skip, and oidc keeps them', async () => {
  const cases = {
    no_static_secret: [{ POSTGRES_URL: 'postgres://u:p@h/db' }, 'static', 'skip'],
    no_static_secret_oidc: [{ POSTGRES_URL: 'postgres://u:p@h/db' }, 'oidc', 'fail'],
    no_static_secret_both: [{ POSTGRES_URL: 'postgres://u:p@h/db' }, 'static,oidc', 'skip'],
    auth_path_static: [{}, 'static', 'skip'],
    auth_path_oidc: [{}, 'oidc', 'pass'],
    mint_static: [{}, 'none', 'skip'],
  };
  const ids = { no_static_secret: 'no_static_secret', no_static_secret_oidc: 'no_static_secret', no_static_secret_both: 'no_static_secret', auth_path_static: 'auth_path', auth_path_oidc: 'auth_path', mint_static: 'mint_ok' };
  for (const [name, [env, types, want]] of Object.entries(cases)) {
    const data = oidcData({ server_credential: { auth_path: 'vercel_oidc_marketplace', resource_token: { status: 409 } } });
    assert.equal((await check(ids[name], { data, env: { ...env, EXPECTED_CREDENTIAL_TYPES: types } })).status, want, name);
  }
});

test('B-01: the token must point at the branch, and Postgres, the Data API and the exchange must work', async () => {
  const run = (over = {}, { c = ctx(), env = PREVIEW, data = healthy() } = {}) =>
    check('branch_claims_point_at_branch', { data, ctx: c, env: { ...env, ...over } });
  assert.equal((await run()).status, 'pass');
  const parent = await run({}, { c: ctx({ sub: PARENT }) });
  assert.equal(parent.status, 'fail');
  assert.match(parent.detail, /not the project in SUPABASE_URL/);
  const onParent = await run({ BRANCH_PARENT_PROJECT_REF: REF });
  assert.equal(onParent.status, 'fail');
  assert.match(onParent.detail, /parent project/);
  assert.equal((await run({ BRANCH_PARENT_PROJECT_REF: undefined })).status, 'warn');
  assert.equal((await run({}, { c: ctx({ environment: 'production' }) })).status, 'warn');
  const brokenDb = await run({}, { data: healthy({ jit: { resource_token: {}, postgres_login: { error: 'password authentication failed' } } }) });
  assert.equal(brokenDb.status, 'fail');
  assert.match(brokenDb.detail, /jit_postgres_login: fail/);
  assert.equal((await run({}, { data: healthy({ token_exchange: { status: 400, error_code: 'invalid_grant', error: 'x' } }) })).status, 'fail');
});

test('B-01 skips outside preview', async () => {
  for (const env of [{ VERCEL_ENV: 'production' }, { VERCEL_ENV: 'preview', VERCEL_TARGET_ENV: 'staging' }, {}]) {
    assert.equal((await check('branch_claims_point_at_branch', { data: healthy(), ctx: ctx(), env })).status, 'skip', JSON.stringify(env));
  }
});

test('B-02: no static secrets in the env, and none for preview in the Vercel project', async () => {
  const run = (env, vercel_env_vars) => check('branch_no_static_secrets', { data: oidcData({ branching: { vercel_env_vars } }), env: { ...PREVIEW, ...env } });
  const clean = { total: 12, static_vars: [] };
  assert.equal((await run({}, clean)).status, 'pass');
  const leaked = await run({ SUPABASE_SERVICE_ROLE_KEY: 'sb_secret_x' }, clean);
  assert.equal(leaked.status, 'fail');
  assert.deepEqual(leaked.actual, ['SUPABASE_SERVICE_ROLE_KEY']);
  assert.equal((await run({ POSTGRES_URL: 'postgres://u:p@h/db' }, clean)).status, 'fail');
  const synced = await run({}, { total: 12, static_vars: [{ key: 'POSTGRES_PASSWORD', target: ['preview'], custom_environment_ids: [] }] });
  assert.equal(synced.status, 'fail');
  assert.match(synced.detail, /POSTGRES_PASSWORD \(preview\)/);
  assert.equal((await run({}, { skipped: 'VERCEL_API_TOKEN is not set' })).status, 'warn');
  assert.equal((await run({}, { error: 'HTTP 403' })).status, 'warn');
  assert.equal((await check('branch_no_static_secrets', { data: oidcData(), env: { VERCEL_ENV: 'production' } })).status, 'skip');
  assert.equal((await run({ POSTGRES_URL: 'postgres://u:p@h/db', EXPECTED_CREDENTIAL_TYPES: 'static' }, clean)).status, 'skip');
  assert.equal((await run({ POSTGRES_URL: 'postgres://u:p@h/db', EXPECTED_CREDENTIAL_TYPES: 'oidc' }, clean)).status, 'fail');
});

test('B-04: a custom environment gets the preview rules; other environments skip', async () => {
  const env = { ...PREVIEW, VERCEL_TARGET_ENV: 'staging' };
  const run = (over = {}, c = ctx({ environment: 'staging' })) => check('custom_environment_rules', { data: healthy({ branching: { vercel_env_vars: { total: 3, static_vars: [] } } }), ctx: c, env: { ...env, ...over } });
  assert.equal((await run()).status, 'pass');
  assert.equal((await run({}, ctx({ environment: 'preview' }))).status, 'pass');
  assert.equal((await run({}, ctx({ environment: 'other' }))).status, 'warn');
  assert.equal((await run({}, ctx({ sub: PARENT, environment: 'staging' }))).status, 'fail');
  assert.equal((await run({ SUPABASE_SECRET_KEY: 'sb_secret_x' })).status, 'fail');
  assert.equal((await run({ VERCEL_TARGET_ENV: 'preview' })).status, 'skip');
});

test('withSibling adds the sibling to the targets once', () => {
  const own = `https://${REF}.supabase.co`;
  const sibling = `${PARENT}=sb_publishable_p`;
  assert.deepEqual(withSibling('', undefined, own), { spec: '', sibling: null });
  assert.deepEqual(withSibling('', sibling, own), { spec: sibling, sibling: { ref: PARENT } });
  const other = 'qwertyuiopasdfghjklz=k';
  assert.equal(withSibling(other, sibling, own).spec, `${other},${sibling}`);
  assert.equal(withSibling(sibling, sibling, own).spec, sibling);
  assert.match(withSibling('', `${REF}=k`, own).sibling.error, /Same tenant/);
  assert.match(withSibling('', 'nokey', own).sibling.error, /Entry must be/);
  assert.match(withSibling('', `${PARENT}=k,${PARENT}=k`, own).sibling.error, /single entry/);
});

// B-03 runs the cross-tenant probes with the sibling as the only target that counts.
async function siblingData({ respond, exchange }) {
  const fetchImpl = async (url, init) => {
    const { hostname, pathname } = new URL(url);
    const v2 = Boolean(init?.headers?.['sb-forward-traffic']);
    const r = pathname === '/auth/v1/health' ? { status: 200 } : respond(hostname.split('.')[0]);
    return new Response('{}', { status: r.status, headers: { 'sb-gateway-version': v2 ? '2.0' : '1' } });
  };
  const own = `https://${REF}.supabase.co`;
  const ct = await runCrossTenant({
    spec: `${PARENT}=sb_publishable_p`, ownUrl: own, ownKey: 'sb_publishable_own', token: 'h.p.s',
    exchange, fetchImpl, createClientImpl: fakeRealtime().createClientImpl,
  });
  return oidcData({ cross_tenant: ct, branch_sibling: { ref: PARENT } });
}
const refuse = (ref) => (ref === REF ? { status: 200 } : { status: 401 });
const exchangeStub = (accept) => async (ref) =>
  ref === REF ? { status: 200, has_access_token: true } : accept ? { status: 200, has_access_token: true } : { status: 400, error_code: 'invalid_target' };

test('B-03: the sibling refuses the token on every service and the exchange', async () => {
  const good = await check('branch_sibling_refused', { data: await siblingData({ respond: refuse, exchange: exchangeStub(false) }), env: PREVIEW });
  assert.equal(good.status, 'pass', good.detail);
  assert.equal(good.actual.direction, 'branch token → production');
  const prod = await check('branch_sibling_refused', { data: await siblingData({ respond: refuse, exchange: exchangeStub(false) }), env: { VERCEL_ENV: 'production' } });
  assert.equal(prod.actual.direction, 'production token → branch');
  const accepted = await check('branch_sibling_refused', {
    data: await siblingData({ respond: (ref) => ({ status: 200 }), exchange: exchangeStub(false) }), env: PREVIEW,
  });
  assert.equal(accepted.status, 'fail');
  const exchanged = await check('branch_sibling_refused', { data: await siblingData({ respond: refuse, exchange: exchangeStub(true) }), env: PREVIEW });
  assert.equal(exchanged.status, 'fail');
});

test('B-03 skips without a sibling or probes, and fails on a bad entry', async () => {
  assert.equal((await check('branch_sibling_refused', { data: oidcData(), env: PREVIEW })).status, 'skip');
  assert.equal((await check('branch_sibling_refused', { data: oidcData({ branch_sibling: { ref: PARENT } }), env: PREVIEW })).status, 'skip');
  const bad = await check('branch_sibling_refused', { data: oidcData({ branch_sibling: { error: 'Same tenant' } }), env: PREVIEW });
  assert.equal(bad.status, 'fail');
});

const STATIC_ENV = Object.fromEntries(['SUPABASE_SERVICE_ROLE_KEY', 'SUPABASE_JWT_SECRET', 'POSTGRES_URL', 'POSTGRES_PRISMA_URL', 'POSTGRES_URL_NON_POOLING', 'POSTGRES_PASSWORD'].map((n) => [n, `value-of-${n}`]));
const MINT_409 = { resource_id: 'store_1', status: 409, response_body: JSON.stringify({ error: { code: 'resource_oidc_not_enabled' } }) };
const modeData = (resource_token, over = {}) =>
  oidcData({ server_credential: { auth_path: 'vercel_oidc_marketplace', resource_token }, ...over });

test('M-01: static secrets synced and the mint refused with 409 resource_oidc_not_enabled', async () => {
  const run = (types, env = STATIC_ENV, token = MINT_409, c = {}) =>
    check('credential_mode_static', { data: modeData(token), env: { ...env, ...(types && { EXPECTED_CREDENTIAL_TYPES: types }) }, ctx: c });
  for (const types of ['static', 'none']) assert.equal((await run(types)).status, 'pass', types);
  assert.equal((await run()).status, 'skip');
  assert.equal((await run('static,oidc')).status, 'skip');
  assert.equal((await run('bogus')).status, 'fail');
  const missing = await run('static', { ...STATIC_ENV, POSTGRES_PASSWORD: undefined });
  assert.equal(missing.status, 'fail');
  assert.match(missing.detail, /POSTGRES_PASSWORD/);
  const wrong = await run('static', STATIC_ENV, { ...MINT_409, status: 403, response_body: '{}' });
  assert.equal(wrong.status, 'fail');
  assert.match(wrong.detail, /not 409/);
  const minted = await run('static', STATIC_ENV, {}, ctx());
  assert.equal(minted.status, 'fail');
  assert.match(minted.detail, /minted a token/);
});

test('M-02: static secrets, a minted token, and both credentials working', async () => {
  const staticOk = { postgres_url: { current_user: 'postgres', ...OK_RW }, rest_service_role: { status: 200, row_count: 2 } };
  const run = (over = {}, { env = STATIC_ENV, c = ctx(), probes = staticOk } = {}) =>
    check('credential_mode_static_and_oidc', { data: healthy({ static_credentials: probes, ...over }), env: { ...env, EXPECTED_CREDENTIAL_TYPES: 'static,oidc' }, ctx: c });
  assert.equal((await run()).status, 'pass');
  const noMint = await run({ server_credential: { auth_path: 'vercel_oidc_marketplace', resource_token: MINT_409 } }, { c: {} });
  assert.equal(noMint.status, 'fail');
  assert.match(noMint.detail, /mint: fail/);
  const staticDown = await run({}, { probes: { ...staticOk, postgres_url: { error: 'password authentication failed' } } });
  assert.equal(staticDown.status, 'fail');
  assert.match(staticDown.detail, /static_postgres_url_login: fail/);
  assert.equal((await run({}, { env: { ...STATIC_ENV, SUPABASE_JWT_SECRET: undefined } })).status, 'fail');
  const minted = await run({ jit: { resource_token: {}, postgres_login: { error: 'x' } } });
  assert.match(minted.detail, /jit_postgres_login: fail/);
  const other = await check('credential_mode_static_and_oidc', { data: healthy(), env: { EXPECTED_CREDENTIAL_TYPES: 'oidc' } });
  assert.equal(other.status, 'skip');
});

test('R-01: static Postgres URL and service role key work', async () => {
  const pg = (r) => check('static_postgres_url_login', { data: oidcData({ static_credentials: { postgres_url: r } }) });
  assert.equal((await pg({ current_user: 'postgres', ...OK_RW })).status, 'pass');
  assert.equal((await pg({ error: 'password authentication failed', code: '28P01' })).status, 'fail');
  assert.equal((await pg({ current_user: 'anon', ...OK_RW })).status, 'fail');
  assert.equal((await pg({ current_user: 'postgres', read: OK_RW.read, write: { ok: false, code: '42501' } })).status, 'fail');
  assert.equal((await pg({ skipped: 'POSTGRES_URL is not set' })).status, 'skip');
  const rest = (r) => check('static_service_role_rest', { data: oidcData({ static_credentials: { rest_service_role: r } }) });
  assert.equal((await rest({ status: 200, row_count: 2 })).status, 'pass');
  assert.equal((await rest({ status: 200, row_count: 0 })).status, 'warn');
  assert.equal((await rest({ status: 401, error: 'Invalid API key' })).status, 'fail');
  assert.equal((await rest({ skipped: 'no key' })).status, 'skip');
  const oidcOnly = await check('static_postgres_url_login', { data: oidcData({ static_credentials: { postgres_url: { skipped: 'x' } } }), env: { EXPECTED_CREDENTIAL_TYPES: 'oidc' } });
  assert.equal(oidcOnly.status, 'skip');
  assert.equal((await check('static_postgres_url_login', { data: oidcData() })).status, 'skip');
});

test('R-02: every baseline secret changed, and the new credentials work', async () => {
  const probes = { postgres_url: { current_user: 'postgres', ...OK_RW }, rest_service_role: { status: 200, row_count: 2 } };
  const { secretFingerprints } = require('../credential-mode');
  const before = secretFingerprints(STATIC_ENV);
  const after = { ...STATIC_ENV, SUPABASE_SERVICE_ROLE_KEY: 'rotated-key', POSTGRES_PASSWORD: 'rotated-pw', POSTGRES_URL: 'rotated-url', SUPABASE_JWT_SECRET: 'rotated-jwt' };
  const run = (env, baseline = JSON.stringify(before), p = probes) => check('static_rotation_changed', { data: oidcData({ static_credentials: p }), env: { ...env, ...(baseline && { ROTATION_BASELINE: baseline }) } });
  assert.equal((await run(after)).status, 'pass');
  const partial = await run({ ...after, POSTGRES_PASSWORD: STATIC_ENV.POSTGRES_PASSWORD });
  assert.equal(partial.status, 'fail');
  assert.match(partial.detail, /POSTGRES_PASSWORD/);
  assert.equal((await run(STATIC_ENV)).status, 'fail');
  assert.equal((await run(after, null)).status, 'skip');
  assert.equal((await run(after, '{bad')).status, 'fail');
  assert.equal((await run(after, JSON.stringify(before), { ...probes, rest_service_role: { status: 401 } })).status, 'fail');
});

test('R-03: the env vars of a static preview branch name one project, not the parent', async () => {
  const urlFor = (ref) => `postgres://postgres.${ref}:pw@h.pooler.supabase.com:6543/postgres`;
  const env = (ref) => ({ ...PREVIEW, SUPABASE_URL: `https://${ref}.supabase.co`, POSTGRES_URL: urlFor(ref), POSTGRES_USER: `postgres.${ref}` });
  const run = (e) => check('static_branch_env_consistent', { data: oidcData(), env: e });
  assert.equal((await run(env(REF))).status, 'pass');
  const mixed = await run({ ...env(REF), POSTGRES_URL: urlFor(PARENT) });
  assert.equal(mixed.status, 'fail');
  assert.match(mixed.detail, /different projects/);
  const parent = await run(env(PARENT));
  assert.equal(parent.status, 'fail');
  assert.match(parent.detail, /parent project/);
  assert.equal((await run({ ...env(REF), BRANCH_PARENT_PROJECT_REF: undefined })).status, 'pass');
  assert.equal((await run({ VERCEL_ENV: 'production', POSTGRES_URL: urlFor(REF) })).status, 'skip');
  assert.equal((await run({ VERCEL_ENV: 'preview', SUPABASE_URL: `https://${REF}.supabase.co` })).status, 'skip');
  assert.equal((await run({ ...env(REF), EXPECTED_CREDENTIAL_TYPES: 'oidc' })).status, 'skip');
});

test('R-04: the JIT route and pooler login work with a PAT and an OAuth token', async () => {
  const good = { management_api: { status: 200 }, postgres_login: { current_user: 'postgres' } };
  const run = (id, jit_logins) => check(id, { data: oidcData({ jit_logins }) });
  const cases = { pat: 'jit_login_pat', oauth: 'jit_login_oauth' };
  for (const [key, id] of Object.entries(cases)) {
    assert.equal((await run(id, { [key]: good })).status, 'pass', id);
    assert.equal((await run(id, { [key]: { ...good, management_api: { status: 403, error: 'forbidden' } } })).status, 'fail');
    assert.equal((await run(id, { [key]: { ...good, postgres_login: { error: 'password authentication failed' } } })).status, 'fail');
    assert.equal((await run(id, { [key]: { skipped: 'x is not set' } })).status, 'skip');
    assert.equal((await run(id, undefined)).status, 'skip');
  }
});

test('listProjectEnvVars reads names and targets only, and hides the token', async () => {
  const TOKEN = 'vercel-token-secret';
  const env = { VERCEL_API_TOKEN: TOKEN, VERCEL_PROJECT_ID: 'prj_1', VERCEL_TEAM_ID: 'team_1' };
  const answer = (status, body) => async (url, init) => {
    answer.url = url;
    assert.equal(init.headers.authorization, `Bearer ${TOKEN}`);
    return { status, text: async () => body };
  };
  const body = JSON.stringify({ envs: [
    { key: 'POSTGRES_URL', target: ['production'], value: 'x' },
    { key: 'SUPABASE_SERVICE_ROLE_KEY', target: ['preview', 'development'], value: 'y' },
    { key: 'POSTGRES_PASSWORD', target: [], customEnvironmentIds: ['env_1'] },
    { key: 'OTHER', target: ['preview'] },
  ] });
  const r = await listProjectEnvVars({ env, fetchImpl: answer(200, body) });
  assert.match(answer.url, /projects\/prj_1\/env\?teamId=team_1/);
  assert.deepEqual(r.static_vars.map((v) => v.key), ['SUPABASE_SERVICE_ROLE_KEY', 'POSTGRES_PASSWORD']);
  assert.equal(r.total, 4);
  assert.ok(!JSON.stringify(r).includes('"value"'));
  const denied = await listProjectEnvVars({ env, fetchImpl: answer(403, `no access for ${TOKEN}`) });
  assert.match(denied.error, /HTTP 403/);
  assert.ok(!JSON.stringify(denied).includes(TOKEN));
  assert.match((await listProjectEnvVars({ env: {} })).skipped, /VERCEL_API_TOKEN/);
});
