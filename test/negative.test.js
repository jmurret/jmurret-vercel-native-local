const test = require('node:test');
const assert = require('node:assert/strict');
const { runNegativeProbes } = require('../negative-probes');
const { oidcData, check, REF } = require('./helpers');

const jwt = (payload) => `${Buffer.from('{"alg":"RS256","kid":"k"}').toString('base64url')}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.sig`;
const RES = jwt({ role: 'service_role', sub: REF });
const JIT = jwt({ role: 'postgres', sub: REF });
const RO = jwt({ role: 'supabase_read_only_user', sub: REF });
const OIDC = jwt({ iss: 'https://oidc.vercel.com' });
const EXCH = jwt({ iss: 'supabase', role: 'service_role' });
const CTX = { resourceToken: RES };
const AUTH_FAILED = { error: 'password authentication failed for user "postgres"', code: '28P01' };

const ex = (status, error_code, extra = {}) => ({ status, error_code, error_description: null, description_length: 0, has_access_token: false, ms: 5, ...extra });
const http = (status, extra = {}) => ({ status, gateway_version: 'v1', ms: 5, ...extra });

function good() {
  return {
    pooler: { default_role: AUTH_FAILED, read_only_as_postgres: AUTH_FAILED, tampered: AUTH_FAILED },
    tampered: { storage: http(401), realtime: http(401), exchange: ex(400, 'invalid_grant') },
    postgres_role_apis: { rest: http(401), storage: http(400), realtime: { status: 'CHANNEL_ERROR', error: 'Unauthorized', ms: 5 } },
    mgmt_outside_jit: { resource: http(403), exchanged: http(403) },
    exchange: {
      bad_grant_type: ex(400, 'unsupported_grant_type'),
      bad_subject_token_type: ex(400, 'unsupported_token_type'),
      bad_requested_token_type: ex(400, 'invalid_request'),
      audience_mismatch: ex(400, 'invalid_target'),
      subject_jit: ex(400, 'invalid_grant'),
      subject_read_only: ex(400, 'invalid_grant'),
      subject_oidc: ex(400, 'invalid_grant'),
      subject_exchanged: ex(400, 'invalid_grant'),
      unknown_ref: ex(404, null),
    },
  };
}

const data = (negative = good(), extra = {}) =>
  oidcData({
    negative,
    token_exchange: { status: 200 },
    jit: { postgres_login: { current_user: 'postgres' } },
    db_read_only: { login: { current_user: 'supabase_read_only_user' } },
    ...extra,
  });
const run = (id, negative, extra) => check(id, { data: data(negative, extra), ctx: CTX });
const patch = (path, value) => {
  const n = good();
  const keys = path.split('.');
  const last = keys.pop();
  keys.reduce((o, k) => o[k], n)[last] = value;
  return n;
};

const IDS = {
  neg_pooler_default_role: 'N-01', neg_pooler_read_only_as_postgres: 'N-03', neg_tampered_refused: 'N-08',
  neg_postgres_role_on_apis: 'N-09', neg_mgmt_api_outside_jit: 'N-10', exchange_bad_params: 'X-02',
  exchange_audience_mismatch: 'X-03', exchange_non_service_role_subject: 'X-04', exchange_untrusted_issuer: 'X-05',
  exchange_unknown_ref: 'X-07',
};

for (const [id, row] of Object.entries(IDS)) {
  test(`${row} ${id} passes when every request is refused and serves its row`, async () => {
    const r = await run(id);
    assert.equal(r.status, 'pass', r.detail);
    assert.deepEqual(r.matrix, [row]);
  });
  test(`${row} ${id} skips without the negative probes`, async () => {
    const r = await check(id, { data: oidcData(), ctx: CTX });
    assert.equal(r.status, 'skip');
  });
}

test('N-01 a login that succeeds with the default-role token fails; other errors are inconclusive', async () => {
  const ok = await run('neg_pooler_default_role', patch('pooler.default_role', { current_user: 'postgres' }));
  assert.equal(ok.status, 'fail');
  assert.match(ok.detail, /regression/);
  const timeout = await run('neg_pooler_default_role', patch('pooler.default_role', { error: 'timeout expired' }));
  assert.equal(timeout.status, 'warn');
});

test('N-01 a refusal proves nothing when the control login did not run as postgres', async () => {
  const r = await run('neg_pooler_default_role', undefined, { jit: { postgres_login: { error: AUTH_FAILED.error, code: '28P01' } } });
  assert.equal(r.status, 'warn');
  assert.match(r.detail, /proves nothing/);
});

test('N-03 needs the read-only control login', async () => {
  const r = await run('neg_pooler_read_only_as_postgres', undefined, { db_read_only: { login: { error: 'x' } } });
  assert.equal(r.status, 'warn');
});

test('N-08 fails when any surface accepts a tampered token', async () => {
  for (const path of ['tampered.storage', 'tampered.realtime']) {
    assert.equal((await run('neg_tampered_refused', patch(path, http(200)))).status, 'fail', path);
  }
  assert.equal((await run('neg_tampered_refused', patch('tampered.exchange', ex(200, null, { has_access_token: true })))).status, 'fail');
  const wrong = await run('neg_tampered_refused', patch('tampered.exchange', ex(400, 'invalid_request')));
  assert.equal(wrong.status, 'fail');
  assert.match(wrong.detail, /expected invalid_grant/);
});

test('N-09 REST must be 401 or 403; a 5xx is inconclusive; a skipped JIT token skips', async () => {
  assert.equal((await run('neg_postgres_role_on_apis', patch('postgres_role_apis.rest', http(200)))).status, 'fail');
  assert.equal((await run('neg_postgres_role_on_apis', patch('postgres_role_apis.storage', http(502)))).status, 'warn');
  assert.equal((await run('neg_postgres_role_on_apis', patch('postgres_role_apis.rest', http(404)))).status, 'warn');
  assert.equal((await run('neg_postgres_role_on_apis', patch('postgres_role_apis', { skipped: 'no JIT resource token' }))).status, 'skip');
});

test('N-09 Realtime is judged by the private channel join, not an HTTP status', async () => {
  assert.equal((await run('neg_postgres_role_on_apis', patch('postgres_role_apis.realtime', { status: 'SUBSCRIBED', ms: 5 }))).status, 'fail');
  assert.equal((await run('neg_postgres_role_on_apis', patch('postgres_role_apis.realtime', { status: 'TIMED_OUT', ms: 5 }))).status, 'warn');
});

test('N-10 needs 403 from both tokens: 401 warns, 2xx fails', async () => {
  assert.equal((await run('neg_mgmt_api_outside_jit', patch('mgmt_outside_jit.exchanged', http(401)))).status, 'warn');
  assert.equal((await run('neg_mgmt_api_outside_jit', patch('mgmt_outside_jit.resource', http(200)))).status, 'fail');
});

test('X-02 fails on a stack frame, a long description or the wrong error; warns when the control exchange is not 200', async () => {
  const frame = await run('exchange_bad_params', patch('exchange.bad_grant_type', ex(400, 'unsupported_grant_type', { error_description: 'TypeError at Object.run (/app/src/oauth.js:42:10)' })));
  assert.equal(frame.status, 'fail');
  assert.match(frame.detail, /internal detail/);
  const long = await run('exchange_bad_params', patch('exchange.bad_grant_type', ex(400, 'unsupported_grant_type', { description_length: 900 })));
  assert.equal(long.status, 'fail');
  const wrong = await run('exchange_bad_params', patch('exchange.bad_subject_token_type', ex(400, 'invalid_grant')));
  assert.equal(wrong.status, 'fail');
  for (const key of ['bad_subject_token_type', 'bad_requested_token_type']) {
    for (const code of ['invalid_request', 'unsupported_token_type']) {
      assert.equal((await run('exchange_bad_params', patch(`exchange.${key}`, ex(400, code)))).status, 'pass', `${key} ${code}`);
    }
  }
  const flagOff = await run('exchange_bad_params', undefined, { token_exchange: { status: 404, error: 'Unsupported grant_type' } });
  assert.equal(flagOff.status, 'warn');
});

test('X-03 to X-05 fail when a token is issued', async () => {
  const issued = ex(200, null, { has_access_token: true });
  assert.equal((await run('exchange_audience_mismatch', patch('exchange.audience_mismatch', issued))).status, 'fail');
  assert.equal((await run('exchange_non_service_role_subject', patch('exchange.subject_jit', issued))).status, 'fail');
  assert.equal((await run('exchange_untrusted_issuer', patch('exchange.subject_oidc', issued))).status, 'fail');
});

test('X-04 accepts any 4xx; a rate limit is inconclusive', async () => {
  assert.equal((await run('exchange_non_service_role_subject', patch('exchange.subject_jit', ex(403, 'access_denied')))).status, 'pass');
  assert.equal((await run('exchange_non_service_role_subject', patch('exchange.subject_jit', ex(400, 'temporarily_unavailable')))).status, 'warn');
});

test('X-07 needs 404', async () => {
  assert.equal((await run('exchange_unknown_ref', patch('exchange.unknown_ref', ex(400, 'invalid_request')))).status, 'fail');
  assert.equal((await run('exchange_unknown_ref', patch('exchange.unknown_ref', ex(200, null, { has_access_token: true })))).status, 'fail');
});

// ---- runNegativeProbes ----
function probes(overrides = {}) {
  const seen = { fetch: [], exchange: [], login: [] };
  const fetchImpl = async (url, init) => {
    seen.fetch.push({ url, auth: init?.headers?.Authorization ?? null });
    const status = url.includes('/api-keys') ? 403 : 401;
    return new Response(JSON.stringify({ message: `bad token ${init?.headers?.Authorization ?? ''}` }), { status });
  };
  return {
    seen,
    run: () => runNegativeProbes({
      baseUrl: `https://${REF}.supabase.co`, ref: REF, mgmt: 'https://api.supabase.com', apikey: 'pub',
      oidcToken: OIDC, resourceToken: RES, jitToken: JIT, readOnlyToken: RO, exchangedToken: EXCH,
      fetchImpl,
      login: async (token, role) => { seen.login.push({ token, role }); return { endpoint: 'h:6543', ...AUTH_FAILED, error: `${AUTH_FAILED.error} ${token}` }; },
      exchange: async (params, ref) => { seen.exchange.push({ params, ref }); return ex(400, 'invalid_grant', { error: `bad ${params.subject_token}` }); },
      tamper: (t) => `${t}x`,
      randomRef: () => 'zyxwvutsrqponmlkjihg',
      ...overrides,
    }),
  };
}

test('runNegativeProbes sends every probe and never returns a token', async () => {
  const p = probes();
  const out = await p.run();
  const text = JSON.stringify(out);
  for (const token of [RES, JIT, RO, OIDC, EXCH, `${RES}x`, `${JIT}x`]) assert.ok(!text.includes(token), 'a token is in the output');
  assert.equal(p.seen.login.length, 4);
  assert.ok(p.seen.login.every((l) => l.role === 'postgres'));
  assert.equal(p.seen.login.filter((l) => l.token === EXCH).length, 1);
  assert.equal(p.seen.exchange.length, 10);
  assert.equal(p.seen.exchange.find((e) => e.ref === 'zyxwvutsrqponmlkjihg').params.subject_token, RES);
  assert.ok(p.seen.fetch.some((f) => f.url.endsWith(`/v1/projects/${REF}/api-keys`) && f.auth === `Bearer ${EXCH}`));
  assert.deepEqual(Object.keys(out), ['pooler', 'exchanged_db', 'tampered', 'postgres_role_apis', 'mgmt_outside_jit', 'exchange']);
  assert.equal(out.postgres_role_apis.rest.status, 401);
});

test('runNegativeProbes skips the probes whose token was not minted', async () => {
  const p = probes();
  const out = await runNegativeProbes({ ...{}, baseUrl: 'https://x', ref: REF, mgmt: 'https://m', apikey: 'k', resourceToken: RES,
    fetchImpl: async () => new Response('{}', { status: 401 }), login: async () => AUTH_FAILED, exchange: async () => ex(400, 'invalid_grant'),
    tamper: (t) => `${t}x`, randomRef: () => 'abc' });
  assert.deepEqual(out.pooler.tampered, { skipped: 'no JIT resource token' });
  assert.deepEqual(out.exchange.subject_oidc, { skipped: 'no Vercel OIDC token' });
  assert.deepEqual((await runNegativeProbes({ resourceToken: null })), { skipped: 'no resource token' });
  assert.equal(p.seen.exchange.length, 0);
});

// ---- K-11: crafted tokens with an unknown kid ----
const { craftToken } = require('../diagnostics-core');
const crafted = (jit = http(403), exchange = ex(400, 'invalid_grant')) => ({ jit, exchange });
const goodCrafted = () => ({ hs256: crafted(), wrong_iss: crafted(), past_exp: crafted() });
const withCrafted = (value) => ({ ...good(), crafted: value });

test('K-11 neg_crafted_unknown_kid passes when every variant is refused and serves K-11', async () => {
  const r = await run('neg_crafted_unknown_kid', withCrafted(goodCrafted()));
  assert.equal(r.status, 'pass', r.detail);
  assert.deepEqual(r.matrix, ['K-11']);
  assert.match(r.detail, /mgmt-api logs/);
});

test('K-11 skips without the negative probes or the crafted results', async () => {
  assert.equal((await check('neg_crafted_unknown_kid', { data: oidcData(), ctx: CTX })).status, 'skip');
  assert.equal((await run('neg_crafted_unknown_kid', good())).status, 'skip');
  assert.equal((await run('neg_crafted_unknown_kid', withCrafted({ skipped: 'x' }))).status, 'skip');
});

test('K-11 fails when any variant is accepted or the exchange answers with the wrong error', async () => {
  const accepted = goodCrafted();
  accepted.hs256.jit = http(200);
  assert.equal((await run('neg_crafted_unknown_kid', withCrafted(accepted))).status, 'fail');
  const issued = goodCrafted();
  issued.past_exp.exchange = ex(200, null, { has_access_token: true });
  assert.equal((await run('neg_crafted_unknown_kid', withCrafted(issued))).status, 'fail');
  const wrong = goodCrafted();
  wrong.wrong_iss.exchange = ex(400, 'invalid_request');
  const r = await run('neg_crafted_unknown_kid', withCrafted(wrong));
  assert.equal(r.status, 'fail');
  assert.match(r.detail, /expected invalid_grant/);
});

test('K-11 warns on a 5xx from the JIT route', async () => {
  const c = goodCrafted();
  c.hs256.jit = http(503);
  assert.equal((await run('neg_crafted_unknown_kid', withCrafted(c))).status, 'warn');
});

test('craftToken merges the header and claims, uses a random kid and keeps the signature', () => {
  const token = jwt({ role: 'postgres', iss: 'https://integrations.vercel.com/oac_x', exp: 2_000_000_000 });
  const out = craftToken(token, { header: { alg: 'HS256' }, claims: { exp: 5 } });
  const [h, p, sig] = out.split('.');
  const header = JSON.parse(Buffer.from(h, 'base64url').toString());
  const claims = JSON.parse(Buffer.from(p, 'base64url').toString());
  assert.equal(header.alg, 'HS256');
  assert.notEqual(header.kid, 'k');
  assert.match(header.kid, /^[0-9a-f]{24}$/);
  assert.equal(claims.exp, 5);
  assert.equal(claims.role, 'postgres');
  assert.equal(sig, 'sig');
  assert.notEqual(craftToken(token).split('.')[0], craftToken(token).split('.')[0]);
});

test('runNegativeProbes sends the crafted variants to the JIT route and the exchange without leaking a token', async () => {
  const jitCalls = [];
  const p = probes({
    craft: (token, spec) => `${token}|${JSON.stringify(spec)}`,
    requestJit: async (token) => { jitCalls.push(token); return { status: 403, error: `refused ${token}`, ms: 3 }; },
    nowMs: () => 1_000_000_000_000,
  });
  const out = await p.run();
  // Three crafted JIT tokens, and the exchanged token (N-13).
  assert.equal(jitCalls.length, 4);
  assert.equal(jitCalls.filter((t) => t.startsWith(`${JIT}|`)).length, 3);
  assert.equal(jitCalls.filter((t) => t === EXCH).length, 1);
  assert.deepEqual(Object.keys(out.crafted), ['hs256', 'wrong_iss', 'past_exp']);
  assert.ok(jitCalls.some((t) => t.includes('"alg":"HS256"')));
  assert.ok(jitCalls.some((t) => t.includes('oac_negativeprobe')));
  assert.ok(jitCalls.some((t) => t.includes(`"exp":${1_000_000_000 - 3600}`)));
  assert.equal(p.seen.exchange.length, 13);
  const text = JSON.stringify(out);
  assert.ok(!text.includes(JIT) && !text.includes(RES));
  assert.equal(out.crafted.hs256.jit.status, 403);
});

// ---- N-13: the exchanged token on the database ----
const exchangedDb = (over = {}) => ({
  pooler: { endpoint: 'h:6543', ...AUTH_FAILED },
  direct: { endpoint: '1.2.3.4', family: 4, ...AUTH_FAILED },
  jit_route: { status: 401, error: 'Unauthorized', ms: 3 },
  ...over,
});
const withExchangedDb = (value) => ({ ...good(), exchanged_db: value });
const DIRECT_OK = { jit: { postgres_login: { current_user: 'postgres' }, direct_login: { current_user: 'postgres' } } };
const n13 = (value, extra = DIRECT_OK) => run('neg_exchanged_token_database', withExchangedDb(value), extra);

test('N-13 passes when the pooler, the direct host and the JIT route all refuse the exchanged token', async () => {
  const r = await n13(exchangedDb());
  assert.equal(r.status, 'pass', r.detail);
  assert.deepEqual(r.matrix, ['N-13']);
  assert.equal((await n13(exchangedDb({ jit_route: { status: 403, error: 'Forbidden' } }))).status, 'pass');
});

test('N-13 fails when a login or the JIT route accepts the exchanged token', async () => {
  const pooler = await n13(exchangedDb({ pooler: { endpoint: 'h:6543', current_user: 'postgres' } }));
  assert.equal(pooler.status, 'fail');
  assert.match(pooler.detail, /regression: pooler login accepted the exchanged token/);
  assert.equal((await n13(exchangedDb({ direct: { endpoint: '1.2.3.4', family: 4, current_user: 'postgres' } }))).status, 'fail');
  assert.equal((await n13(exchangedDb({ jit_route: { status: 200, ms: 3 } }))).status, 'fail');
});

test('N-13 warns when the JIT route refuses the exchanged token only by its role check', async () => {
  const r = await n13(exchangedDb({ jit_route: { status: 403, error: 'Token role does not match requested role' } }));
  assert.equal(r.status, 'warn');
  assert.match(r.detail, /authenticated the project-signed token and only the role check refused it/);
});

test('N-13 skips the direct login on a host with no route; a failed control makes a refusal inconclusive', async () => {
  const noRoute = await n13(exchangedDb({ direct: { endpoint: '[::1]', family: 6, code: 'ENETUNREACH', error: 'connect ENETUNREACH' } }));
  assert.equal(noRoute.status, 'pass', noRoute.detail);
  assert.ok(!('direct login' in noRoute.actual));
  const noControl = await n13(exchangedDb(), { jit: { postgres_login: { current_user: 'postgres' }, direct_login: { skipped: 'x' } } });
  assert.equal(noControl.status, 'warn');
  assert.match(noControl.detail, /direct login: the control direct login \(jit_direct_login\) did not run as postgres, so a refusal proves nothing/);
  const noPoolerControl = await n13(exchangedDb(), { jit: { postgres_login: { error: 'x' }, direct_login: { current_user: 'postgres' } } });
  assert.match(noPoolerControl.detail, /pooler login: the control login/);
});

test('N-13 skips without the exchanged token or the probes', async () => {
  assert.equal((await n13({ skipped: 'no exchanged token' })).status, 'skip');
  assert.equal((await run('neg_exchanged_token_database', good())).status, 'skip');
  assert.equal((await check('neg_exchanged_token_database', { data: oidcData(), ctx: CTX })).status, 'skip');
});

test('runNegativeProbes sends the exchanged token to the pooler, the direct host and the JIT route, and keeps no token', async () => {
  const direct = [];
  const jit = [];
  const p = probes({
    loginDirect: async (token) => { direct.push(token); return { endpoint: '[::1]', family: 6, code: 'ENETUNREACH', error: `connect ENETUNREACH ${token}` }; },
    requestJit: async (token) => { jit.push(token); return { status: 401, error: `Unauthorized ${token}`, ms: 2 }; },
  });
  const out = await p.run();
  assert.deepEqual(direct, [EXCH]);
  assert.deepEqual(jit, [EXCH]);
  assert.equal(out.exchanged_db.pooler.code, '28P01');
  assert.deepEqual([out.exchanged_db.direct.family, out.exchanged_db.direct.code], [6, 'ENETUNREACH']);
  assert.equal(out.exchanged_db.jit_route.status, 401);
  assert.ok(!JSON.stringify(out).includes(EXCH), 'the exchanged token is in the output');
  const none = await probes({ exchangedToken: null }).run();
  assert.deepEqual(none.exchanged_db, { skipped: 'no exchanged token' });
});

test('runNegativeProbes skips the crafted JIT probes without a JIT token', async () => {
  const out = await runNegativeProbes({
    baseUrl: 'https://x', ref: REF, mgmt: 'https://m', apikey: 'k', resourceToken: RES,
    fetchImpl: async () => new Response('{}', { status: 401 }), login: async () => AUTH_FAILED, exchange: async () => ex(400, 'invalid_grant'),
    tamper: (t) => `${t}x`, randomRef: () => 'abc', craft: (t) => `${t}c`, requestJit: async () => ({ status: 403 }),
  });
  assert.deepEqual(out.crafted.hs256.jit, { skipped: 'no JIT resource token' });
  assert.equal(out.crafted.hs256.exchange.status, 400);
});
