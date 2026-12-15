const test = require('node:test');
const assert = require('node:assert/strict');
const { runSoak, expOf } = require('../soak');
const { check } = require('./helpers');

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (exp) => `${b64({ alg: 'RS256' })}.${b64({ exp })}.sig`;

// A fake clock: sleep advances it. Tokens live 900 s from their mint and are re-minted when expired.
function harness({ queryFails = () => false, exchangeResult } = {}) {
  let ms = 1_000_000_000_000;
  const clock = { now: () => ms, sleep: async (d) => { ms += d; } };
  const minted = {};
  const getToken = async (role) => {
    const key = String(role);
    if (!minted[key] || minted[key] - clock.now() / 1000 < 60) minted[key] = Math.floor(clock.now() / 1000) + 900;
    return jwt(minted[key]);
  };
  const exchanges = [];
  const exchange = async (subject) => {
    exchanges.push(subject);
    return exchangeResult ?? { info: { status: 200, expires_in: Math.min(900, Math.round(expOf(subject) - clock.now() / 1000)) } };
  };
  const createPool = (password) => ({
    on() {},
    async query() {
      await password();
      if (queryFails(clock.now())) throw Object.assign(new Error('password authentication failed'), { code: '28P01' });
      return { rows: [{ current_user: 'postgres' }] };
    },
    async end() {},
  });
  return { clock, getToken, exchange, createPool, exchanges };
}

const run = (h, durationMs) => runSoak({ ...h, ...h.clock, poolParams: {}, durationMs, intervalMs: 60_000 });

test('a 30 minute run logs in after the first token expired and exchanges at about 5 minutes left', async () => {
  const h = harness();
  const soak = await run(h, 30 * 60_000);
  assert.ok(soak.logins.length >= 30);
  assert.ok(soak.logins.every((l) => l.ok));
  assert.ok(soak.logins.some((l) => l.after_first_expiry));
  assert.ok(soak.exchange.subject_remaining_s >= 240 && soak.exchange.subject_remaining_s <= 360);
  assert.equal(h.exchanges.length, 1);
  const data = { soak };
  assert.equal((await check('soak_pool_token_refresh', { data, ctx: {} })).status, 'pass');
  assert.equal((await check('soak_exchange_near_expiry', { data, ctx: {} })).status, 'pass');
});

test('logins failing after the first expiry fail the pool check', async () => {
  const h = harness({ queryFails: (t) => t - 1_000_000_000_000 > 15 * 60_000 });
  const soak = await run(h, 30 * 60_000);
  const r = await check('soak_pool_token_refresh', { data: { soak }, ctx: {} });
  assert.equal(r.status, 'fail');
  assert.match(r.detail, /logins failed/);
});

test('a short run warns: no login after the expiry and no exchange window', async () => {
  const soak = await run(harness(), 2 * 60_000);
  assert.equal((await check('soak_pool_token_refresh', { data: { soak }, ctx: {} })).status, 'warn');
  assert.equal((await check('soak_exchange_near_expiry', { data: { soak }, ctx: {} })).status, 'warn');
});

test('an exchanged token that outlives its source fails', async () => {
  const soak = { logins: [], exchange: { subject_remaining_s: 300, status: 200, expires_in: 900 } };
  const r = await check('soak_exchange_near_expiry', { data: { soak }, ctx: {} });
  assert.equal(r.status, 'fail');
  assert.match(r.detail, /outlives its source by 600s/);
  const short = { logins: [], exchange: { subject_remaining_s: 300, status: 200, expires_in: 60 } };
  assert.equal((await check('soak_exchange_near_expiry', { data: { soak: short }, ctx: {} })).status, 'fail');
});

test('without the soak the checks skip with the instruction to start it', async () => {
  const r = await check('soak_pool_token_refresh', { ctx: {} });
  assert.equal(r.status, 'skip');
  assert.match(r.detail, /start the 30-minute soak/);
});

// ---- N-07: the expired tokens ----
const refusedEverywhere = {
  pooler: { error: 'password authentication failed', code: '28P01' },
  apis: { rest: { status: 401 }, storage: { status: 401 }, realtime: { status: 401 } },
  exchange: { status: 400, error_code: 'invalid_grant' },
};

test('N-07 the expired-token probes run after the loop with the first tokens, only once they expired', async () => {
  const h = harness();
  const seen = [];
  const soak = await run({ ...h, expiredProbes: async (tokens) => { seen.push(tokens); return refusedEverywhere; } }, 30 * 60_000);
  assert.equal(seen.length, 1);
  assert.equal(expOf(seen[0].jitToken), soak.first_token_exp);
  assert.ok(expOf(seen[0].subjectToken) * 1000 < h.clock.now(), 'the subject token had expired');
  const r = await check('soak_expired_token_refused', { data: { soak }, ctx: {} });
  assert.equal(r.status, 'pass', r.detail);
  assert.deepEqual(r.matrix, ['N-07']);
});

test('N-07 a short run does not probe, and the check skips', async () => {
  let called = 0;
  const soak = await run({ ...harness(), expiredProbes: async () => { called += 1; return refusedEverywhere; } }, 2 * 60_000);
  assert.equal(called, 0);
  assert.equal(soak.expired, null);
  const r = await check('soak_expired_token_refused', { data: { soak }, ctx: {} });
  assert.equal(r.status, 'skip');
  assert.match(r.detail, /before the first tokens expired/);
});

test('N-07 fails when an expired token is accepted', async () => {
  const accepted = { ...refusedEverywhere, exchange: { status: 200, has_access_token: true } };
  const r = await check('soak_expired_token_refused', { data: { soak: { logins: [], expired: accepted } }, ctx: {} });
  assert.equal(r.status, 'fail');
  assert.match(r.detail, /regression: exchange accepted an expired token/);
  const login = await check('soak_expired_token_refused', { data: { soak: { logins: [], expired: { ...refusedEverywhere, pooler: { current_user: 'postgres' } } } }, ctx: {} });
  assert.equal(login.status, 'fail');
});

test('N-07 without the soak the check skips', async () => {
  assert.equal((await check('soak_expired_token_refused', { ctx: {} })).status, 'skip');
});
