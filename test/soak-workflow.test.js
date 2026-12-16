const test = require('node:test');
const assert = require('node:assert/strict');
const { loginOnce, exchangeWhenDue, expiredIfDue, startSoak, soakResult, expOf, WINDOW_MIN_S } = require('../soak');

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (exp) => `${b64({ alg: 'RS256' })}.${b64({ exp })}.sig`;
const T0 = 1_000_000_000_000; // ms
const clock = (offsetS = 0) => () => T0 + offsetS * 1000;
const fakePool = (password, fails) => ({ on() {}, async end() {}, async query() { await password(); if (fails) throw Object.assign(new Error('password authentication failed'), { code: '28P01' }); return { rows: [{ current_user: 'postgres' }] }; } });

test('loginOnce: a login mints its password and records the token expiry', async () => {
  const getToken = async () => jwt(T0 / 1000 + 900);
  const login = await loginOnce({ getToken, createPool: (pw) => fakePool(pw), atS: 61, firstExp: T0 / 1000 + 900, now: clock(0) });
  assert.deepEqual(login, { at_s: 61, ok: true, current_user: 'postgres', token_exp: T0 / 1000 + 900, after_first_expiry: false });
});

test('loginOnce: after the first token expired it still reports the login as after_first_expiry', async () => {
  const getToken = async () => jwt(T0 / 1000 + 1800);
  const login = await loginOnce({ getToken, createPool: (pw) => fakePool(pw), atS: 950, firstExp: T0 / 1000 + 900, now: clock(950) });
  assert.equal(login.ok, true);
  assert.equal(login.after_first_expiry, true);
  assert.equal(login.token_exp, T0 / 1000 + 1800);
});

test('loginOnce: a failed login is a result, never a throw (a Workflow step would retry a throw)', async () => {
  const getToken = async () => jwt(T0 / 1000 + 900);
  const login = await loginOnce({ getToken, createPool: (pw) => fakePool(pw, true), atS: 5, firstExp: T0 / 1000 + 900, now: clock(0) });
  assert.equal(login.ok, false);
  assert.equal(login.code, '28P01');
  assert.match(login.error, /password authentication failed/);
});

test('loginOnce: a token mint that throws is recorded as a failed login', async () => {
  const getToken = async () => { throw new Error('no Vercel OIDC token'); };
  const login = await loginOnce({ getToken, createPool: (pw) => fakePool(pw), atS: 5, firstExp: null, now: clock(0) });
  assert.equal(login.ok, false);
  assert.match(login.error, /no Vercel OIDC token/);
});

test('exchangeWhenDue: nothing outside the window, an exchange inside it', async () => {
  const exchanges = [];
  const exchange = async (subject) => { exchanges.push(subject); return { info: { status: 200, expires_in: 310 } }; };
  const early = await exchangeWhenDue({ getToken: async () => jwt(T0 / 1000 + 600), exchange, atS: 120, now: clock(0) });
  assert.equal(early, null);
  assert.equal(exchanges.length, 0);
  const due = await exchangeWhenDue({ getToken: async () => jwt(T0 / 1000 + 310), exchange, atS: 590, now: clock(0) });
  assert.deepEqual(due, { at_s: 590, subject_remaining_s: 310, status: 200, expires_in: 310 });
  assert.equal(exchanges.length, 1);
  assert.ok(310 >= WINDOW_MIN_S);
});

test('exchangeWhenDue: keeps the exchange error', async () => {
  const due = await exchangeWhenDue({ getToken: async () => jwt(T0 / 1000 + 300), exchange: async () => ({ info: { status: 400, error: 'invalid_grant' } }), atS: 1, now: clock(0) });
  assert.equal(due.status, 400);
  assert.equal(due.error, 'invalid_grant');
});

test('expiredIfDue: waits until both first tokens expired more than a minute ago', async () => {
  const first = { firstToken: jwt(T0 / 1000 + 900), firstExp: T0 / 1000 + 900, firstSubject: jwt(T0 / 1000 + 900), firstSubjectExp: T0 / 1000 + 900 };
  const calls = [];
  const expiredProbes = async (args) => { calls.push(args); return { pooler: 'refused' }; };
  assert.equal(await expiredIfDue({ expiredProbes, first, now: clock(930) }), null);
  assert.deepEqual(await expiredIfDue({ expiredProbes, first, now: clock(961) }), { pooler: 'refused' });
  assert.deepEqual(calls, [{ jitToken: first.firstToken, subjectToken: first.firstSubject }]);
  assert.equal(await expiredIfDue({ expiredProbes: undefined, first, now: clock(2000) }), null);
});

test('startSoak and soakResult: the result carries no token', async () => {
  const getToken = async (role) => jwt(T0 / 1000 + (role ? 900 : 800));
  const first = await startSoak({ getToken, withSubject: true, now: clock(0) });
  assert.equal(first.firstExp, T0 / 1000 + 900);
  assert.equal(first.firstSubjectExp, T0 / 1000 + 800);
  assert.equal(expOf(first.firstToken), first.firstExp);
  const result = soakResult({ first, logins: [], exchanged: null, expired: null, intervalMs: 60_000, now: clock(65) });
  assert.equal(result.duration_s, 65);
  assert.equal(result.interval_s, 60);
  assert.ok(!JSON.stringify(result).includes(first.firstToken));
});
