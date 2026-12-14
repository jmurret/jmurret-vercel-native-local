const test = require('node:test');
const assert = require('node:assert/strict');
const { oidcData, check } = require('./helpers');

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const ctx = { resourceToken: `${b64({ alg: 'RS256' })}.${b64({ sub: 'x' })}.sig` };
const OK_RW = { read: { ok: true, rows: 3 }, write: { ok: true, rows: 1 } };
const jit = (over) => oidcData({ jit: { resource_token: {}, ...over } });
const RO = 'supabase_read_only_user';
const ro = (over) => oidcData({ db_read_only: { resource_token: {}, login: { endpoint: 'h:6543', current_user: RO, read: { ok: true, rows: 3 }, write: { ok: false, code: '42501', error: 'permission denied for table countries' } }, ...over } });

test('DB-01: the pooler login must run as postgres and read and write', async () => {
  const run = (postgres_login) => check('jit_postgres_login', { data: jit({ postgres_login }), ctx });
  assert.equal((await run({ current_user: 'postgres', ...OK_RW })).status, 'pass');
  const noWrite = await run({ current_user: 'postgres', read: OK_RW.read, write: { ok: false, code: '42501', error: 'permission denied' } });
  assert.equal(noWrite.status, 'fail');
  assert.match(noWrite.detail, /write failed.*42501/);
  assert.equal((await run({ current_user: 'postgres' })).status, 'fail');
  assert.equal((await run({ current_user: 'anon', ...OK_RW })).status, 'fail');
  assert.equal((await run({ error: 'password authentication failed' })).status, 'fail');
});

test('DB-02: the session-mode pooler login must run as postgres', async () => {
  const run = (postgres_login_session) => check('jit_postgres_login_session', { data: jit({ postgres_login_session }), ctx });
  assert.equal((await run({ endpoint: 'h:5432', current_user: 'postgres', ms: 5 })).status, 'pass');
  assert.equal((await run({ endpoint: 'h:5432', error: 'password authentication failed' })).status, 'fail');
  assert.equal((await run(undefined)).status, 'skip');
});

test('DB-03: reads succeed and writes are refused with a permission error', async () => {
  const run = (over) => check('db_read_only_role', { data: ro(over), ctx });
  assert.equal((await run({})).status, 'pass');
  const wrote = await run({ login: { current_user: RO, read: { ok: true }, write: { ok: true, rows: 1 } } });
  assert.equal(wrote.status, 'fail');
  assert.match(wrote.detail, /not read-only/);
  const other = await run({ login: { current_user: RO, read: { ok: true }, write: { ok: false, code: '23505', error: 'dup' } } });
  assert.equal(other.status, 'fail');
  assert.match(other.detail, /not a permission error/);
  assert.equal((await run({ login: { current_user: 'postgres', read: { ok: true }, write: { ok: false, code: '42501' } } })).status, 'fail');
  assert.equal((await run({ login: { current_user: RO, read: { ok: false, error: 'boom' }, write: { ok: false, code: '42501' } } })).status, 'fail');
  assert.equal((await check('db_read_only_role', { data: oidcData(), ctx })).status, 'skip');
});

test('DB-03: a role the resource does not define fails with a hint', async () => {
  const r = await check('db_read_only_role', {
    data: ro({ resource_token: { error: 'mint failed: 400', status: 400, response_body: JSON.stringify({ error: { code: 'invalid_role' } }) }, login: { skipped: 'no JIT resource token' } }),
    ctx,
  });
  assert.equal(r.status, 'fail');
  assert.match(r.detail, /customClaims/);
});
