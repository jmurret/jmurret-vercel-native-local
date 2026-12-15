const test = require('node:test');
const assert = require('node:assert/strict');
const { prismaUrl, runPrismaProbe } = require('../prisma-probe');
const { oidcData, check } = require('./helpers');

const env = { POSTGRES_POOLER_HOST: 'aws-0-us-east-1.pooler.supabase.com', SUPABASE_PROJECT_REF: 'abcdefghijklmnopqrst' };
const fakeClient = (over = {}) => Object.assign(class {
  constructor(options) {
    this.options = options;
    fakeClient.last = this;
    this.countries = { count: async () => 3, findMany: async () => [{}] };
  }
  async $queryRaw() { return [{ current_user: 'postgres' }]; }
  async $transaction(ops) { return Promise.all(ops); }
  async $disconnect() { this.closed = true; }
}.prototype, over).constructor;

test('the URL uses transaction mode, pgbouncer=true, ssl and the jit option, with the token as the password', () => {
  const url = prismaUrl({ user: 'postgres.ref', host: 'h', port: 6543, database: 'postgres' }, 'a/b');
  assert.equal(url, 'postgresql://postgres.ref:a%2Fb@h:6543/postgres?sslmode=require&pgbouncer=true&connection_limit=1&options=--jit%3Dtrue');
});

test('the probe passes with a working client and always disconnects', async () => {
  const r = await runPrismaProbe({ token: 'tok', env, loadClient: () => fakeClient() });
  assert.equal(r.current_user, 'postgres');
  assert.equal(r.row_count, 3);
  assert.equal(r.consistent, true);
  assert.ok(fakeClient.last.closed);
  assert.doesNotMatch(JSON.stringify(r), /tok/);
});

test('a query error is returned without the URL', async () => {
  const Client = fakeClient({ $queryRaw: async () => { throw Object.assign(new Error('bad postgresql://u:secret@h/db'), { code: 'P1000' }); } });
  const r = await runPrismaProbe({ token: 'tok', env, loadClient: () => Client });
  assert.equal(r.code, 'P1000');
  assert.doesNotMatch(r.error, /secret/);
});

test('without a token, pooler env or generated client the probe is skipped', async () => {
  assert.match((await runPrismaProbe({ env })).skipped, /no JIT/);
  assert.match((await runPrismaProbe({ token: 't', env: {} })).skipped, /POSTGRES_POOLER_HOST/);
  const r = await runPrismaProbe({ token: 't', env, loadClient: () => { throw new Error('missing'); } });
  assert.match(r.skipped, /prisma generate/);
});

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const ctx = { resourceToken: `${b64({ alg: 'RS256' })}.${b64({ sub: 'x' })}.sig` };
test('DB-04: the check passes on queries as postgres, fails on an error', async () => {
  const run = (p) => check('jit_prisma_transaction_mode', { data: oidcData({ jit: { resource_token: {}, prisma_transaction_mode: p } }), ctx });
  assert.equal((await run({ endpoint: 'h:6543', current_user: 'postgres', row_count: 3, consistent: true })).status, 'pass');
  assert.equal((await run({ endpoint: 'h:6543', error: 'prepared statement "s0" already exists', code: null })).status, 'fail');
  assert.equal((await run({ skipped: 'not generated' })).status, 'skip');
  assert.equal((await run({ current_user: 'anon' })).status, 'fail');
});
