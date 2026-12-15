const test = require('node:test');
const assert = require('node:assert/strict');
const { parsePostgresUrl, loginStatic, restStatic, runStaticProbes, runJitLoginProbes } = require('../static-probes');

const URL_ = 'postgres://postgres.abcdefghijklmnopqrst:p%40ss@h.pooler.supabase.com:6543/postgres?sslmode=require';

function fakeClient({ connectError, user = 'postgres', queryResult = {} } = {}) {
  return class {
    constructor(config) {
      this.config = config;
      fakeClient.last = this;
    }
    on() {}
    async connect() {
      if (connectError) throw Object.assign(new Error(connectError), { code: '28P01' });
    }
    async query() {
      return { rows: [{ u: user }] };
    }
    async end() {}
    static queries = async () => queryResult;
  };
}

test('parsePostgresUrl decodes the password and ignores sslmode', () => {
  assert.deepEqual(parsePostgresUrl(URL_), {
    host: 'h.pooler.supabase.com', port: 6543, user: 'postgres.abcdefghijklmnopqrst', password: 'p@ss', database: 'postgres',
  });
});

test('loginStatic', async () => {
  const cases = {
    unset: [undefined, {}, (r) => assert.match(r.skipped, /POSTGRES_URL/)],
    invalid: ['not a url', {}, (r) => assert.match(r.error, /valid URL/)],
    ok: [URL_, { user: 'postgres' }, (r) => {
      assert.equal(r.current_user, 'postgres');
      assert.equal(fakeClient.last.config.ssl.rejectUnauthorized, false);
      assert.equal(fakeClient.last.config.password, 'p@ss');
    }],
    refused: [URL_, { connectError: 'password authentication failed for p@ss' }, (r) => {
      assert.equal(r.code, '28P01');
      assert.ok(!JSON.stringify(r).includes('p@ss'));
    }],
  };
  for (const [name, [url, opts, verify]] of Object.entries(cases)) {
    verify(await loginStatic(url, { ClientImpl: fakeClient(opts) }), name);
  }
});

test('loginStatic runs the queries on the connection', async () => {
  const r = await loginStatic(URL_, {
    ClientImpl: fakeClient(),
    queries: async () => ({ read: { ok: true, rows: 3 }, write: { ok: true, rows: 1 } }),
  });
  assert.deepEqual([r.read.rows, r.write.rows], [3, 1]);
});

test('restStatic reads the row count and hides the key', async () => {
  const KEY = 'sb_secret_abc';
  const answer = (status, body, range) => async () => ({ status, text: async () => body, headers: { get: () => range } });
  const ok = await restStatic('https://x.supabase.co', KEY, { fetchImpl: answer(200, '[]', '0-0/249') });
  assert.deepEqual([ok.status, ok.row_count], [200, 249]);
  const denied = await restStatic('https://x.supabase.co', KEY, { fetchImpl: answer(401, `bad key ${KEY}`, null) });
  assert.equal(denied.status, 401);
  assert.ok(!JSON.stringify(denied).includes(KEY));
  assert.match((await restStatic('https://x.supabase.co', undefined)).skipped, /SERVICE_ROLE/);
});

test('runStaticProbes skips what is not set', async () => {
  const r = await runStaticProbes({ env: {}, baseUrl: 'https://x.supabase.co' });
  assert.ok(r.postgres_url.skipped && r.rest_service_role.skipped);
});

test('runJitLoginProbes skips without a token and scrubs the token from errors', async () => {
  const none = await runJitLoginProbes({ requestJit: async () => ({}), login: async () => ({}) });
  assert.ok(none.pat.skipped && none.oauth.skipped);
  const r = await runJitLoginProbes({
    pat: 'sbp_secret',
    requestJit: async () => ({ status: 403, error: 'bad sbp_secret' }),
    login: async () => ({ current_user: 'postgres' }),
  });
  assert.equal(r.pat.management_api.status, 403);
  assert.ok(!JSON.stringify(r).includes('sbp_secret'));
  assert.ok(r.oauth.skipped);
});
