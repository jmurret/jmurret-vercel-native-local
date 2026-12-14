const test = require('node:test');
const assert = require('node:assert/strict');

process.env.SUPABASE_URL = 'https://abcdefghijklmnopqrst.supabase.co';
const { exchangeResourceToken } = require('../diagnostics-core');

const jwt = (payload) => `${Buffer.from('{"alg":"RS256","kid":"k"}').toString('base64url')}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.sig`;

async function withFetch(answer, fn) {
  const real = global.fetch;
  const calls = [];
  global.fetch = async (url, init) => {
    calls.push({ url, init });
    return answer;
  };
  try {
    return { result: await fn(), calls };
  } finally {
    global.fetch = real;
  }
}

test('sends an RFC 8693 form request to the management API without credentials', async () => {
  const access = jwt({ iss: 'supabase', ref: 'abcdefghijklmnopqrst', role: 'service_role', environment: 'production', act: { sub: 's' } });
  const body = { access_token: access, token_type: 'Bearer', issued_token_type: 'urn:ietf:params:oauth:token-type:access_token', expires_in: 900, project_refs: ['abcdefghijklmnopqrst'] };
  const { result, calls } = await withFetch(new Response(JSON.stringify(body), { status: 200 }), () => exchangeResourceToken('subject-jwt'));
  assert.equal(calls[0].url, 'https://api.supabase.com/v1/projects/abcdefghijklmnopqrst/oauth/token');
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(calls[0].init.headers['content-type'], 'application/x-www-form-urlencoded');
  assert.equal(calls[0].init.headers.authorization, undefined);
  const form = new URLSearchParams(String(calls[0].init.body));
  assert.deepEqual(Object.fromEntries(form), {
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    subject_token: 'subject-jwt',
    subject_token_type: 'urn:ietf:params:oauth:token-type:jwt',
  });
  assert.equal(result.token, access);
  assert.equal(result.info.claims.ref, 'abcdefghijklmnopqrst');
  assert.equal(result.info.expires_in, 900);
  assert.ok(!JSON.stringify(result.info).includes('subject-jwt'));
  assert.ok(!JSON.stringify(result.info).includes(access));
});

test('an error response keeps the OAuth error and no token', async () => {
  const { result } = await withFetch(
    new Response(JSON.stringify({ error: 'invalid_grant', error_description: 'role must be service_role' }), { status: 400 }),
    () => exchangeResourceToken('subject-jwt')
  );
  assert.equal(result.token, undefined);
  assert.deepEqual([result.info.status, result.info.error_code, result.info.error], [400, 'invalid_grant', 'role must be service_role']);
});

test('without a resource token the exchange is skipped and nothing is sent', async () => {
  const { result, calls } = await withFetch(new Response('{}'), () => exchangeResourceToken(undefined));
  assert.equal(calls.length, 0);
  assert.ok(result.info.skipped);
});

test('SUPABASE_MANAGEMENT_API_URL overrides the host-derived management API', () => {
  const { execFileSync } = require('node:child_process');
  const run = (env) =>
    JSON.parse(
      execFileSync(process.execPath, ['-e', 'console.log(JSON.stringify(require("./diagnostics-core").SUPABASE_URL_INFO))'], {
        cwd: require('node:path').join(__dirname, '..'),
        env: { PATH: process.env.PATH, ...env },
        encoding: 'utf8',
      }),
    );
  const hosted = run({ SUPABASE_URL: 'https://abcdefghijklmnopqrst.supabase.red', SUPABASE_MANAGEMENT_API_URL: 'http://localhost:8080/' });
  assert.equal(hosted.management_api, 'http://localhost:8080');
  assert.equal(hosted.project_ref, 'abcdefghijklmnopqrst');
  const local = run({ SUPABASE_URL: 'http://localhost:54321', SUPABASE_MANAGEMENT_API_URL: 'http://localhost:8080', SUPABASE_PROJECT_REF: 'localref' });
  assert.equal(local.management_api, 'http://localhost:8080');
  assert.equal(local.project_ref, 'localref');
  const none = run({ SUPABASE_URL: 'https://abcdefghijklmnopqrst.supabase.red' });
  assert.equal(none.management_api, 'https://api.supabase.green');
});
