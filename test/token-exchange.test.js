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
  const body = { access_token: access, token_type: 'Bearer', issued_token_type: 'urn:ietf:params:oauth:token-type:access_token', expires_in: 900 };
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

// ---- postExchange: raw negative requests ----
const { postExchange, tamper, randomRef, randomKidToken } = require('../diagnostics-core');

test('postExchange sends the overrides, drops undefined fields, and keeps no token or body', async () => {
  const issued = new Response(JSON.stringify({ error: 'invalid_request', error_description: 'bad subject-jwt here' }), { status: 400 });
  const { result, calls } = await withFetch(issued, () => postExchange({ subject_token: 'subject-jwt', subject_token_type: undefined, grant_type: 'bogus', audience: 'zzz' }));
  assert.deepEqual(Object.fromEntries(new URLSearchParams(String(calls[0].init.body))), { grant_type: 'bogus', subject_token: 'subject-jwt', audience: 'zzz' });
  assert.equal(result.status, 400);
  assert.equal(result.error_code, 'invalid_request');
  assert.equal(result.has_access_token, false);
  assert.ok(!JSON.stringify(result).includes('subject-jwt'));
});

test('postExchange marks a response that holds an access_token without keeping it', async () => {
  const { result } = await withFetch(new Response(JSON.stringify({ access_token: 'secret-access' }), { status: 200 }), () => postExchange({ subject_token: 's' }));
  assert.equal(result.has_access_token, true);
  assert.ok(!JSON.stringify(result).includes('secret-access'));
});

test('postExchange sends the ref in the path and returns an error for a network failure', async () => {
  const real = global.fetch;
  let url;
  global.fetch = async (u) => { url = u; throw new Error('boom subject-jwt'); };
  try {
    const r = await postExchange({ subject_token: 'subject-jwt' }, 'zyxwvutsrqponmlkjihg');
    assert.match(url, /\/v1\/projects\/zyxwvutsrqponmlkjihg\/oauth\/token$/);
    assert.equal(r.status, null);
    assert.ok(!r.error.includes('subject-jwt'));
  } finally {
    global.fetch = real;
  }
});

test('randomRef is 20 lowercase letters and never the own ref; randomKidToken changes only the kid; tamper changes the signature', () => {
  for (let i = 0; i < 50; i++) {
    const ref = randomRef();
    assert.match(ref, /^[a-z]{20}$/);
    assert.notEqual(ref, 'abcdefghijklmnopqrst');
  }
  const token = jwt({ a: 1 });
  const [h, p, s] = randomKidToken(token).split('.');
  assert.notEqual(JSON.parse(Buffer.from(h, 'base64url')).kid, 'k');
  assert.equal(JSON.parse(Buffer.from(h, 'base64url')).alg, 'RS256');
  assert.deepEqual([p, s], token.split('.').slice(1));
  assert.notEqual(tamper(token), token);
  assert.equal(tamper(token).split('.').slice(0, 2).join('.'), token.split('.').slice(0, 2).join('.'));
});
