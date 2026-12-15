const test = require('node:test');
const assert = require('node:assert/strict');
const {
  parseCredentialMode, classifyEnvironment, secretFingerprints, parseBaseline, compareRotation, refOf, envRefs,
} = require('../credential-mode');

const REF = 'abcdefghijklmnopqrst';
const OTHER = 'zyxwvutsrqponmlkjihg';
const jwt = (payload) => `e30.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.sig`;

test('parseCredentialMode', () => {
  const cases = {
    unset: [undefined, { declared: false, static: false, oidc: false }],
    empty: ['  ', { declared: false }],
    static: ['static', { declared: true, valid: true, static: true, oidc: false }],
    none: ['none', { declared: true, valid: true, static: true, oidc: false, none: true }],
    oidc: ['OIDC', { declared: true, valid: true, static: false, oidc: true }],
    both: ['static, oidc', { declared: true, valid: true, static: true, oidc: true }],
    unknown: ['jwt', { declared: true, valid: false }],
    none_mixed: ['none,oidc', { declared: true, valid: false }],
  };
  for (const [name, [raw, want]] of Object.entries(cases)) {
    assert.deepEqual({ ...parseCredentialMode(raw), ...want }, { ...parseCredentialMode(raw) }, name);
    for (const [k, v] of Object.entries(want)) assert.equal(parseCredentialMode(raw)[k], v, `${name}.${k}`);
  }
});

test('classifyEnvironment treats an unknown VERCEL_TARGET_ENV as custom', () => {
  const cases = {
    off_vercel: [{}, null],
    production: [{ VERCEL_ENV: 'production' }, 'production'],
    preview: [{ VERCEL_ENV: 'preview' }, 'preview'],
    preview_target: [{ VERCEL_ENV: 'preview', VERCEL_TARGET_ENV: 'preview' }, 'preview'],
    custom: [{ VERCEL_ENV: 'preview', VERCEL_TARGET_ENV: 'staging' }, 'custom'],
    development: [{ VERCEL_ENV: 'development' }, 'development'],
  };
  for (const [name, [env, kind]] of Object.entries(cases)) assert.equal(classifyEnvironment(env).kind, kind, name);
  assert.equal(classifyEnvironment({ VERCEL_ENV: 'preview', VERCEL_GIT_COMMIT_REF: 'feat/x' }).git_branch, 'feat/x');
});

test('fingerprints never contain the value and change with it', () => {
  const a = secretFingerprints({ SUPABASE_SERVICE_ROLE_KEY: 'secret-one', POSTGRES_PASSWORD: 'pw' });
  const b = secretFingerprints({ SUPABASE_SERVICE_ROLE_KEY: 'secret-two', POSTGRES_PASSWORD: 'pw' });
  assert.deepEqual(Object.keys(a), ['SUPABASE_SERVICE_ROLE_KEY', 'POSTGRES_PASSWORD']);
  assert.match(a.SUPABASE_SERVICE_ROLE_KEY, /^[0-9a-f]{8}$/);
  assert.notEqual(a.SUPABASE_SERVICE_ROLE_KEY, b.SUPABASE_SERVICE_ROLE_KEY);
  assert.equal(a.POSTGRES_PASSWORD, b.POSTGRES_PASSWORD);
  assert.ok(!JSON.stringify(a).includes('secret-one'));
});

test('parseBaseline and compareRotation', () => {
  assert.equal(parseBaseline(undefined), null);
  assert.equal(parseBaseline('not json'), null);
  assert.equal(parseBaseline('[1]'), null);
  const baseline = parseBaseline('{"A":"11111111","B":"22222222","C":"33333333"}');
  const r = compareRotation(baseline, { A: '11111111', B: '99999999' });
  assert.deepEqual(r.unchanged, ['A']);
  assert.deepEqual(r.missing, ['C']);
  assert.deepEqual(r.rotated, ['B']);
});

test('refOf reads the ref from URLs, pooler users, hosts and JWT claims', () => {
  const cases = {
    url: ['SUPABASE_URL', `https://${REF}.supabase.co`, REF],
    pooler_url: ['POSTGRES_URL', `postgres://postgres.${REF}:pw@aws-0-us-east-1.pooler.supabase.com:6543/postgres`, REF],
    direct_url: ['POSTGRES_URL_NON_POOLING', `postgres://postgres:pw@db.${REF}.supabase.co:5432/postgres`, REF],
    user: ['POSTGRES_USER', `postgres.${REF}`, REF],
    host: ['POSTGRES_HOST', `db.${REF}.supabase.co`, REF],
    bare: ['SUPABASE_PROJECT_REF', REF, REF],
    jwt: ['SUPABASE_ANON_KEY', jwt({ ref: REF, role: 'anon' }), REF],
    jwt_without_ref: ['SUPABASE_ANON_KEY', jwt({ role: 'anon' }), null],
    publishable: ['SUPABASE_ANON_KEY', 'sb_publishable_abc', null],
    unset: ['SUPABASE_URL', undefined, null],
  };
  for (const [name, [var_, value, want]] of Object.entries(cases)) assert.equal(refOf(var_, value), want, name);
});

test('envRefs lists names and refs, never values', () => {
  const refs = envRefs({
    SUPABASE_URL: `https://${REF}.supabase.co`,
    POSTGRES_URL: `postgres://postgres.${OTHER}:hunter2@h.pooler.supabase.com:6543/postgres`,
    OTHER_VAR: `https://${REF}.supabase.co`,
  });
  assert.deepEqual(refs, { SUPABASE_URL: REF, POSTGRES_URL: OTHER });
  assert.ok(!JSON.stringify(refs).includes('hunter2'));
});
