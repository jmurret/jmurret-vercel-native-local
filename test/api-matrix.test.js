const test = require('node:test');
const assert = require('node:assert/strict');
const { restAndGraphql, storageRoundTrip, s3ListBuckets, realtimeChanges, runApiProbes } = require('../api-probes');
const { oidcData, check } = require('./helpers');

const BASE = 'https://abcdefghijklmnopqrst.supabase.co';
const ROWS = [{ id: 1, name: 'Canada' }, { id: 2, name: 'Japan' }];
const reply = (status, body, headers = {}) => ({
  status,
  headers: { get: (n) => headers[n.toLowerCase()] ?? null },
  text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
});
const base = (fetchImpl) => ({ baseUrl: BASE, apikey: 'pub', variant: 'v1', fetchImpl });

test('API-01 matches REST and GraphQL rows against the exchanged-token reference', async () => {
  const fetchImpl = async (url, init) => {
    if (url.includes('/graphql/v1')) return reply(200, { data: { countriesCollection: { edges: ROWS.map((node) => ({ node })) } } });
    return reply(200, ROWS);
  };
  const r = await restAndGraphql(base(fetchImpl), 'res', 'exch');
  assert.deepEqual(r.matches_reference, { rest: true, graphql: true });
  assert.equal(r.rest.row_count, 2);
  const diff = await restAndGraphql(base(async (url, init) => (init.headers.Authorization === 'Bearer exch' ? reply(200, [ROWS[0]]) : reply(200, ROWS))), 'res', 'exch');
  assert.equal(diff.matches_reference.rest, false);
});

test('API-02 uploads, downloads the same bytes and deletes', async () => {
  const store = {};
  const fetchImpl = async (url, init) => {
    const path = new URL(url).pathname;
    if (init.method === 'POST' && path.includes('/object/list/')) return reply(200, []);
    if (init.method === 'POST') { store[path] = init.body; return reply(200, { Key: path }); }
    if (init.method === 'DELETE') return reply(200, { message: 'ok' });
    return reply(200, store[path.replace('/authenticated', '')]);
  };
  const r = await storageRoundTrip(base(fetchImpl), 'res');
  assert.equal(r.download.matches, true);
  assert.equal(r.delete.status, 200);
});

test('API-03 signs a ListBuckets request and counts buckets; skips without the legacy key or region', async () => {
  let seen;
  const xml = '<ListAllMyBucketsResult><Buckets><Bucket><Name>a</Name></Bucket><Bucket><Name>b</Name></Bucket></Buckets></ListAllMyBucketsResult>';
  const fetchImpl = async (url, init) => { seen = { url, headers: init.headers }; return reply(200, xml); };
  const r = await s3ListBuckets({ baseUrl: BASE, ref: 'abcdefghijklmnopqrst', s3Key: 'legacy', token: 'res', region: 'us-east-1', fetchImpl });
  assert.equal(r.status, 200);
  assert.equal(r.bucket_count, 2);
  assert.match(seen.headers.authorization, /Credential=abcdefghijklmnopqrst\//);
  assert.equal(seen.headers['x-amz-security-token'], 'res');
  assert.match((await s3ListBuckets({ baseUrl: BASE, ref: 'r', token: 't', region: 'x' })).skipped, /SUPABASE_ANON_KEY/);
  assert.match((await s3ListBuckets({ baseUrl: BASE, ref: 'r', s3Key: 'k', token: 't' })).skipped, /region/);
  const denied = await s3ListBuckets({ baseUrl: BASE, ref: 'r', s3Key: 'k', token: 'tok', region: 'us-east-1', fetchImpl: async () => reply(403, '<Error><Code>AccessDenied</Code><Message>bad tok</Message></Error>') });
  assert.equal(denied.error, 'AccessDenied: bad <redacted>');
});

function fakeRealtime({ status = 'SUBSCRIBED', event = true } = {}) {
  return () => {
    let onChange;
    return {
      realtime: { setAuth: async () => {}, disconnect() {} },
      removeAllChannels: async () => {},
      channel: () => ({
        on(_t, _f, cb) { onChange = cb; return this; },
        subscribe(cb) { setImmediate(async () => { await cb(status); if (event && status === 'SUBSCRIBED') setImmediate(() => onChange({})); }); },
      }),
    };
  };
}
const restFetch = async (url, init) => (init.method === 'POST' ? reply(201, [{ id: 7 }]) : reply(204, ''));

test('API-04 joins, inserts and receives the change; reports a channel error and a missing event', async () => {
  const ok = await realtimeChanges({ baseUrl: BASE, apikey: 'pub', token: 'res', fetchImpl: restFetch, createClientImpl: fakeRealtime() });
  assert.deepEqual([ok.subscribed, ok.received], [true, true]);
  const err = await realtimeChanges({ baseUrl: BASE, apikey: 'pub', token: 'res', fetchImpl: restFetch, createClientImpl: fakeRealtime({ status: 'CHANNEL_ERROR' }) });
  assert.match(err.error, /CHANNEL_ERROR/);
  const quiet = await realtimeChanges({ baseUrl: BASE, apikey: 'pub', token: 'res', fetchImpl: restFetch, createClientImpl: fakeRealtime({ event: false }), timeoutMs: 30 });
  assert.equal(quiet.subscribed, true);
  assert.match(quiet.error, /within 30 ms/);
});

test('runApiProbes skips without a token', async () => {
  assert.match((await runApiProbes({ baseUrl: BASE })).skipped, /no resource token/);
});

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const ctx = { resourceToken: `${b64({ alg: 'RS256' })}.${b64({ sub: 'x' })}.sig` };
const withApi = (api_matrix) => oidcData({ api_matrix });
const okStep = { status: 200, ms: 1 };

test('API-01 check: pass, fail on a row mismatch, warn without the reference', async () => {
  const good = { rest: { ...okStep, row_count: 2 }, graphql: { ...okStep, row_count: 2 }, reference: { ...okStep, row_count: 2 }, matches_reference: { rest: true, graphql: true } };
  const run = (r) => check('api_rest_graphql_rows', { data: withApi({ rest_graphql: r }), ctx });
  assert.equal((await run(good)).status, 'pass');
  const diff = await run({ ...good, matches_reference: { rest: true, graphql: false } });
  assert.equal(diff.status, 'fail');
  assert.match(diff.detail, /GraphQL rows differ/);
  assert.equal((await run({ ...good, reference: { skipped: 'no exchanged token' }, matches_reference: { rest: null, graphql: null } })).status, 'warn');
  assert.equal((await run({ ...good, graphql: { status: 400, error: 'bad' } })).status, 'fail');
});

test('API-02 check: fails on a byte mismatch or a failed step', async () => {
  const good = { list: okStep, upload: okStep, download: { ...okStep, matches: true }, delete: okStep };
  const run = (r) => check('api_storage_round_trip', { data: withApi({ storage_round_trip: r }), ctx });
  assert.equal((await run(good)).status, 'pass');
  assert.match((await run({ ...good, download: { ...okStep, matches: false } })).detail, /bytes differ/);
  const missing = await run({ list: { status: 404, error: 'Bucket not found' } });
  assert.equal(missing.status, 'fail');
  assert.match(missing.detail, /migrations/);
});

test('API-03 check: warns without the legacy key, fails on a rejection', async () => {
  const run = (r) => check('api_storage_s3', { data: withApi({ s3: r }), ctx });
  assert.equal((await run({ status: 200, region: 'us-east-1', bucket_count: 1 })).status, 'pass');
  assert.equal((await run({ skipped: 'SUPABASE_ANON_KEY is not set' })).status, 'warn');
  assert.equal((await run({ status: 403, region: 'us-east-1', error: 'AccessDenied: x' })).status, 'fail');
});

test('API-04 check: pass, warn on timeout, fail on a channel error', async () => {
  const run = (r) => check('api_realtime_postgres_changes', { data: withApi({ realtime: r }), ctx });
  assert.equal((await run({ subscribed: true, received: true, ms: 100 })).status, 'pass');
  assert.equal((await run({ subscribed: true, received: false, error: 'no change event within 8000 ms' })).status, 'warn');
  assert.equal((await run({ subscribed: false, received: false, error: 'CHANNEL_ERROR: Unauthorized' })).status, 'fail');
});
