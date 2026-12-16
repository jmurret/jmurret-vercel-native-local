const test = require('node:test');
const assert = require('node:assert/strict');
const { fetchJwks, probeSurfaces, sampleDisruption, httpAccepted } = require('../rotation-probes');
const { fakeRealtime } = require('./helpers');

const res = (status, body, headers = {}) => new Response(typeof body === 'string' ? body : JSON.stringify(body), { status, headers });

test('fetchJwks reads the kids, the cache headers, and asks for no cache', async () => {
  let init;
  const r = await fetchJwks('https://integrations.vercel.com/oac_x', {
    fetchImpl: async (url, i) => { init = { url, ...i }; return res(200, { keys: [{ kid: 'A' }, { kid: 'B' }] }, { 'cache-control': 'public, max-age=300', 'x-vercel-cache': 'HIT' }); },
  });
  assert.equal(init.url, 'https://integrations.vercel.com/oac_x/jwks.json');
  assert.equal(init.cache, 'no-store');
  assert.deepEqual(r, { ok: true, status: 200, cache_control: 'public, max-age=300', vercel_cache: 'HIT', kids: ['A', 'B'] });
});

test('fetchJwks counts a challenge page, an empty key list, a 5xx and a network error as failed refreshes', async () => {
  for (const [label, make] of [
    ['403 html', () => res(403, '<html>Vercel Security Checkpoint</html>', { 'x-vercel-mitigated': 'challenge' })],
    ['200 empty', () => res(200, { keys: [] })],
    ['200 html', () => res(200, '<html></html>')],
    ['503', () => res(503, 'down')],
  ]) {
    const r = await fetchJwks('https://i', { fetchImpl: async () => make() });
    assert.equal(r.ok, false, label);
    assert.deepEqual(r.kids, [], label);
  }
  const net = await fetchJwks('https://i', { fetchImpl: async () => { throw new Error('ECONNRESET'); } });
  assert.equal(net.ok, false);
  assert.match(net.error, /ECONNRESET/);
});

test('httpAccepted: 2xx accepted, 400/401/403 refused, the rest inconclusive', () => {
  assert.equal(httpAccepted(200), true);
  for (const s of [400, 401, 403]) assert.equal(httpAccepted(s), false);
  for (const s of [404, 429, 502, null]) assert.equal(httpAccepted(s), null);
});

const TOKEN = 'a.b.c';
const JIT = 'd.e.f';
function probeDeps({ rest = 200, storage = 200, realtime = 'SUBSCRIBED', exchange = { status: 200, has_access_token: true }, login = { current_user: 'postgres' } } = {}) {
  const seen = { fetch: [], login: [], exchange: [], join: [] };
  return {
    seen,
    deps: {
      baseUrl: 'https://abc.supabase.co', apikey: 'pub',
      fetchImpl: async (url, init) => { seen.fetch.push({ url, auth: init.headers.Authorization }); return res(url.includes('/rest/') ? rest : storage, '[]'); },
      login: async (t) => { seen.login.push(t); return login; },
      exchange: async (p) => { seen.exchange.push(p); return exchange; },
      join: async (t) => { seen.join.push(t); return { status: realtime }; },
    },
  };
}

test('probeSurfaces judges each surface and sends each token to the right ones', async () => {
  const p = probeDeps();
  const out = await probeSurfaces({ token: TOKEN, jitToken: JIT }, p.deps);
  assert.deepEqual(Object.keys(out), ['jit', 'rest', 'storage', 'realtime', 'exchange']);
  assert.ok(Object.values(out).every((r) => r.accepted === true));
  assert.deepEqual(p.seen.login, [JIT]);
  assert.deepEqual(p.seen.join, [TOKEN]);
  assert.deepEqual(p.seen.exchange, [{ subject_token: TOKEN }]);
  assert.ok(p.seen.fetch.every((f) => f.auth === `Bearer ${TOKEN}`));
  assert.ok(!JSON.stringify(out).includes(TOKEN));
});

test('probeSurfaces: refusals are false, anything else is inconclusive, and a null token leaves its surfaces out', async () => {
  const p = probeDeps({
    rest: 401, storage: 502, realtime: 'CHANNEL_ERROR',
    exchange: { status: 400, error_code: 'invalid_grant' },
    login: { error: 'password authentication failed for user "postgres"', code: '28P01' },
  });
  const out = await probeSurfaces({ token: TOKEN, jitToken: JIT }, p.deps);
  assert.deepEqual([out.jit.accepted, out.rest.accepted, out.storage.accepted, out.realtime.accepted, out.exchange.accepted], [false, false, null, false, false]);
  const timeout = await probeSurfaces({ token: null, jitToken: JIT }, probeDeps({ login: { error: 'timeout expired' } }).deps);
  assert.deepEqual(timeout, { jit: { accepted: null, code: null } });
  const rate = await probeSurfaces({ token: TOKEN, jitToken: null }, probeDeps({ exchange: { status: 429, error_code: 'temporarily_unavailable' } }).deps);
  assert.equal(rate.exchange.accepted, null);
  assert.equal(rate.jit, undefined);
});

function clock() {
  let t = 0;
  return { now: () => t, sleep: async (ms) => { t += ms; } };
}

test('sampleDisruption counts requests and 5xx, and is ok at the end when the last 3 succeed', async () => {
  const c = clock();
  let n = 0;
  const rt = fakeRealtime(() => ({ status: 'SUBSCRIBED' }));
  const r = await sampleDisruption(TOKEN, {
    baseUrl: 'https://abc.supabase.co', apikey: 'pub', ...c, durationMs: 10_000, everyMs: 1000, createClientImpl: rt.createClientImpl,
    fetchImpl: async () => res(++n <= 2 ? 503 : 200, '[]'),
  });
  assert.equal(r.requests, 10);
  assert.equal(r.errors, 2);
  assert.equal(r.socket_closes, 0);
  assert.equal(r.ok_at_end, true);
  assert.equal(rt.clients[0].token, TOKEN);
  assert.equal(rt.clients[0].disconnected, 1);
});

test('sampleDisruption is not ok at the end while requests still fail, or when the socket joined and then closed', async () => {
  const failing = await sampleDisruption(TOKEN, {
    baseUrl: 'https://abc.supabase.co', apikey: 'pub', ...clock(), durationMs: 5000, createClientImpl: fakeRealtime().createClientImpl,
    fetchImpl: async () => res(502, 'bad'),
  });
  assert.equal(failing.errors, 5);
  assert.equal(failing.ok_at_end, false);
  let callback;
  const closing = {
    realtime: { setAuth: async () => {}, disconnect: () => {} },
    channel: () => ({ subscribe: (cb) => { callback = cb; cb('SUBSCRIBED'); } }),
    removeAllChannels: async () => {},
  };
  const c = clock();
  const r = await sampleDisruption(TOKEN, {
    baseUrl: 'https://abc.supabase.co', apikey: 'pub', ...c, durationMs: 4000, createClientImpl: () => closing,
    fetchImpl: async () => { if (c.now() === 2000) callback('CLOSED'); return res(200, '[]'); },
  });
  assert.equal(r.socket_closes, 1);
  assert.equal(r.socket_joined, true);
  assert.equal(r.ok_at_end, false);
});

// realtime-js reports CLOSED to the subscribe callback when a channel is unsubscribed, which removeAllChannels does.
function teardownReportsClosed() {
  const state = { callback: null };
  const client = {
    realtime: { setAuth: async () => {}, disconnect: () => {} },
    channel: () => ({ subscribe: (cb) => { state.callback = cb; cb('SUBSCRIBED'); } }),
    removeAllChannels: async () => { state.callback('CLOSED'); },
  };
  return { state, createClientImpl: () => client };
}

test('sampleDisruption does not count its own teardown as a socket close', async () => {
  const rt = teardownReportsClosed();
  const r = await sampleDisruption(TOKEN, {
    baseUrl: 'https://abc.supabase.co', apikey: 'pub', ...clock(), durationMs: 4000, createClientImpl: rt.createClientImpl,
    fetchImpl: async () => res(200, '[]'),
  });
  assert.equal(r.socket_joined, true);
  assert.equal(r.socket_closes, 0);
  assert.equal(r.ok_at_end, true);
});

test('sampleDisruption counts a close during the sample once, not again at teardown', async () => {
  const rt = teardownReportsClosed();
  const c = clock();
  const r = await sampleDisruption(TOKEN, {
    baseUrl: 'https://abc.supabase.co', apikey: 'pub', ...c, durationMs: 4000, createClientImpl: rt.createClientImpl,
    fetchImpl: async () => { if (c.now() === 1000) rt.state.callback('CLOSED'); return res(200, '[]'); },
  });
  assert.equal(r.socket_closes, 1);
  assert.equal(r.ok_at_end, false);
});

test('sampleDisruption treats a socket that never joined as unknown: only the requests count', async () => {
  const r = await sampleDisruption(TOKEN, {
    baseUrl: 'https://abc.supabase.co', apikey: 'pub', ...clock(), durationMs: 3000,
    createClientImpl: () => { throw new Error('no WebSocket'); },
    fetchImpl: async () => res(200, '[]'),
  });
  assert.equal(r.socket_joined, false);
  assert.equal(r.ok_at_end, true);
});
