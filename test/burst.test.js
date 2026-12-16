const test = require('node:test');
const assert = require('node:assert/strict');
const { runBurst } = require('../burst');
const { check } = require('./helpers');

const LIMITED = { status: 429, error_code: 'temporarily_unavailable', ms: 3 };

// A fake exchange: the project limit trips after `projectLimit` valid calls in the window, the per-address limit after `ipLimit` random-ref calls.
function harness({ projectLimit = 60, ipLimit = 600, kid = () => ({ status: 400, error_code: 'invalid_grant', ms: 10 }) } = {}) {
  let ms = 0;
  let projectCalls = 0;
  let ipCalls = 0;
  const calls = [];
  const exchange = async (params, ref) => {
    calls.push({ params, ref });
    if (params.subject_token.startsWith('kid:')) return kid();
    if (ref) {
      ipCalls += 1;
      return ipCalls > ipLimit ? LIMITED : { status: 404, error_code: null, ms: 4 };
    }
    projectCalls += 1;
    return projectCalls > projectLimit ? LIMITED : { status: 200, error_code: null, ms: 8 };
  };
  const clock = { now: () => ms, sleep: async (d) => { ms += d; } };
  return { exchange, calls, clock, run: (extra = {}) => runBurst({ exchange, subjectToken: 'subject', randomRef: () => 'zyxwvutsrqponmlkjihg', randomKidToken: (t) => `kid:${t}`, ...clock, ...extra }) };
}

test('X-08 passes when the project limit trips after 60 and the per-address limit trips for random refs', async () => {
  const h = harness();
  const burst = await h.run();
  assert.equal(burst.project_limit.limit_at, 61);
  assert.ok(burst.ip_limit.limit_at > 600);
  const r = await check('burst_exchange_rate_limit', { data: { burst }, ctx: {} });
  assert.equal(r.status, 'pass', r.detail);
  assert.deepEqual(r.matrix, ['X-08']);
});

test('X-08 fails when 70 exchanges are not limited, and warns when the per-address limit never trips', async () => {
  const none = await harness({ projectLimit: 1000 }).run();
  assert.equal((await check('burst_exchange_rate_limit', { data: { burst: none }, ctx: {} })).status, 'fail');
  const noIp = await harness({ ipLimit: 100_000 }).run();
  assert.equal(noIp.ip_limit.limit_at, null);
  assert.equal(noIp.ip_limit.sent, 650);
  assert.equal((await check('burst_exchange_rate_limit', { data: { burst: noIp }, ctx: {} })).status, 'warn');
});

test('X-08 is inconclusive when the first exchange is already limited', async () => {
  const burst = await harness({ projectLimit: 0 }).run();
  assert.equal((await check('burst_exchange_rate_limit', { data: { burst }, ctx: {} })).status, 'warn');
});

test('the kid calls come first and the run waits for the window before X-08', async () => {
  const h = harness();
  const events = [];
  await h.run({ emit: (e) => events.push(e.phase) });
  assert.deepEqual(events.slice(0, 3), ['unknown_kid', 'waiting', 'project_limit']);
  assert.ok(h.calls.slice(0, 30).every((c) => c.params.subject_token.startsWith('kid:')));
});

test('X-09 passes for invalid_grant, fails on a 5xx, warns when latency grows', async () => {
  const ok = await harness().run();
  const pass = await check('burst_unknown_kid', { data: { burst: ok }, ctx: {} });
  assert.equal(pass.status, 'pass', pass.detail);
  assert.match(pass.detail, /server logs/);
  let n = 0;
  const bad = await harness({ kid: () => ({ status: ++n === 7 ? 502 : 400, error_code: 'invalid_grant', ms: 10 }) }).run();
  assert.equal((await check('burst_unknown_kid', { data: { burst: bad }, ctx: {} })).status, 'fail');
  let m = 0;
  const slow = await harness({ kid: () => ({ status: 400, error_code: 'invalid_grant', ms: ++m > 5 ? 900 : 100 }) }).run();
  assert.equal((await check('burst_unknown_kid', { data: { burst: slow }, ctx: {} })).status, 'warn');
  const accepted = await harness({ kid: () => ({ status: 200, error_code: null, ms: 10 }) }).run();
  assert.equal((await check('burst_unknown_kid', { data: { burst: accepted }, ctx: {} })).status, 'fail');
});

test('without the burst the checks skip with the instruction to run it', async () => {
  for (const id of ['burst_exchange_rate_limit', 'burst_unknown_kid']) {
    const r = await check(id, { data: {}, ctx: {} });
    assert.equal(r.status, 'skip');
    assert.match(r.detail, /Run burst/);
  }
});

// ---- K-10: 100 JIT requests with random kid values ----
const jitHarness = (answer = () => ({ status: 403, ms: 10 }), step = 5) => {
  let t = 0;
  const calls = [];
  const requestJit = async (token) => { calls.push(token); t += step; return answer(token, calls.length); };
  return { calls, requestJit, now: () => t };
};

async function jitBurst(answer, step) {
  const j = jitHarness(answer, step);
  const h = harness();
  const burst = await h.run({ requestJit: j.requestJit, jitToken: 'jit', now: j.now, emit: () => {}, sleep: async () => {} });
  return { burst, j, h };
}

test('K-10 sends 100 JIT requests with random kids, before the X-09 calls, and passes on all 403s', async () => {
  const events = [];
  const j = jitHarness();
  const h = harness();
  const burst = await h.run({ requestJit: j.requestJit, jitToken: 'jit', emit: (e) => events.push(e.phase) });
  assert.equal(j.calls.length, 100);
  assert.ok(j.calls.every((t) => t === 'kid:jit'));
  assert.equal(events[0], 'jit_unknown_kid');
  assert.equal(burst.jit_unknown_kid.calls.length, 100);
  const r = await check('burst_jit_unknown_kid', { data: { burst: { ...burst, jit_unknown_kid: { ...burst.jit_unknown_kid, elapsed_ms: 4000 } } }, ctx: {} });
  assert.equal(r.status, 'pass', r.detail);
  assert.deepEqual(r.matrix, ['K-10']);
  assert.match(r.detail, /mgmt-api logs/);
});

test('K-10 fails on a 200 or a 5xx, and on a 4xx that is not 403', async () => {
  for (const [label, answer, expected] of [
    ['accepted', () => ({ status: 200, ms: 10 }), 'fail'],
    ['5xx', (_t, n) => ({ status: n === 7 ? 502 : 403, ms: 10 }), 'fail'],
    ['401', (_t, n) => ({ status: n === 3 ? 401 : 403, ms: 10 }), 'fail'],
    ['rate limited', (_t, n) => ({ status: n === 3 ? 429 : 403, ms: 10 }), 'warn'],
  ]) {
    const { burst } = await jitBurst(answer);
    const r = await check('burst_jit_unknown_kid', { data: { burst: { ...burst, jit_unknown_kid: { ...burst.jit_unknown_kid, elapsed_ms: 1000 } } }, ctx: {} });
    assert.equal(r.status, expected, label);
  }
});

test('K-10 warns when the 100 requests took longer than 10 s or the latency grows', async () => {
  const { burst: slowWindow } = await jitBurst(() => ({ status: 403, ms: 10 }));
  slowWindow.jit_unknown_kid.elapsed_ms = 25_000;
  assert.equal((await check('burst_jit_unknown_kid', { data: { burst: slowWindow }, ctx: {} })).status, 'warn');
  const { burst: slow } = await jitBurst((_t, n) => ({ status: 403, ms: n > 5 ? 900 : 100 }));
  slow.jit_unknown_kid.elapsed_ms = 1000;
  assert.equal((await check('burst_jit_unknown_kid', { data: { burst: slow }, ctx: {} })).status, 'warn');
});

test('K-10 skips without a JIT token, without the burst, and its row is not manual', async () => {
  const burst = await harness().run();
  assert.deepEqual(burst.jit_unknown_kid, { skipped: 'no JIT resource token' });
  assert.equal((await check('burst_jit_unknown_kid', { data: { burst }, ctx: {} })).status, 'skip');
  const none = await check('burst_jit_unknown_kid', { data: {}, ctx: {} });
  assert.equal(none.status, 'skip');
  assert.match(none.detail, /Run burst/);
});
