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
