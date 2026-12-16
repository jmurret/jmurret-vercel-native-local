const test = require('node:test');
const assert = require('node:assert/strict');
const { startWatch, watchLeg, nextDelayS, isDone, rotationResult, compactLegs, parseAcceptWithin, clampHours } = require('../rotation');
const { check } = require('./helpers');

const ISS = 'https://integrations.vercel.com/oac_test';
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (kid, exp, extra = {}) => `${b64({ alg: 'RS256', kid })}.${b64({ iss: ISS, iat: exp - 900, exp, ...extra })}.sig`;
const OK = { accepted: true, status: 200 };
const NO = { accepted: false, status: 401 };
const all = (r) => ({ jit: r, rest: r, storage: r, realtime: r, exchange: r });

// A scripted timeline. `signing(t)` is the kid Vercel signs with at second t, `jwks(t)` the kids it publishes, and
// `accepts(kid, surface, t)` whether a surface accepts a token with that kid.
function harness({ signing, jwks, accepts = () => true, sampleAt = () => ({ requests: 20, errors: 0, socket_closes: 0, ok_at_end: true }), mintFails = () => false }) {
  let t = 0;
  const calls = { mint: [], probe: [], fetchJwks: 0 };
  const nowMs = () => 1_700_000_000_000 + t * 1000;
  const mint = async (kind) => {
    calls.mint.push(kind);
    if (mintFails(t)) throw new Error('mint failed: 500');
    return jwt(signing(t), Math.floor(nowMs() / 1000) + 900);
  };
  const fetchJwks = async () => {
    calls.fetchJwks += 1;
    return { ok: true, status: 200, kids: jwks(t), cache_control: 'public, max-age=300', vercel_cache: 'HIT' };
  };
  const probe = async ({ token, jitToken }) => {
    const out = {};
    for (const surface of ['jit', 'rest', 'storage', 'realtime', 'exchange']) {
      const tok = surface === 'jit' ? jitToken : token;
      if (!tok) continue;
      const kid = JSON.parse(Buffer.from(tok.split('.')[0], 'base64url')).kid;
      const verdict = accepts(kid, surface, t);
      out[surface] = verdict === null ? { accepted: null } : { accepted: verdict, status: verdict ? 200 : 401 };
    }
    calls.probe.push({ t, out });
    return out;
  };
  const sample = async () => sampleAt(t);
  const deps = { mint, fetchJwks, probe, sample, now: nowMs };
  return {
    calls, deps, at: (s) => { t = s; },
    // Runs legs every `step` seconds until `until`.
    async run({ until, step = 30 }) {
      let state = await startWatch(deps);
      const legs = [];
      for (t = step; t <= until; t += step) {
        const r = await watchLeg(state, deps);
        state = r.state;
        legs.push(r.leg);
      }
      return { state, legs, result: rotationResult({ state, legs }) };
    },
  };
}

// Vercel publishes B at 300 s, signs with B from 1200 s, and drops A from the JWKS at 1500 s.
const SCHEDULE = {
  signing: (t) => (t >= 1200 ? 'B' : 'A'),
  jwks: (t) => (t >= 1500 ? ['B'] : t >= 300 ? ['A', 'B'] : ['A']),
};
const data = (rotation) => ({ rotation });
const run = (id, rotation, env = {}) => check(id, { data: data(rotation), ctx: {}, env });

test('a full rotation (publish, sign, remove) passes every K check', async () => {
  const h = harness({ ...SCHEDULE, accepts: (kid, _s, t) => !(kid === 'A' && t >= 1500) });
  const { result } = await h.run({ until: 1800 });
  assert.deepEqual(result.events, { published_at_s: 300, activated_at_s: 1200, removed_at_s: 1500 });
  assert.equal(result.new_kid, 'B');
  for (const [id, row] of [['rotation_publish_no_impact', 'K-01'], ['rotation_new_kid_accepted', 'K-02'], ['rotation_removed_kid_refused', 'K-03'], ['rotation_activation_latency', 'K-04'], ['rotation_service_disruption', 'K-07']]) {
    const r = await run(id, result);
    assert.equal(r.status, 'pass', `${id}: ${r.detail}`);
    assert.deepEqual(r.matrix, [row]);
  }
});

test('the checks skip until the watcher has run, and skip what did not happen', async () => {
  for (const id of ['rotation_publish_no_impact', 'rotation_new_kid_accepted', 'rotation_removed_kid_refused', 'rotation_activation_latency', 'rotation_service_disruption']) {
    const none = await check(id, { data: {}, ctx: {} });
    assert.equal(none.status, 'skip');
    assert.match(none.detail, /Watch rotation/);
  }
  const h = harness({ signing: () => 'A', jwks: () => ['A'] });
  const { result } = await h.run({ until: 300 });
  for (const id of ['rotation_publish_no_impact', 'rotation_new_kid_accepted', 'rotation_removed_kid_refused', 'rotation_activation_latency', 'rotation_service_disruption']) {
    assert.equal((await run(id, result)).status, 'skip', id);
  }
});

test('K-01 fails when a surface refuses while the new key is only published', async () => {
  const h = harness({ ...SCHEDULE, accepts: (_k, surface, t) => !(surface === 'storage' && t >= 600 && t < 660) });
  const { result } = await h.run({ until: 1300 });
  const r = await run('rotation_publish_no_impact', result);
  assert.equal(r.status, 'fail');
  assert.match(r.detail, /storage/);
});

test('K-01 warns when an answer was inconclusive, and when publish and signing happen in one check', async () => {
  const h = harness({ ...SCHEDULE, accepts: (_k, surface, t) => (surface === 'realtime' && t === 600 ? null : true) });
  assert.equal((await run('rotation_publish_no_impact', (await h.run({ until: 1300 })).result)).status, 'warn');
  const jump = harness({ signing: (t) => (t >= 300 ? 'B' : 'A'), jwks: (t) => (t >= 300 ? ['A', 'B'] : ['A']) });
  const { result } = await jump.run({ until: 600 });
  assert.equal(result.phase_legs.published, 0);
  assert.equal((await run('rotation_publish_no_impact', result)).status, 'warn');
});

test('K-04 warns when REST accepts the new kid only after 400 s, and K-02 fails on the refusals', async () => {
  const h = harness({ ...SCHEDULE, accepts: (kid, surface, t) => !(kid === 'B' && surface === 'rest' && t < 1620) });
  const { result } = await h.run({ until: 1800 });
  assert.equal(result.first_accept.rest, 1620);
  const k4 = await run('rotation_activation_latency', result);
  assert.equal(k4.status, 'warn');
  assert.match(k4.detail, /rest: accepted 420 s/);
  assert.equal((await run('rotation_new_kid_accepted', result)).status, 'fail');
  // A looser bar passes K-04.
  assert.equal((await run('rotation_activation_latency', result, { ROTATION_ACCEPT_WITHIN_S: '600' })).status, 'pass');
});

test('K-02 and K-04 fail when a surface never accepts the new kid', async () => {
  const h = harness({ ...SCHEDULE, accepts: (kid, surface) => !(kid === 'B' && surface === 'realtime') });
  const { result } = await h.run({ until: 1800 });
  assert.equal((await run('rotation_new_kid_accepted', result)).status, 'fail');
  const k4 = await run('rotation_activation_latency', result);
  assert.equal(k4.status, 'fail');
  assert.match(k4.detail, /realtime: never accepted/);
});

test('K-04 fails when JIT is slow past the max-age, warns when slightly late, and is inconclusive on a short run', async () => {
  const slowJit = (until) => harness({ ...SCHEDULE, accepts: (kid, surface, t) => !(kid === 'B' && surface === 'jit' && t < until) });
  assert.equal((await run('rotation_activation_latency', (await slowJit(1260).run({ until: 1800 })).result)).status, 'warn');
  assert.equal((await run('rotation_activation_latency', (await slowJit(1620).run({ until: 1800 })).result)).status, 'fail');
  const short = harness({ ...SCHEDULE, accepts: (kid, surface) => !(kid === 'B' && surface === 'rest') });
  const { result } = await short.run({ until: 1260 });
  const r = await run('rotation_activation_latency', result);
  assert.equal(r.status, 'warn');
  assert.match(r.detail, /not accepted yet/);
});

test('K-03 skips when the held token had expired before the old key was removed', async () => {
  const h = harness({ signing: (t) => (t >= 300 ? 'B' : 'A'), jwks: (t) => (t >= 1500 ? ['B'] : ['A', 'B']), accepts: (kid, _s, t) => !(kid === 'A' && t >= 1500) });
  const { result } = await h.run({ until: 1800 });
  assert.equal(result.held_valid_at_removal, false);
  const r = await run('rotation_removed_kid_refused', result);
  assert.equal(r.status, 'skip');
  assert.match(r.detail, /grace period of 10 minutes or less/);
});

test('K-03 fails when the old kid is still accepted past the limit, and warns when a service is refused late', async () => {
  const stillAccepted = harness({ signing: (t) => (t >= 1200 ? 'B' : 'A'), jwks: (t) => (t >= 1500 ? ['B'] : t >= 300 ? ['A', 'B'] : ['A']), accepts: () => true });
  const { result } = await stillAccepted.run({ until: 2100 });
  const failed = await run('rotation_removed_kid_refused', result);
  assert.equal(failed.status, 'fail');
  const slowRest = harness({ ...SCHEDULE, accepts: (kid, surface, t) => !(kid === 'A' && t >= 1500 && !(surface === 'rest' && t < 1860)) });
  const slow = await run('rotation_removed_kid_refused', (await slowRest.run({ until: 2100 })).result);
  assert.equal(slow.status, 'warn', slow.detail);
  assert.match(slow.detail, /rest: refused 360 s after the removal/);
});

test('K-03 passes a service that is refused within a looser bar, and fails one never refused in the window', async () => {
  const late = harness({ ...SCHEDULE, accepts: (kid, surface, t) => !(kid === 'A' && t >= 1500 && !(surface === 'rest' && t < 1830)) });
  const { result } = await late.run({ until: 2040 });
  assert.equal((await run('rotation_removed_kid_refused', result, { ROTATION_ACCEPT_WITHIN_S: '600' })).status, 'pass');
  const never = harness({ ...SCHEDULE, accepts: (kid, surface, t) => !(kid === 'A' && t >= 1500 && surface !== 'rest') });
  const r = await run('rotation_removed_kid_refused', (await never.run({ until: 2040 })).result);
  assert.equal(r.status, 'fail');
  assert.match(r.detail, /rest: still accepted/);
});

test('K-07 passes without errors, warns when errors recover, fails when they do not', async () => {
  const quiet = await harness(SCHEDULE).run({ until: 1800 });
  assert.equal((await run('rotation_service_disruption', quiet.result)).status, 'pass');
  const recovered = await harness({ ...SCHEDULE, sampleAt: (t) => (t === 1230 ? { requests: 20, errors: 4, socket_closes: 1, ok_at_end: true } : { requests: 20, errors: 0, socket_closes: 0, ok_at_end: true }) }).run({ until: 1800 });
  const warned = await run('rotation_service_disruption', recovered.result);
  assert.equal(warned.status, 'warn');
  assert.match(warned.detail, /CTRL-2244/);
  const stuck = await harness({ ...SCHEDULE, sampleAt: (t) => (t >= 1230 ? { requests: 20, errors: 20, socket_closes: 1, ok_at_end: false } : { requests: 20, errors: 0, socket_closes: 0, ok_at_end: true }) }).run({ until: 1800 });
  assert.equal((await run('rotation_service_disruption', stuck.result)).status, 'fail');
  // A bad leg followed by a clean one recovers; a clean leg that is not ok at the end does not.
  const flaky = await harness({ ...SCHEDULE, sampleAt: (t) => (t === 1230 ? { requests: 20, errors: 2, socket_closes: 0, ok_at_end: true } : t === 1260 ? { requests: 20, errors: 0, socket_closes: 0, ok_at_end: false } : { requests: 20, errors: 0, socket_closes: 0, ok_at_end: true }) }).run({ until: 1800 });
  assert.equal(flaky.state.sampling.ok_since_last_bad, false);
});

test('legs mint fresh tokens, the held token is the last one signed with the old kid, and no token is in the result', async () => {
  const h = harness({ ...SCHEDULE, accepts: (kid, _s, t) => !(kid === 'A' && t >= 1500) });
  const { state, result } = await h.run({ until: 1800 });
  assert.ok(h.calls.mint.length >= 2 * 60);
  assert.equal(JSON.parse(Buffer.from(state.held.default.token.split('.')[0], 'base64url')).kid, 'A');
  assert.ok(state.held.default.exp * 1000 <= 1_700_000_000_000 + (1200 + 900) * 1000);
  const text = JSON.stringify(result);
  assert.ok(!text.includes(state.held.default.token) && !text.includes('.sig'));
  // Held probes start only once Vercel signs with the new key.
  assert.ok(h.calls.probe.filter((p) => p.t < 1200).every((p) => Object.keys(p.out).length === 5));
});

test('a failed mint is a result, and the JWKS events are still seen', async () => {
  const h = harness({ ...SCHEDULE, mintFails: (t) => t >= 300 && t < 600 });
  const { result, legs } = await h.run({ until: 900 });
  assert.ok(legs.some((l) => /mint failed/.test(l.error ?? '')));
  assert.equal(result.events.published_at_s, 300);
});

test('pacing: slow until an event, fast for 20 minutes after, slow again; the run ends 20 minutes after the removal or at the limit', async () => {
  const state = (over) => ({ published_at_s: null, activated_at_s: null, removed_at_s: null, last_leg_at_s: 0, ...over });
  assert.equal(nextDelayS(state({ last_leg_at_s: 600 })), 120);
  assert.equal(nextDelayS(state({ published_at_s: 300, last_leg_at_s: 600 })), 30);
  assert.equal(nextDelayS(state({ published_at_s: 300, last_leg_at_s: 1600 })), 120);
  assert.equal(isDone(state({ last_leg_at_s: 600 }), 2), false);
  assert.equal(isDone(state({ last_leg_at_s: 7200 }), 2), true);
  assert.equal(isDone(state({ removed_at_s: 1500, last_leg_at_s: 2000 }), 2), false);
  assert.equal(isDone(state({ removed_at_s: 1500, last_leg_at_s: 2700 }), 2), true);
  assert.equal(clampHours(100), 48);
  assert.equal(clampHours('x'), 2);
  assert.equal(parseAcceptWithin('600'), 600);
  assert.equal(parseAcceptWithin('nope'), 300);
});

test('compactLegs keeps the first, the last, every 15th, phase changes and odd legs, and drops quiet ones', () => {
  const quiet = (i, phase = 'before_publish') => ({ at_s: i * 120, phase, probes: { fresh: all(OK), held: null }, sample: { errors: 0, socket_closes: 0 } });
  const legs = Array.from({ length: 40 }, (_, i) => quiet(i));
  legs[20] = { ...legs[20], probes: { fresh: { ...all(OK), rest: NO }, held: null } };
  legs[25] = quiet(25, 'published');
  legs[26] = quiet(26, 'published');
  const kept = compactLegs(legs).map((l) => l.at_s / 120);
  assert.deepEqual(kept, [0, 15, 20, 25, 27, 30, 39]);
});
