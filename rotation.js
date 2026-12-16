// K-01 to K-04 and K-07: watches a Vercel signing-key rotation from the deployment's side. Built from small pieces
// (startWatch, watchLeg, nextDelayS, isDone, rotationResult) so that a Vercel Workflow can run one leg per step
// (workflows/rotation.mjs), like soak.js. Every network, mint and clock dependency is injected.
//
// A leg: fetch Vercel's JWKS, mint fresh tokens, work out which phase the rotation is in, probe every surface with the
// fresh tokens and (once Vercel signs with a new key) with the "held" token, the last one signed with the old key, and
// sample the services for disruption. The state keeps the tokens (they live 15 minutes); the result never holds one.

const SURFACES = ['jit', 'rest', 'storage', 'realtime', 'exchange'];
// JIT and the exchange refetch the JWKS themselves (max-age 5 minutes); the other surfaces wait for the fan-out.
const STRICT_SURFACES = ['jit', 'exchange'];
const JWKS_MAX_AGE_S = 300;
const DEFAULT_ACCEPT_WITHIN_S = 300;
const NEAR_EVENT_S = 20 * 60;
const STOP_AFTER_REMOVED_S = 20 * 60;
const FAST_DELAY_S = 30;
const SLOW_DELAY_S = 120;
const HELD_MARGIN_S = 5;
const DEFAULT_HOURS = 2;
const MAX_HOURS = 48;
const MAX_REFUSALS = 200;
const KEEP_EVERY = 15;

const partOf = (token, index) => {
  try {
    return JSON.parse(Buffer.from(String(token).split('.')[index], 'base64url').toString('utf8'));
  } catch {
    return null;
  }
};
const kidOf = (token) => partOf(token, 0)?.kid ?? null;
const claimsOf = (token) => partOf(token, 1);
const expOf = (token) => claimsOf(token)?.exp ?? null;

const parseAcceptWithin = (value) => {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : DEFAULT_ACCEPT_WITHIN_S;
};

const clampHours = (value) => {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.min(n, MAX_HOURS) : DEFAULT_HOURS;
};

const heldEntry = (token) => ({ token, exp: expOf(token) });

//   mint(kind) -> a token for kind 'default' (service_role) or 'jit' (postgres), fresh: never from a cache
//   fetchJwks(iss) -> { ok, status, kids, cache_control, vercel_cache, error? }
async function startWatch({ mint, fetchJwks, now = Date.now }) {
  const startedAt = now();
  const token = await mint('default');
  const jitToken = await mint('jit');
  const iss = claimsOf(token)?.iss ?? null;
  const jwks = iss ? await fetchJwks(iss) : { ok: false, kids: [], error: 'the resource token has no iss' };
  return {
    started_at: startedAt,
    baseline: { kid: kidOf(token), jit_kid: kidOf(jitToken), kids: jwks.ok ? jwks.kids : [], iss, jwks_status: jwks.status ?? null, jwks_error: jwks.error ?? null },
    held: { default: heldEntry(token), jit: heldEntry(jitToken) },
    published_at_s: null,
    new_kids: [],
    activated_at_s: null,
    new_kid: null,
    removed_at_s: null,
    held_valid_at_removal: null,
    first_accept: {},
    refused: [],
    inconclusive: [],
    phase_legs: { before_publish: 0, published: 0, activated: 0, removed: 0 },
    held_obs: {},
    sampling: { requests: 0, errors: 0, socket_closes: 0, last_bad_at_s: null, ok_since_last_bad: true, legs: 0 },
    last_jwks: null,
    last_leg_at_s: 0,
    legs: 0,
  };
}

const phaseOf = (s) => (s.removed_at_s !== null ? 'removed' : s.activated_at_s !== null ? 'activated' : s.published_at_s !== null ? 'published' : 'before_publish');
const stillValid = (entry, nowMs) => Boolean(entry?.token) && entry.exp !== null && entry.exp * 1000 > nowMs + HELD_MARGIN_S * 1000;

//   probe({ token, jitToken }) -> { jit, rest, storage, realtime, exchange }, each { accepted: true | false | null, status? }
//     (accepted null: inconclusive). A surface whose token is null is left out.
//   sample(token) -> { requests, errors, socket_closes, ok_at_end } (K-07)
// Returns { state, leg }. Never throws: a failure is a result.
async function watchLeg(state, { mint, fetchJwks, probe, sample, now = Date.now }) {
  const s = JSON.parse(JSON.stringify(state));
  const nowMs = now();
  const atS = Math.round((nowMs - s.started_at) / 1000);
  s.last_leg_at_s = atS;
  s.legs += 1;

  const [freshResult, jwks] = await Promise.all([
    Promise.all([mint('default'), mint('jit')]).then(([token, jitToken]) => ({ token, jitToken }), (err) => ({ error: String(err.message).slice(0, 200) })),
    s.baseline.iss ? fetchJwks(s.baseline.iss) : { ok: false, kids: [], error: 'no iss' },
  ]);
  const jwksRecord = { ok: Boolean(jwks.ok), status: jwks.status ?? null, kids: jwks.kids ?? [], cache_control: jwks.cache_control ?? null, vercel_cache: jwks.vercel_cache ?? null, ...(jwks.error && { error: jwks.error }) };

  s.last_jwks = jwksRecord;

  // JWKS events.
  if (jwks.ok) {
    const added = jwks.kids.filter((kid) => !s.baseline.kids.includes(kid));
    if (s.published_at_s === null && added.length) {
      s.published_at_s = atS;
      s.new_kids = added;
    }
    if (s.removed_at_s === null && jwks.kids.length && !jwks.kids.includes(s.baseline.kid)) {
      s.removed_at_s = atS;
      s.held_valid_at_removal = stillValid(s.held.default, nowMs) && stillValid(s.held.jit, nowMs);
    }
  }
  if (freshResult.error) {
    return { state: s, leg: { at_s: atS, phase: phaseOf(s), jwks: jwksRecord, error: `mint failed: ${freshResult.error}` } };
  }

  const { token, jitToken } = freshResult;
  const freshKid = kidOf(token);
  const isNew = Boolean(freshKid) && freshKid !== s.baseline.kid;
  if (isNew && s.activated_at_s === null) {
    s.activated_at_s = atS;
    s.new_kid = freshKid;
    if (s.published_at_s === null) {
      s.published_at_s = atS;
      s.new_kids = [freshKid];
    }
  }
  const phase = phaseOf(s);
  s.phase_legs[phase] += 1;

  // Probes: fresh tokens always; the held (old-kid) tokens once Vercel signs with a new key and they have not expired.
  const heldDefault = isNew && stillValid(s.held.default, nowMs) ? s.held.default.token : null;
  const heldJit = isNew && stillValid(s.held.jit, nowMs) ? s.held.jit.token : null;
  const [freshProbe, heldProbe, sampled] = await Promise.all([
    probe({ token, jitToken }),
    heldDefault || heldJit ? probe({ token: heldDefault, jitToken: heldJit }) : null,
    sample(token),
  ]);

  const note = (list, surface, which, newKid) => {
    if (list.length < MAX_REFUSALS) list.push({ at_s: atS, surface, which, phase, new_kid: newKid });
  };
  for (const [surface, r] of Object.entries(freshProbe ?? {})) {
    if (r?.accepted === false) note(s.refused, surface, 'fresh', isNew);
    if (r?.accepted === null) note(s.inconclusive, surface, 'fresh', isNew);
    if (isNew && r?.accepted === true && s.first_accept[surface] === undefined) s.first_accept[surface] = atS;
  }
  for (const [surface, r] of Object.entries(heldProbe ?? {})) {
    if (r?.accepted === undefined) continue;
    if (r.accepted === false) note(s.refused, surface, 'held', false);
    if (r.accepted === null) note(s.inconclusive, surface, 'held', false);
    if (s.removed_at_s !== null) {
      const obs = (s.held_obs[surface] ??= { valid_probes: 0, first_refused_at_s: null, last_valid_at_s: null });
      obs.valid_probes += 1;
      obs.last_valid_at_s = atS;
      if (r.accepted === false && obs.first_refused_at_s === null) obs.first_refused_at_s = atS;
    }
  }
  // While Vercel still signs with the old key, the newest token is the one with the most life left at removal.
  if (!isNew) s.held = { default: heldEntry(token), jit: heldEntry(jitToken) };

  const bad = (sampled?.errors ?? 0) > 0 || (sampled?.socket_closes ?? 0) > 0;
  const sm = s.sampling;
  sm.legs += 1;
  sm.requests += sampled?.requests ?? 0;
  sm.errors += sampled?.errors ?? 0;
  sm.socket_closes += sampled?.socket_closes ?? 0;
  if (bad) sm.last_bad_at_s = atS;
  sm.ok_since_last_bad = bad ? Boolean(sampled?.ok_at_end) : sm.ok_since_last_bad && sampled?.ok_at_end !== false;

  return {
    state: s,
    leg: {
      at_s: atS,
      phase,
      jwks: jwksRecord,
      fresh: { kid: freshKid, jit_kid: kidOf(jitToken), iat: claimsOf(token)?.iat ?? null, exp: expOf(token), is_new_kid: isNew },
      probes: { fresh: freshProbe, held: heldProbe },
      sample: sampled ?? null,
    },
  };
}

// Within 20 minutes of the last event the watcher checks every 30 s, otherwise every 2 minutes.
function nextDelayS(state) {
  const events = [state.published_at_s, state.activated_at_s, state.removed_at_s].filter((v) => v !== null);
  return events.length && state.last_leg_at_s - Math.max(...events) <= NEAR_EVENT_S ? FAST_DELAY_S : SLOW_DELAY_S;
}

// The run ends after `hours`, or 20 minutes after the old key left the JWKS.
function isDone(state, hours = DEFAULT_HOURS) {
  if (state.last_leg_at_s + nextDelayS(state) > clampHours(hours) * 3600) return true;
  return state.removed_at_s !== null && state.last_leg_at_s - state.removed_at_s >= STOP_AFTER_REMOVED_S;
}

// A long run has many quiet legs. A leg is worth keeping when it is the first, a phase change, every 15th, or odd: a
// refusal, an inconclusive probe, a sampling error or a mint error.
function legIsNotable(leg, previousPhase, index) {
  const results = [...Object.values(leg.probes?.fresh ?? {}), ...Object.values(leg.probes?.held ?? {})];
  const odd = Boolean(leg.error) || results.some((r) => r?.accepted !== true) || (leg.sample?.errors ?? 0) > 0 || (leg.sample?.socket_closes ?? 0) > 0;
  return index === 0 || index % KEEP_EVERY === 0 || leg.phase !== previousPhase || odd;
}

// Keeps the notable legs, and always the last.
function compactLegs(legs) {
  return legs.filter((leg, i) => i === legs.length - 1 || legIsNotable(leg, legs[i - 1]?.phase, i));
}

function rotationResult({ state, legs, hours = DEFAULT_HOURS }) {
  return {
    started_at: new Date(state.started_at).toISOString(),
    duration_s: state.last_leg_at_s,
    hours: clampHours(hours),
    leg_count: state.legs,
    baseline: { kid: state.baseline.kid, kids: state.baseline.kids, iss: state.baseline.iss, jwks_status: state.baseline.jwks_status, ...(state.baseline.jwks_error && { jwks_error: state.baseline.jwks_error }) },
    new_kid: state.new_kid,
    new_kids: state.new_kids,
    events: { published_at_s: state.published_at_s, activated_at_s: state.activated_at_s, removed_at_s: state.removed_at_s },
    first_accept: state.first_accept,
    refused: state.refused,
    inconclusive: state.inconclusive,
    phase_legs: state.phase_legs,
    held_valid_at_removal: state.held_valid_at_removal,
    held_after_removal: state.held_obs,
    sampling: state.sampling,
    last_jwks: state.last_jwks,
    legs: compactLegs(legs),
  };
}

module.exports = {
  SURFACES, STRICT_SURFACES, JWKS_MAX_AGE_S, DEFAULT_ACCEPT_WITHIN_S, DEFAULT_HOURS, MAX_HOURS, NEAR_EVENT_S, STOP_AFTER_REMOVED_S,
  startWatch, watchLeg, nextDelayS, isDone, rotationResult, compactLegs, legIsNotable, parseAcceptWithin, clampHours, kidOf, expOf,
};
