import { sleep, getWritable } from 'workflow';
import { startWatch, watchLeg, nextDelayS, isDone, rotationResult, legIsNotable } from '../rotation.js';
import { fetchJwks, probeSurfaces, sampleDisruption } from '../rotation-probes.js';
import { joinPrivateChannel } from '../negative-probes.js';
import {
  getIntegrationToken, resolveServerCredential, loginPooler, postExchange, SUPABASE_URL, JIT_ROLE,
} from '../diagnostics-core.js';
import { runChecks } from '../checks.js';

// K-01 to K-04 and K-07 as a Vercel Workflow: one step per leg, a durable sleep between legs, so a watch can span the
// ten minutes or more between Vercel publishing a key and signing with it. Steps get the deployment's OIDC token from
// getVercelOidcToken(), not from a request. A step never throws for a failed probe: it returns the failure as a
// result, so Workflow does not retry (and hide) it. The tokens stay in the run state (they live 15 minutes); the
// result and the progress stream never hold one. Pace and end: rotation.js (nextDelayS, isDone).

async function deps() {
  const server = await resolveServerCredential(undefined);
  const mintDefault = getIntegrationToken(undefined, { fresh: true });
  const apiDeps = { baseUrl: SUPABASE_URL, apikey: server.ctx?.apikey, fetchImpl: (...a) => fetch(...a) };
  return {
    mint: (kind) => mintDefault(kind === 'jit' ? JIT_ROLE : undefined),
    fetchJwks: (iss) => fetchJwks(iss),
    probe: (tokens) => probeSurfaces(tokens, {
      ...apiDeps,
      login: (token) => loginPooler(token, '--jit=true', undefined, undefined, undefined, { role: JIT_ROLE }),
      exchange: (params) => postExchange(params),
      join: (token) => joinPrivateChannel(apiDeps, token, { isPrivate: false }),
    }),
    sample: (token) => sampleDisruption(token, apiDeps),
    server,
  };
}

async function initWatch() {
  'use step';
  const d = await deps();
  if (!d.server.ctx?.oidcToken) return { skipped: 'no Vercel OIDC token' };
  try {
    return { state: await startWatch(d) };
  } catch (err) {
    return { skipped: `could not mint the first tokens: ${String(err.message).slice(0, 200)}` };
  }
}

async function legStep(state, previousPhase, index) {
  'use step';
  const { server, ...d } = await deps();
  const { state: next, leg } = await watchLeg(state, d);
  // Progress for GET /api/rotation: a small record per leg, on the run's stream.
  const surfaces = (probes) => probes && Object.fromEntries(Object.entries(probes).map(([k, v]) => [k, v.accepted]));
  const writer = getWritable().getWriter();
  try {
    await writer.write({
      at_s: leg.at_s, phase: leg.phase, error: leg.error ?? null,
      jwks_kids: leg.jwks.kids, jwks_ok: leg.jwks.ok, signing_kid: leg.fresh?.kid ?? null,
      fresh: surfaces(leg.probes?.fresh), held: surfaces(leg.probes?.held), sample: leg.sample ?? null,
      events: { published_at_s: next.published_at_s, activated_at_s: next.activated_at_s, removed_at_s: next.removed_at_s },
    });
  } finally {
    writer.releaseLock();
  }
  // Only notable legs go back into the workflow, so a 48-hour run does not grow its own state.
  return { state: next, leg: legIsNotable(leg, previousPhase, index) ? leg : null, phase: leg.phase };
}

async function finish(state, legs, hours, skipped) {
  'use step';
  const data = { rotation: state ? rotationResult({ state, legs, hours }) : { skipped } };
  await getWritable().close();
  return { data, checks: await runChecks(data, {}, { include: ['rotation'] }) };
}

export async function rotationWatch(hours) {
  'use workflow';
  const init = await initWatch();
  if (init.skipped) return finish(null, [], hours, init.skipped);
  let state = init.state;
  const legs = [];
  let phase = null;
  for (let index = 0; ; index++) {
    const step = await legStep(state, phase, index);
    state = step.state;
    phase = step.phase;
    if (step.leg) legs.push(step.leg);
    if (isDone(state, hours)) break;
    await sleep(`${nextDelayS(state)}s`);
  }
  return finish(state, legs, hours);
}
