import { sleep, getWritable } from 'workflow';
import { startSoak, loginOnce, exchangeWhenDue, expiredIfDue, soakResult } from '../soak.js';
import { poolerLoginParams } from '../pooler.js';
import {
  exchangeResourceToken, postExchange, getIntegrationToken, resolveServerCredential, loginPooler,
  SUPABASE_URL, SUPABASE_URL_INFO, JIT_ROLE,
} from '../diagnostics-core.js';
import { callApis, keepLogin } from '../negative-probes.js';
import { runChecks } from '../checks.js';

const INTERVAL_MS = 60_000;

// DB-05, TX-03 and N-07 as a Vercel Workflow. One step per leg, so no single function has to live for 30 minutes
// (a function is capped at 800 s). Steps get the deployment's OIDC token from getVercelOidcToken(), not from a request.
// A step that fails a login returns { ok: false } instead of throwing, so Workflow never retries (and hides) a failure.
// The first tokens stay in the run state until the expired-token probes run; they live 15 minutes.

async function initSoak() {
  'use step';
  const poolParams = poolerLoginParams(process.env, JIT_ROLE);
  if (poolParams.skipped) return { skipped: poolParams.skipped };
  const server = await resolveServerCredential(undefined);
  if (!server.ctx?.oidcToken) return { skipped: 'no Vercel OIDC token' };
  const first = await startSoak({ getToken: getIntegrationToken(undefined), withSubject: true });
  return { poolParams, first };
}

async function soakLeg(init, exchanged) {
  'use step';
  const getToken = getIntegrationToken(undefined);
  const elapsedMs = Date.now() - init.first.startedAt;
  const atS = Math.round(elapsedMs / 1000);
  const exchange = exchanged ?? await exchangeWhenDue({ getToken, exchange: (subject) => exchangeResourceToken(subject), atS });
  const login = await loginOnce({ getToken, poolParams: init.poolParams, atS, firstExp: init.first.firstExp });
  // Progress for GET /api/soak: one record per leg on the run's stream (step outputs are encrypted at rest).
  const writer = getWritable().getWriter();
  try {
    await writer.write({ login, exchange });
  } finally {
    writer.releaseLock();
  }
  return { login, exchanged: exchange, elapsedMs };
}

async function probeExpired(init) {
  'use step';
  const expiredProbes = async ({ jitToken, subjectToken }) => {
    const server = await resolveServerCredential(undefined);
    const deps = { baseUrl: SUPABASE_URL, apikey: server.ctx?.apikey, fetchImpl: (...a) => fetch(...a) };
    const [pooler, apis, exchange] = await Promise.all([
      loginPooler(jitToken, '--jit=true', undefined, undefined, undefined, { role: JIT_ROLE }),
      callApis(deps, subjectToken),
      postExchange({ subject_token: subjectToken }, SUPABASE_URL_INFO.project_ref),
    ]);
    return {
      pooler: keepLogin(pooler, [jitToken]),
      apis,
      exchange: { ...exchange, ...(exchange.error && { error: String(exchange.error).split(subjectToken).join('<redacted>') }) },
    };
  };
  return expiredIfDue({ expiredProbes, first: init.first });
}

async function finish(init, logins, exchanged, expired) {
  'use step';
  const soak = init.skipped
    ? { skipped: init.skipped }
    : soakResult({ first: init.first, logins, exchanged, expired, intervalMs: INTERVAL_MS });
  const data = { soak };
  await getWritable().close();
  return { data, checks: await runChecks(data, {}, { include: ['soak'] }) };
}

export async function soakRun(minutes) {
  'use workflow';
  const init = await initSoak();
  if (init.skipped) return finish(init, [], null, null);
  const logins = [];
  let exchanged = null;
  for (;;) {
    const leg = await soakLeg(init, exchanged);
    logins.push(leg.login);
    exchanged = leg.exchanged;
    if (leg.elapsedMs + INTERVAL_MS > minutes * 60_000) break;
    await sleep('60s');
  }
  const expired = await probeExpired(init);
  return finish(init, logins, exchanged, expired);
}
