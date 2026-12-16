// X-08, X-09 and K-10. Sends bursts of exchange requests (and of JIT requests), so it runs only from /api/negative-burst: it rate-limits the
// project's own exchange for about a minute.
const KID_CALLS = 30;
const KID_PARALLEL = 5;
const JIT_KID_CALLS = 100;
const JIT_KID_PARALLEL = 20;
const WINDOW_WAIT_MS = 65_000;
const PROJECT_CALLS = 70;
const PROJECT_PARALLEL = 10;
const IP_MAX_CALLS = 650;
const IP_PARALLEL = 20;

const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const isLimited = (r) => r.error_code === 'temporarily_unavailable' || r.status === 429;
const brief = (r) => ({ status: r.status ?? null, error_code: r.error_code ?? null, ms: r.ms ?? null });
const tally = (list) => list.reduce((out, r) => ({ ...out, [r.status ?? 'none']: (out[r.status ?? 'none'] ?? 0) + 1 }), {});

// Runs `count` calls, `parallel` at a time. `stopWhen(result)` ends the run after the batch that held it.
async function inBatches(count, parallel, call, stopWhen) {
  const results = [];
  for (let sent = 0; sent < count; sent += parallel) {
    const batch = await Promise.all(Array.from({ length: Math.min(parallel, count - sent) }, () => call()));
    results.push(...batch);
    if (stopWhen && batch.some(stopWhen)) break;
  }
  return results;
}

//   exchange(params, ref?) -> { status, error_code, ms } (postExchange)
//   subjectToken -> the default-role resource token
//   randomRef() -> a ref that is not this project's; randomKidToken(token) -> the token with a random kid
//   requestJit(token) -> { status, ms } (requestJitAccess) and jitToken -> the postgres-role token, for K-10 (skipped without them)
async function runBurst({ exchange, subjectToken, randomRef, randomKidToken, requestJit, jitToken, sleep = defaultSleep, emit = () => {}, now = Date.now, waitMs = WINDOW_WAIT_MS }) {
  const startedAt = now();
  // K-10: 100 JIT requests with random kid values, 20 at a time. The JIT route is not the exchange, so it does not
  // count against the exchange limit.
  let jitKid = { skipped: 'no JIT resource token' };
  if (requestJit && jitToken) {
    const jitStart = now();
    const calls = await inBatches(JIT_KID_CALLS, JIT_KID_PARALLEL, async () => brief(await requestJit(randomKidToken(jitToken))));
    jitKid = { calls, elapsed_ms: now() - jitStart };
    emit({ type: 'progress', phase: 'jit_unknown_kid', calls: calls.length });
  }

  // X-09: unknown kid values. The subject keeps its claims, but no key matches its kid.
  const kid = await inBatches(KID_CALLS, KID_PARALLEL, async () => brief(await exchange({ subject_token: randomKidToken(subjectToken) })));
  emit({ type: 'progress', phase: 'unknown_kid', calls: kid.length });

  // The kid calls count against the project limit, so let the window pass before X-08.
  emit({ type: 'progress', phase: 'waiting', seconds: Math.round(waitMs / 1000) });
  await sleep(waitMs);

  // X-08a: more than 60 exchanges for this project in a minute.
  const projectStart = now();
  const project = await inBatches(PROJECT_CALLS, PROJECT_PARALLEL, async () => brief(await exchange({ subject_token: subjectToken })), isLimited);
  const limitedAt = project.findIndex(isLimited);
  emit({ type: 'progress', phase: 'project_limit', calls: project.length, limited_at: limitedAt < 0 ? null : limitedAt + 1 });

  // X-08b: one address, many project refs.
  const ipStart = now();
  const ip = await inBatches(IP_MAX_CALLS, IP_PARALLEL, async () => brief(await exchange({ subject_token: subjectToken }, randomRef())), isLimited);
  const ipLimitedAt = ip.findIndex(isLimited);
  emit({ type: 'progress', phase: 'ip_limit', calls: ip.length, limited_at: ipLimitedAt < 0 ? null : ipLimitedAt + 1 });

  return {
    started_at: new Date(startedAt).toISOString(),
    jit_unknown_kid: jitKid,
    unknown_kid: { calls: kid },
    project_limit: { sent: project.length, limit_at: limitedAt < 0 ? null : limitedAt + 1, statuses: tally(project), elapsed_ms: now() - projectStart, first_status: project[0]?.status ?? null },
    ip_limit: { sent: ip.length, limit_at: ipLimitedAt < 0 ? null : ipLimitedAt + 1, max: IP_MAX_CALLS, statuses: tally(ip), elapsed_ms: now() - ipStart },
  };
}

module.exports = { runBurst, isLimited, JIT_KID_CALLS, KID_CALLS, PROJECT_CALLS, IP_MAX_CALLS, WINDOW_WAIT_MS };
