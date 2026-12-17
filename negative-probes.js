const { randomBytes } = require('node:crypto');
const { callService } = require('./service-probes');

// The negative matrix rows (N-01, N-03, N-08 to N-10, X-02 to X-05, X-07): every request here must be refused.
// Results hold statuses and short error texts only. A 2xx body is never kept, and no token is ever in the output.

const MAX_ERROR_CHARS = 200;
const REST = { method: 'GET', path: '/rest/v1/countries?select=*&limit=1' };
const STORAGE = { method: 'GET', path: '/storage/v1/bucket' };
const REALTIME = { method: 'POST', path: '/realtime/v1/api/broadcast', body: { messages: [{ topic: 'negative-probe', event: 'probe', payload: {}, private: true }] } };
const API_REQUESTS = { rest: REST, storage: STORAGE, realtime: REALTIME };
const REALTIME_JOIN_TIMEOUT_MS = 8000;
const REALTIME_OUTCOMES = ['SUBSCRIBED', 'CHANNEL_ERROR', 'TIMED_OUT'];
const defaultCreateClient = (...a) => require('@supabase/supabase-js').createClient(...a);

const redact = (text, secrets) => secrets.filter(Boolean).reduce((out, secret) => out.split(secret).join('<redacted>'), String(text));

function keepService(r, secrets) {
  return {
    status: r.status ?? null,
    ...(r.error_code && { error_code: r.error_code }),
    ...(r.error && { error: redact(r.error, secrets).slice(0, MAX_ERROR_CHARS) }),
    gateway_version: r.gateway_version ?? 'unknown',
    request_id: r.request_id ?? null,
    ms: r.ms,
  };
}

// Sends `names` of REST, Storage and Realtime with `token` as the bearer (api-gateway v1).
async function callApis({ baseUrl, apikey, fetchImpl }, token, names = Object.keys(API_REQUESTS)) {
  const entries = await Promise.all(
    names.map(async (name) => {
      const r = await callService({ baseUrl, apikey, token, variant: 'v1', ...API_REQUESTS[name], fetchImpl });
      return [name, keepService(r, [token, apikey])];
    })
  );
  return Object.fromEntries(entries);
}

// The broadcast endpoint answers 202 before it authorizes a private message, so an HTTP status cannot show a refusal.
// Joining a private channel over the websocket does: SUBSCRIBED means accepted, CHANNEL_ERROR means refused.
// { isPrivate: false } joins a public channel instead: only the token is checked, not the channel's policies.
async function joinPrivateChannel({ baseUrl, apikey, createClientImpl = defaultCreateClient, realtimeTimeoutMs = REALTIME_JOIN_TIMEOUT_MS }, token, { isPrivate = true } = {}) {
  const started = Date.now();
  const secrets = [token, apikey];
  let client;
  try {
    client = createClientImpl(baseUrl, apikey, { auth: { persistSession: false, autoRefreshToken: false }, realtime: { transport: globalThis.WebSocket } });
    await client.realtime.setAuth(token);
    const outcome = await new Promise((resolve) => {
      const timer = setTimeout(() => resolve({ status: 'TIMED_OUT', error: `no answer within ${realtimeTimeoutMs} ms` }), realtimeTimeoutMs);
      client.channel(`negative-probe-${randomBytes(6).toString('hex')}`, { config: { private: isPrivate } }).subscribe((status, err) => {
        if (!REALTIME_OUTCOMES.includes(status)) return;
        clearTimeout(timer);
        resolve({ status, ...(err?.message && { error: redact(err.message, secrets).slice(0, MAX_ERROR_CHARS) }) });
      });
    });
    return { ...outcome, ms: Date.now() - started };
  } catch (err) {
    return { status: null, error: redact(err.message, secrets).slice(0, MAX_ERROR_CHARS), ms: Date.now() - started };
  } finally {
    try {
      await client?.removeAllChannels?.();
      client?.realtime?.disconnect?.();
    } catch {}
  }
}

// `family` and `resolve_failed` come from a direct login: they let N-13 skip a host this runtime cannot reach.
const keepLogin = (r, secrets) =>
  r?.skipped
    ? { skipped: r.skipped }
    : {
        endpoint: r.endpoint ?? null,
        ...(r.current_user && { current_user: r.current_user }),
        ...(r.code && { code: r.code }),
        ...(r.error && { error: redact(r.error, secrets).slice(0, MAX_ERROR_CHARS) }),
        ...(r.family && { family: r.family }),
        ...(r.resolve_failed && { resolve_failed: true }),
        ms: r.ms,
      };

async function mgmtGet(mgmt, path, token, fetchImpl) {
  const started = Date.now();
  try {
    const res = await fetchImpl(`${mgmt}${path}`, {
      headers: { Authorization: `Bearer ${token}`, accept: 'application/json' },
      signal: AbortSignal.timeout(5000),
    });
    const r = { status: res.status, ms: Date.now() - started };
    if (res.ok) await res.body?.cancel?.();
    else r.error = redact(await res.text(), [token]).slice(0, MAX_ERROR_CHARS);
    return r;
  } catch (err) {
    return { status: null, error: redact(err.message, [token]).slice(0, MAX_ERROR_CHARS), ms: Date.now() - started };
  }
}

// K-11: tokens that are wrong in a way the claims show (alg, iss, exp), each with a kid no key matches, so the check
// should fail before any JWKS fetch.
const CRAFTED_VARIANTS = (nowS) => ({
  hs256: { header: { alg: 'HS256' } },
  wrong_iss: { claims: { iss: 'https://integrations.vercel.com/oac_negativeprobe' } },
  past_exp: { claims: { exp: nowS - 3600 } },
});

const keepJit = (r, secrets) => ({
  status: r?.status ?? null,
  ...(r?.error && { error: redact(r.error, secrets).slice(0, MAX_ERROR_CHARS) }),
  ms: r?.ms,
});

const skipUnless = (token, why, run) => (token ? run() : Promise.resolve({ skipped: why }));
const NO_DEFAULT = 'no default-role resource token';
const NO_JIT = 'no JIT resource token';
const NO_READ_ONLY = 'no read-only resource token';
const NO_OIDC = 'no Vercel OIDC token';
const NO_EXCHANGED = 'no exchanged token';

// Each variant goes to the JIT route (as the JIT token) and to the exchange (as the default-role token).
async function runCrafted({ craft, requestJit, ex, jitToken, resourceToken, secrets, nowS }) {
  const entries = await Promise.all(Object.entries(CRAFTED_VARIANTS(nowS)).map(async ([name, spec]) => {
    const craftedJit = jitToken ? craft(jitToken, spec) : null;
    const craftedSubject = craft(resourceToken, spec);
    const all = [...secrets, craftedJit, craftedSubject];
    const [jit, exchange] = await Promise.all([
      skipUnless(craftedJit, NO_JIT, async () => keepJit(await requestJit(craftedJit), all)),
      ex({ subject_token: craftedSubject }),
    ]);
    return [name, { jit, exchange }];
  }));
  return Object.fromEntries(entries);
}

// N-13: the exchanged token (project-signed, role service_role) as the Postgres password through the pooler and on the
// direct host, and on the JIT route. Every one must be refused.
async function runExchangedDatabase({ exchangedToken, login, loginDirect, requestJit, secrets }) {
  const all = [...secrets, exchangedToken];
  const [pooler, direct, jitRoute] = await Promise.all([
    login(exchangedToken),
    loginDirect ? loginDirect(exchangedToken) : { skipped: 'no direct login' },
    requestJit ? requestJit(exchangedToken) : { skipped: 'no JIT route' },
  ]);
  return {
    pooler: keepLogin(pooler, all),
    direct: keepLogin(direct, all),
    jit_route: jitRoute?.skipped ? { skipped: jitRoute.skipped } : keepJit(jitRoute, all),
  };
}

// login(token, role) -> a pooler login result. loginDirect(token) -> a direct login result (N-13).
// exchange(params, ref) -> a postExchange result.
// craft(token, { header, claims }) and requestJit(token) -> a JIT route result (K-11, N-13).
// tamper(token), randomRef() and mgmt (the Management API URL) come from diagnostics-core.
async function runNegativeProbes({
  baseUrl, ref, mgmt, apikey, oidcToken, resourceToken, jitToken, readOnlyToken, exchangedToken,
  fetchImpl = (...a) => fetch(...a), createClientImpl, realtimeTimeoutMs, login, loginDirect, exchange, tamper, randomRef, jitRole = 'postgres', craft, requestJit, nowMs = Date.now,
}) {
  if (!resourceToken) return { skipped: 'no resource token' };
  const deps = { baseUrl, apikey, fetchImpl, createClientImpl, realtimeTimeoutMs };
  const secrets = [resourceToken, jitToken, readOnlyToken, exchangedToken, oidcToken];
  const log = async (token, role) => keepLogin(await login(token, role), secrets);
  const ex = async (params, forRef) => {
    const r = await exchange(params, forRef);
    return r.skipped ? r : { ...r, ...(r.error && { error: redact(r.error, secrets) }) };
  };
  const exSubject = (token, why) => skipUnless(token, why, () => ex({ subject_token: token }));
  const unknownRef = randomRef();
  const [
    defaultRole, readOnlyAsPostgres, tamperedLogin,
    tamperedApis, postgresRoleApis,
    mgmtResource, mgmtExchanged,
    badGrant, badSubjectType, badRequestedType, audience, unknownRefResult,
    tamperedExchange, subjectJit, subjectReadOnly, subjectOidc, subjectExchanged,
    exchangedDb,
  ] = await Promise.all([
    log(resourceToken, jitRole),
    skipUnless(readOnlyToken, NO_READ_ONLY, () => log(readOnlyToken, jitRole)),
    skipUnless(jitToken, NO_JIT, () => log(tamper(jitToken), jitRole)),
    callApis(deps, tamper(resourceToken), ['storage', 'realtime']),
    skipUnless(jitToken, NO_JIT, async () => ({
      ...(await callApis(deps, jitToken, ['rest', 'storage'])),
      realtime: await joinPrivateChannel(deps, jitToken),
    })),
    mgmtGet(mgmt, `/v1/projects/${ref}/api-keys`, resourceToken, fetchImpl),
    skipUnless(exchangedToken, NO_EXCHANGED, () => mgmtGet(mgmt, `/v1/projects/${ref}/api-keys`, exchangedToken, fetchImpl)),
    ex({ subject_token: resourceToken, grant_type: 'urn:negative-probe:grant-type' }),
    ex({ subject_token: resourceToken, subject_token_type: 'urn:negative-probe:token-type' }),
    ex({ subject_token: resourceToken, requested_token_type: 'urn:negative-probe:token-type' }),
    ex({ subject_token: resourceToken, audience: randomRef() }),
    ex({ subject_token: resourceToken }, unknownRef),
    ex({ subject_token: tamper(resourceToken) }),
    exSubject(jitToken, NO_JIT),
    exSubject(readOnlyToken, NO_READ_ONLY),
    exSubject(oidcToken, NO_OIDC),
    exSubject(exchangedToken, NO_EXCHANGED),
    skipUnless(exchangedToken, NO_EXCHANGED, () => runExchangedDatabase({
      exchangedToken, login: (token) => login(token, jitRole), loginDirect, requestJit, secrets,
    })),
  ]);
  const tamperedStorage = tamperedApis.storage;
  const crafted = craft && requestJit ? await runCrafted({ craft, requestJit, ex, jitToken, resourceToken, secrets, nowS: Math.floor(nowMs() / 1000) }) : null;
  return {
    ...(crafted && { crafted }),
    pooler: { default_role: defaultRole, read_only_as_postgres: readOnlyAsPostgres, tampered: tamperedLogin },
    exchanged_db: exchangedDb,
    tampered: { storage: tamperedStorage, realtime: tamperedApis.realtime, exchange: tamperedExchange },
    postgres_role_apis: postgresRoleApis,
    mgmt_outside_jit: { resource: mgmtResource, exchanged: mgmtExchanged },
    exchange: {
      bad_grant_type: badGrant,
      bad_subject_token_type: badSubjectType,
      bad_requested_token_type: badRequestedType,
      audience_mismatch: audience,
      subject_jit: subjectJit,
      subject_read_only: subjectReadOnly,
      subject_oidc: subjectOidc,
      subject_exchanged: subjectExchanged,
      unknown_ref: unknownRefResult,
    },
  };
}

module.exports = { MAX_ERROR_CHARS, callApis, joinPrivateChannel, keepLogin, runNegativeProbes, REST };
