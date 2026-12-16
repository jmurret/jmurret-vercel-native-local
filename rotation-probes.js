const { randomBytes } = require('node:crypto');
const { callService } = require('./service-probes');
const { callApis, joinPrivateChannel, REST } = require('./negative-probes');

// The real-world side of rotation.js (K-01 to K-04, K-07): the JWKS fetch, the probes of every surface and the
// disruption sampling. Everything that touches the network is injected. Results hold statuses only: never a token.

const JWKS_TIMEOUT_MS = 5000;
const SAMPLE_MS = 20_000;
const SAMPLE_EVERY_MS = 1000;
const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const defaultCreateClient = (...a) => require('@supabase/supabase-js').createClient(...a);

// GET <iss>/jwks.json, never from a cache. `ok` only for a 200 with a non-empty key list: a Vercel challenge page or
// {"keys":[]} is a failed refresh (K-13), not "the old key is gone".
async function fetchJwks(iss, { fetchImpl = (...a) => fetch(...a) } = {}) {
  try {
    const res = await fetchImpl(`${iss}/jwks.json`, { cache: 'no-store', signal: AbortSignal.timeout(JWKS_TIMEOUT_MS) });
    const meta = { status: res.status, cache_control: res.headers.get('cache-control'), vercel_cache: res.headers.get('x-vercel-cache') };
    const text = await res.text();
    let keys = null;
    try {
      keys = JSON.parse(text).keys;
    } catch {}
    if (res.status !== 200) return { ok: false, ...meta, kids: [], error: `HTTP ${res.status}` };
    if (!Array.isArray(keys)) return { ok: false, ...meta, kids: [], error: 'the body is not a JWKS' };
    if (!keys.length) return { ok: false, ...meta, kids: [], error: 'the JWKS has no keys' };
    return { ok: true, ...meta, kids: keys.map((k) => k.kid).filter(Boolean) };
  } catch (err) {
    return { ok: false, status: null, kids: [], error: String(err.message).slice(0, 200) };
  }
}

// An HTTP status as a verdict on the token: 2xx accepted, 400/401/403 refused, anything else inconclusive.
const httpAccepted = (status) => (status >= 200 && status < 300 ? true : [400, 401, 403].includes(status) ? false : null);
const verdict = (accepted, extra = {}) => ({ accepted, ...extra });

//   login(token) -> a pooler login result; exchange(params) -> postExchange; join(token) -> { status } (a Realtime join)
// `token` is a default-role token (REST, Storage, Realtime, exchange), `jitToken` a postgres-role one (the pooler login).
// A null token leaves its surfaces out.
async function probeSurfaces({ token, jitToken }, { baseUrl, apikey, fetchImpl, login, exchange, join }) {
  const deps = { baseUrl, apikey, fetchImpl };
  const [jit, apis, realtime, ex] = await Promise.all([
    jitToken ? login(jitToken) : null,
    token ? callApis(deps, token, ['rest', 'storage']) : null,
    token ? join(token) : null,
    token ? exchange({ subject_token: token }) : null,
  ]);
  const out = {};
  if (jit) {
    const authFailure = jit.code === '28P01' || /password authentication failed/.test(jit.error ?? '');
    out.jit = jit.current_user ? verdict(true) : verdict(authFailure ? false : null, { code: jit.code ?? null });
  }
  if (apis) {
    out.rest = verdict(httpAccepted(apis.rest.status), { status: apis.rest.status });
    out.storage = verdict(httpAccepted(apis.storage.status), { status: apis.storage.status });
  }
  if (realtime) out.realtime = verdict(realtime.status === 'SUBSCRIBED' ? true : realtime.status === 'CHANNEL_ERROR' ? false : null, { status: realtime.status ?? null });
  if (ex) {
    const accepted = ex.status === 200 && ex.has_access_token ? true : ex.status === 400 && ex.error_code === 'invalid_grant' ? false : null;
    out.exchange = verdict(accepted, { status: ex.status ?? null, ...(ex.error_code && { error_code: ex.error_code }) });
  }
  return out;
}

// K-07: for `durationMs`, a REST request every second and one Realtime socket. `errors` counts 5xx and failed requests,
// `socket_closes` the times the socket left SUBSCRIBED after it had joined. `ok_at_end`: the last 3 requests succeeded
// and the socket is joined (or never joined at all: then only the requests count).
async function sampleDisruption(token, {
  baseUrl, apikey, fetchImpl, createClientImpl = defaultCreateClient, durationMs = SAMPLE_MS, everyMs = SAMPLE_EVERY_MS,
  sleep = defaultSleep, now = Date.now,
}) {
  let joined = false;
  let open = false;
  let closes = 0;
  // Cleared before teardown: removeAllChannels makes realtime-js report CLOSED, which is not a disruption.
  let sampling = true;
  let client;
  try {
    client = createClientImpl(baseUrl, apikey, { auth: { persistSession: false, autoRefreshToken: false }, realtime: { transport: globalThis.WebSocket } });
    await client.realtime.setAuth(token);
    client.channel(`rotation-watch-${randomBytes(6).toString('hex')}`).subscribe((status) => {
      if (!sampling) return;
      if (status === 'SUBSCRIBED') {
        joined = true;
        open = true;
      } else if (['CLOSED', 'CHANNEL_ERROR', 'TIMED_OUT'].includes(status)) {
        if (open) closes += 1;
        open = false;
      }
    });
  } catch {}
  let requests = 0;
  let errors = 0;
  const recent = [];
  try {
    const end = now() + durationMs;
    while (now() < end) {
      const r = await callService({ baseUrl, apikey, token, variant: 'v1', ...REST, fetchImpl });
      requests += 1;
      const failed = r.status === null || r.status === undefined || r.status >= 500;
      if (failed) errors += 1;
      recent.push(!failed && r.status < 300);
      if (recent.length > 3) recent.shift();
      await sleep(everyMs);
    }
  } finally {
    sampling = false;
    try {
      await client?.removeAllChannels?.();
      client?.realtime?.disconnect?.();
    } catch {}
  }
  const socketOk = !joined || open;
  return { requests, errors, socket_closes: closes, socket_joined: joined, ok_at_end: recent.length > 0 && recent.every(Boolean) && socketOk };
}

module.exports = { fetchJwks, probeSurfaces, sampleDisruption, httpAccepted, SAMPLE_MS };
