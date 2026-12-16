const { Pool } = require('pg');

const WINDOW_MIN_S = 240;
const WINDOW_MAX_S = 360;
// N-07: the expired-token probes run only when the first tokens expired at least this long ago.
const EXPIRED_AFTER_S = 60;

const expOf = (token) => {
  try {
    return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8')).exp ?? null;
  } catch {
    return null;
  }
};

const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// DB-05 and TX-03 (strict). Keeps a pg pool whose password is a function that mints a token on every new connection,
// opens a new connection every interval (idle connections close after 1 s), and records each login. When the
// default-role (subject) token has about 5 minutes left, it exchanges it and records expires_in.
//   getToken(role) -> a resource token (role undefined = the default role, the exchange subject)
//   exchange(subjectToken) -> { info: { status, expires_in, error } }
//   poolParams -> host, port, user, database for the pooler
//   expiredProbes({ jitToken, subjectToken }) (N-07) -> results of sending the first (expired) tokens to every surface.
//     It runs after the loop, only when both first tokens expired more than EXPIRED_AFTER_S ago.
//
// runSoak is built from the pieces below (startSoak, loginOnce, exchangeWhenDue, expiredIfDue, soakResult) so that a
// Vercel Workflow can run the same logic one leg per step (workflows/soak.mjs).

const makePool = ({ poolParams, createPool, password }) => (createPool ?? ((pw) => new Pool({
  ...poolParams, password: pw, options: '--jit=true', ssl: { rejectUnauthorized: false },
  max: 2, idleTimeoutMillis: 1000, connectionTimeoutMillis: 10_000,
})))(password);

// Mints the first tokens. The subject (default role) is only needed to probe it as an expired token later (N-07).
async function startSoak({ getToken, role = 'postgres', withSubject = false, now = Date.now }) {
  const startedAt = now();
  const firstToken = await getToken(role);
  const firstSubject = withSubject ? await getToken(undefined) : null;
  return { startedAt, firstToken, firstExp: expOf(firstToken), firstSubject, firstSubjectExp: firstSubject ? expOf(firstSubject) : null };
}

// One login through a pool that mints its password per connection. Never throws: a failed login is a result.
async function loginOnce({ getToken, role = 'postgres', poolParams, createPool, pool, tokenExp, atS, firstExp, now = Date.now }) {
  let ownPool = null;
  let loginTokenExp = firstExp;
  if (!pool) {
    ownPool = makePool({
      poolParams, createPool,
      password: async () => {
        const token = await getToken(role);
        loginTokenExp = expOf(token);
        return token;
      },
    });
    ownPool.on?.('error', () => {});
  }
  const exp = () => (pool ? tokenExp() : loginTokenExp);
  const afterFirstExpiry = () => firstExp !== null && now() / 1000 > firstExp;
  try {
    const { rows } = await (pool ?? ownPool).query('select current_user');
    return { at_s: atS, ok: true, current_user: rows[0].current_user, token_exp: exp(), after_first_expiry: afterFirstExpiry() };
  } catch (err) {
    return { at_s: atS, ok: false, error: String(err.message).slice(0, 200), code: err.code ?? null, token_exp: exp(), after_first_expiry: afterFirstExpiry() };
  } finally {
    await ownPool?.end().catch(() => {});
  }
}

// TX-03: exchanges the subject token once it has WINDOW_MIN_S to WINDOW_MAX_S left. Returns null outside the window.
async function exchangeWhenDue({ getToken, exchange, atS, now = Date.now }) {
  const subject = await getToken(undefined);
  const remaining = (expOf(subject) ?? 0) - now() / 1000;
  if (remaining < WINDOW_MIN_S || remaining > WINDOW_MAX_S) return null;
  const x = await exchange(subject);
  return { at_s: atS, subject_remaining_s: Math.round(remaining), status: x.info?.status ?? null, expires_in: x.info?.expires_in ?? null, ...(x.info?.error && { error: x.info.error }) };
}

// N-07: sends the first tokens to every surface, but only once both expired more than EXPIRED_AFTER_S ago.
async function expiredIfDue({ expiredProbes, first, now = Date.now }) {
  const nowS = now() / 1000;
  if (!expiredProbes || first.firstExp === null || first.firstSubjectExp === null) return null;
  if (nowS <= Math.max(first.firstExp, first.firstSubjectExp) + EXPIRED_AFTER_S) return null;
  return expiredProbes({ jitToken: first.firstToken, subjectToken: first.firstSubject });
}

const soakResult = ({ first, logins, exchanged, expired, intervalMs, now = Date.now }) => ({
  started_at: new Date(first.startedAt).toISOString(),
  duration_s: Math.round((now() - first.startedAt) / 1000),
  interval_s: intervalMs / 1000,
  first_token_exp: first.firstExp,
  logins,
  exchange: exchanged,
  expired,
});

async function runSoak({
  getToken, exchange, poolParams, durationMs = 30 * 60_000, intervalMs = 60_000, role = 'postgres',
  now = Date.now, sleep = defaultSleep, emit = () => {}, createPool, expiredProbes,
}) {
  const first = await startSoak({ getToken, role, withSubject: !!expiredProbes, now });
  let loginTokenExp = first.firstExp;
  const pool = makePool({
    poolParams, createPool,
    password: async () => {
      const token = await getToken(role);
      loginTokenExp = expOf(token);
      return token;
    },
  });
  pool.on?.('error', () => {});
  const logins = [];
  let exchanged = null;
  try {
    for (;;) {
      const atS = Math.round((now() - first.startedAt) / 1000);
      if (!exchanged) {
        exchanged = await exchangeWhenDue({ getToken, exchange, atS, now });
        if (exchanged) emit({ type: 'progress', exchange: exchanged });
      }
      const login = await loginOnce({ pool, tokenExp: () => loginTokenExp, atS, firstExp: first.firstExp, now });
      logins.push(login);
      emit({ type: 'progress', login });
      if (now() - first.startedAt + intervalMs > durationMs) break;
      await sleep(intervalMs);
    }
  } finally {
    await pool.end().catch(() => {});
  }
  const expired = await expiredIfDue({ expiredProbes, first, now });
  if (expired) emit({ type: 'progress', expired: true });
  return soakResult({ first, logins, exchanged, expired, intervalMs, now });
}

module.exports = { runSoak, startSoak, loginOnce, exchangeWhenDue, expiredIfDue, soakResult, expOf, WINDOW_MIN_S, WINDOW_MAX_S, EXPIRED_AFTER_S };
