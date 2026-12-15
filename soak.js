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
async function runSoak({
  getToken, exchange, poolParams, durationMs = 30 * 60_000, intervalMs = 60_000, role = 'postgres',
  now = Date.now, sleep = defaultSleep, emit = () => {}, createPool, expiredProbes,
}) {
  const make = createPool ?? ((password) => new Pool({
    ...poolParams, password, options: '--jit=true', ssl: { rejectUnauthorized: false },
    max: 2, idleTimeoutMillis: 1000, connectionTimeoutMillis: 10_000,
  }));
  const startedAt = now();
  const firstToken = await getToken(role);
  const firstExp = expOf(firstToken);
  const firstSubject = expiredProbes ? await getToken(undefined) : null;
  const firstSubjectExp = firstSubject ? expOf(firstSubject) : null;
  let loginTokenExp = firstExp;
  const pool = make(async () => {
    const token = await getToken(role);
    loginTokenExp = expOf(token);
    return token;
  });
  pool.on?.('error', () => {});
  const logins = [];
  let exchanged = null;
  try {
    for (;;) {
      const at = Math.round((now() - startedAt) / 1000);
      if (!exchanged) {
        const subject = await getToken(undefined);
        const remaining = (expOf(subject) ?? 0) - now() / 1000;
        if (remaining >= WINDOW_MIN_S && remaining <= WINDOW_MAX_S) {
          const x = await exchange(subject);
          exchanged = { at_s: at, subject_remaining_s: Math.round(remaining), status: x.info?.status ?? null, expires_in: x.info?.expires_in ?? null, ...(x.info?.error && { error: x.info.error }) };
          emit({ type: 'progress', exchange: exchanged });
        }
      }
      let login;
      try {
        const { rows } = await pool.query('select current_user');
        login = { at_s: at, ok: true, current_user: rows[0].current_user, token_exp: loginTokenExp, after_first_expiry: firstExp !== null && now() / 1000 > firstExp };
      } catch (err) {
        login = { at_s: at, ok: false, error: String(err.message).slice(0, 200), code: err.code ?? null, token_exp: loginTokenExp, after_first_expiry: firstExp !== null && now() / 1000 > firstExp };
      }
      logins.push(login);
      emit({ type: 'progress', login });
      if (now() - startedAt + intervalMs > durationMs) break;
      await sleep(intervalMs);
    }
  } finally {
    await pool.end().catch(() => {});
  }
  let expired = null;
  const nowS = now() / 1000;
  if (expiredProbes && firstExp !== null && firstSubjectExp !== null && nowS > Math.max(firstExp, firstSubjectExp) + EXPIRED_AFTER_S) {
    expired = await expiredProbes({ jitToken: firstToken, subjectToken: firstSubject });
    emit({ type: 'progress', expired: true });
  }
  return { started_at: new Date(startedAt).toISOString(), duration_s: Math.round((now() - startedAt) / 1000), interval_s: intervalMs / 1000, first_token_exp: firstExp, logins, exchange: exchanged, expired };
}

module.exports = { runSoak, expOf, WINDOW_MIN_S, WINDOW_MAX_S, EXPIRED_AFTER_S };
