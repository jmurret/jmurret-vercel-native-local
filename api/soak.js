const { runChecks } = require('../checks');
const { runSoak } = require('../soak');
const { poolerLoginParams } = require('../pooler');
const { exchangeResourceToken, getIntegrationToken, resolveServerCredential, JIT_ROLE } = require('../diagnostics-core');

const MAX_MINUTES = 30;

// Streams newline-delimited JSON: {type: "progress", ...} lines, then {type: "result", data, checks} or {type: "error"}.
// ?minutes=<1..30> shortens the run (the default is 30). The function needs maxDuration 1800 (vercel.json).
module.exports = async function handler(req, res) {
  if (req.method !== 'GET') {
    res.writeHead(405, { 'Content-Type': 'application/json', Allow: 'GET' });
    res.end(JSON.stringify({ error: 'Method not allowed' }));
    return;
  }
  res.writeHead(200, { 'Content-Type': 'application/x-ndjson', 'Cache-Control': 'no-store' });
  const emit = (line) => res.write(`${JSON.stringify(line)}\n`);
  try {
    const asked = Number(new URL(req.url ?? '/', 'http://localhost').searchParams.get('minutes'));
    const minutes = Number.isFinite(asked) && asked >= 1 ? Math.min(asked, MAX_MINUTES) : MAX_MINUTES;
    const poolParams = poolerLoginParams(process.env, JIT_ROLE);
    const server = await resolveServerCredential(req);
    let soak;
    if (poolParams.skipped) soak = { skipped: poolParams.skipped };
    else if (!server.ctx?.oidcToken) soak = { skipped: 'no Vercel OIDC token' };
    else {
      soak = await runSoak({
        getToken: getIntegrationToken(req),
        exchange: (subject) => exchangeResourceToken(subject),
        poolParams,
        durationMs: minutes * 60_000,
        emit,
      });
    }
    const data = { soak };
    emit({ type: 'result', data, checks: await runChecks(data, {}, { include: ['soak'] }) });
  } catch (error) {
    console.error('Soak error:', error);
    emit({ type: 'error', error: error.message });
  }
  res.end();
};
