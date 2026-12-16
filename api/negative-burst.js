const { runChecks } = require('../checks');
const { runBurst } = require('../burst');
const { postExchange, randomRef, randomKidToken, resolveServerCredential, resolveJitCredential, requestJitAccess } = require('../diagnostics-core');

// X-08, X-09 and K-10. Streams newline-delimited JSON: {type: "progress", ...} lines, then
// {type: "result", data, checks} or {type: "error"}. The run takes about 90 seconds and rate-limits the exchange of
// this project for about a minute (vercel.json sets maxDuration 300). Per-IP traffic leaves from Vercel's shared egress.
module.exports = async function handler(req, res) {
  if (req.method !== 'GET') {
    res.writeHead(405, { 'Content-Type': 'application/json', Allow: 'GET' });
    res.end(JSON.stringify({ error: 'Method not allowed' }));
    return;
  }
  res.writeHead(200, { 'Content-Type': 'application/x-ndjson', 'Cache-Control': 'no-store' });
  const emit = (line) => res.write(`${JSON.stringify(line)}\n`);
  try {
    const server = await resolveServerCredential(req);
    const subjectToken = server.ctx?.resourceToken;
    const jit = subjectToken ? await resolveJitCredential(server) : null;
    const burst = subjectToken
      ? await runBurst({ exchange: (params, ref) => postExchange(params, ref), subjectToken, randomRef, randomKidToken, jitToken: jit?.token, requestJit: (token) => requestJitAccess(token), emit })
      : { skipped: 'no resource token' };
    const data = { burst };
    emit({ type: 'result', data, checks: await runChecks(data, {}, { include: ['burst'] }) });
  } catch (error) {
    console.error('Burst error:', error);
    emit({ type: 'error', error: error.message });
  }
  res.end();
};
