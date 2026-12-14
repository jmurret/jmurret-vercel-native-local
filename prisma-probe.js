const { poolerLoginParams } = require('./pooler');

const JIT_ROLE = 'postgres';

// Prisma needs pgbouncer=true in transaction mode (no named prepared statements). The JIT token is the password.
function prismaUrl(params, token) {
  const user = encodeURIComponent(params.user);
  const query = 'sslmode=require&pgbouncer=true&connection_limit=1&options=--jit%3Dtrue';
  return `postgresql://${user}:${encodeURIComponent(token)}@${params.host}:${params.port}/${params.database}?${query}`;
}

const failure = (err, endpoint, started) => ({
  endpoint,
  error: String(err.message).replace(/postgresql:\/\/\S+/g, '<url>').slice(0, 300),
  code: err.code ?? null,
  ms: Date.now() - started,
});

// DB-04: real Prisma client against the pooler in transaction mode. Never throws and never returns the URL or token.
// `loadClient` is for tests; it returns the PrismaClient class.
async function runPrismaProbe({ token, env = process.env, loadClient = () => require('@prisma/client').PrismaClient }) {
  if (!token) return { skipped: 'no JIT resource token' };
  const params = poolerLoginParams(env, JIT_ROLE);
  if (params.skipped) return params;
  const endpoint = `${params.host}:${params.port}`;
  const started = Date.now();
  let PrismaClient;
  try {
    PrismaClient = loadClient();
  } catch (err) {
    return { skipped: `the Prisma client is not available (run prisma generate): ${err.message}` };
  }
  const client = new PrismaClient({ datasourceUrl: prismaUrl(params, token), log: [] });
  try {
    const [{ current_user }] = await client.$queryRaw`select current_user as current_user`;
    const count = await client.countries.count();
    const first = await client.countries.findMany({ take: 1 });
    // Several statements on one pooled connection: fails in transaction mode without pgbouncer=true.
    const [again] = await client.$transaction([client.countries.count(), client.countries.count()]);
    return { endpoint, current_user, row_count: count, sampled: first.length, queries: 5, consistent: again === count, ms: Date.now() - started };
  } catch (err) {
    return failure(err, endpoint, started);
  } finally {
    await client.$disconnect().catch(() => {});
  }
}

module.exports = { prismaUrl, runPrismaProbe };
