// Probe for B-02 and B-04: which secret env vars the Vercel project holds for preview or a custom environment.
// It needs a Vercel API token (VERCEL_API_TOKEN) and reads names and targets only, never values.
const PROBE_TIMEOUT_MS = 8000;
// Env vars that hold a long-lived secret (see SECRET_ENV_VARS and POSTGRES_SECRET_ENV_VARS in checks.js).
const STATIC_KEYS = [
  'SUPABASE_SERVICE_ROLE_KEY', 'SUPABASE_SECRET_KEY', 'SUPABASE_JWT_SECRET',
  'POSTGRES_URL', 'POSTGRES_PRISMA_URL', 'POSTGRES_URL_NON_POOLING', 'POSTGRES_PASSWORD',
];

const scrub = (text, token) => (token ? String(text).split(token).join('<redacted>') : String(text)).slice(0, 300);

// Lists the static secret env vars of the project that apply to preview or to a custom environment.
async function listProjectEnvVars({ env = process.env, fetchImpl = (...a) => fetch(...a) } = {}) {
  const token = env.VERCEL_API_TOKEN;
  const projectId = env.VERCEL_PROJECT_ID;
  if (!token) return { skipped: 'VERCEL_API_TOKEN is not set' };
  if (!projectId) return { skipped: 'VERCEL_PROJECT_ID is not set' };
  const team = env.VERCEL_TEAM_ID ? `?teamId=${encodeURIComponent(env.VERCEL_TEAM_ID)}` : '';
  try {
    const res = await fetchImpl(`https://api.vercel.com/v10/projects/${encodeURIComponent(projectId)}/env${team}`, {
      headers: { authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    const text = await res.text();
    if (res.status !== 200) return { error: `HTTP ${res.status}: ${scrub(text, token)}` };
    const envs = JSON.parse(text).envs ?? [];
    const staticVars = envs
      .filter((e) => STATIC_KEYS.includes(e.key))
      .map((e) => ({
        key: e.key,
        target: (Array.isArray(e.target) ? e.target : [e.target]).filter(Boolean),
        custom_environment_ids: e.customEnvironmentIds ?? [],
        git_branch: e.gitBranch ?? null,
      }))
      .filter((e) => e.target.includes('preview') || e.custom_environment_ids.length);
    return { total: envs.length, static_vars: staticVars };
  } catch (err) {
    return { error: scrub(err.message, token) };
  }
}

module.exports = { STATIC_KEYS, listProjectEnvVars };
