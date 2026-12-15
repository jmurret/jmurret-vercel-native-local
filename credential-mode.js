// Credential mode and Vercel environment helpers for the B-, M- and R-rows of the test matrix.
const crypto = require('node:crypto');

// The secrets a resource with credentialTypes "static" gets synced to the Vercel project.
const STATIC_SECRET_SET = [
  'SUPABASE_SERVICE_ROLE_KEY', 'SUPABASE_JWT_SECRET',
  'POSTGRES_URL', 'POSTGRES_PRISMA_URL', 'POSTGRES_URL_NON_POOLING', 'POSTGRES_PASSWORD',
];
// Env vars that hold secret values; only fingerprints of these are ever shown.
const FINGERPRINT_VARS = ['SUPABASE_SERVICE_ROLE_KEY', 'SUPABASE_JWT_SECRET', 'POSTGRES_PASSWORD', 'POSTGRES_URL'];
// Every Supabase env var that can embed the project ref (host, user or JWT claim).
const REF_VARS = [
  'SUPABASE_URL', 'NEXT_PUBLIC_SUPABASE_URL', 'SUPABASE_PROJECT_REF',
  'POSTGRES_URL', 'POSTGRES_PRISMA_URL', 'POSTGRES_URL_NON_POOLING', 'POSTGRES_USER', 'POSTGRES_HOST',
  'SUPABASE_ANON_KEY', 'NEXT_PUBLIC_SUPABASE_ANON_KEY', 'SUPABASE_SERVICE_ROLE_KEY',
];
const REF_RE = /[a-z]{20}/;
const BUILT_IN_ENVS = ['production', 'preview', 'development'];
const FINGERPRINT_LENGTH = 8;

// EXPECTED_CREDENTIAL_TYPES is what the resource was provisioned with: "oidc", "static", "static,oidc", or "none" for
// no credentialTypes (which behaves like static). Unset means the deployment does not declare a mode.
function parseCredentialMode(raw) {
  const text = String(raw ?? '').trim().toLowerCase();
  if (!text) return { declared: false, raw: null, static: false, oidc: false, valid: true };
  const types = text.split(/[\s,]+/).filter(Boolean);
  const known = types.every((t) => ['static', 'oidc', 'none'].includes(t));
  const none = types.includes('none');
  return {
    declared: true,
    raw: text,
    valid: known && !(none && types.length > 1),
    static: none || types.includes('static'),
    oidc: !none && types.includes('oidc'),
    none,
  };
}

// production | preview | development | custom (a custom Vercel environment runs with VERCEL_ENV=preview and its own
// VERCEL_TARGET_ENV) | null off Vercel.
function classifyEnvironment(env) {
  const vercelEnv = env.VERCEL_ENV || null;
  const target = env.VERCEL_TARGET_ENV || vercelEnv;
  const kind = !target ? null : BUILT_IN_ENVS.includes(target) ? target : 'custom';
  return { kind, vercel_env: vercelEnv, target_env: target, git_branch: env.VERCEL_GIT_COMMIT_REF || null };
}

const fingerprint = (value) => crypto.createHash('sha256').update(String(value)).digest('hex').slice(0, FINGERPRINT_LENGTH);

// Short fingerprints of the static secrets that are set, by env var name. Never the values.
function secretFingerprints(env) {
  return Object.fromEntries(FINGERPRINT_VARS.filter((n) => env[n]).map((n) => [n, fingerprint(env[n])]));
}

// ROTATION_BASELINE: JSON of secretFingerprints taken before the rotation.
function parseBaseline(raw) {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

// Compares the baseline with the current fingerprints. Each variable in the baseline must have changed.
function compareRotation(baseline, current) {
  const names = Object.keys(baseline);
  const unchanged = names.filter((n) => current[n] === baseline[n]);
  const missing = names.filter((n) => !current[n]);
  return { checked: names, unchanged, missing, rotated: names.filter((n) => current[n] && current[n] !== baseline[n]) };
}

function decodePayload(token) {
  try {
    return JSON.parse(Buffer.from(String(token).split('.')[1], 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

// The project ref that an env var value points at, or null. Handles URLs and hosts (<ref>.supabase.co,
// db.<ref>.supabase.co), pooler users (postgres.<ref>), bare refs, and JWTs with a ref claim. Never returns the value.
function refOf(name, value) {
  if (!value) return null;
  const jwt = decodePayload(value);
  if (jwt) return typeof jwt.ref === 'string' ? jwt.ref : null;
  if (name === 'SUPABASE_PROJECT_REF') return /^[a-z]{20}$/.test(value) ? value : null;
  if (/^postgres(?:ql)?:\/\//.test(value)) {
    try {
      const u = new URL(value);
      return REF_RE.exec(decodeURIComponent(u.username).split('.')[1] ?? '')?.[0] ?? REF_RE.exec(u.hostname.split('.supabase.')[0].replace(/^db\./, ''))?.[0] ?? null;
    } catch {
      return null;
    }
  }
  if (name === 'POSTGRES_USER') return REF_RE.exec(value.split('.')[1] ?? '')?.[0] ?? null;
  if (name === 'POSTGRES_HOST') return /^db\.([a-z]{20})\./.exec(value)?.[1] ?? null;
  try {
    const host = new URL(value).hostname;
    return /^([a-z]{20})\.supabase\./.exec(host)?.[1] ?? null;
  } catch {
    return null;
  }
}

// The refs found in the Supabase env vars, by name (names and refs only).
function envRefs(env) {
  const refs = {};
  for (const name of REF_VARS) {
    const ref = refOf(name, env[name]);
    if (ref) refs[name] = ref;
  }
  return refs;
}

module.exports = {
  STATIC_SECRET_SET, BUILT_IN_ENVS,
  parseCredentialMode, classifyEnvironment, fingerprint, secretFingerprints, parseBaseline, compareRotation, refOf, envRefs,
};
