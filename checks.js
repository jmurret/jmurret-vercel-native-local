const crypto = require('crypto');
const { RESYNC_HINT } = require('./pooler');
const {
  SERVICES: CROSS_TENANT_SERVICES, JIT_PROBES, evaluateService, describeVariants, evaluateJitProbe, gatewayCoverage,
} = require('./cross-tenant');
const { FORWARD_HEADER, VARIANTS, notForwardedReason, isForwarded, worstStatus } = require('./gateway-variants');
const { rollupMatrix, rowStatus } = require('./matrix');
const { SURFACES: ROTATION_SURFACES, STRICT_SURFACES, JWKS_MAX_AGE_S, parseAcceptWithin } = require('./rotation');
const {
  STATIC_SECRET_SET, parseCredentialMode, classifyEnvironment, secretFingerprints, parseBaseline, compareRotation, envRefs,
} = require('./credential-mode');

// Expectations from "Vercel Marketplace OIDC" (Vercel OIDC secretless spec, Nov 18).
const SPEC = 'Vercel Marketplace OIDC (spec updated Nov 18)';
const EXPECTED_ROLE = 'service_role';
// service_role has BYPASSRLS in Supabase; any other role must not bypass RLS.
const EXPECTED_BYPASS_RLS = EXPECTED_ROLE === 'service_role';
const MAX_TTL_S = 15 * 60;
const CLOCK_TOLERANCE_S = 60;
const MAX_PAYLOAD_BYTES = 4096;
const REQUIRED_RESOURCE_CLAIMS = ['aud', 'sub', 'act', 'iat', 'nbf', 'exp'];
const OIDC_ISS_RE = /^https:\/\/oidc\.vercel\.com(\/[^/]+)?$/;
const RESOURCE_ISS_RE = /^https:\/\/integrations\.vercel\.com\/(oac_[A-Za-z0-9]+)$/;
const JWKS_MAX_AGE_MS = 60 * 60 * 1000;
const SECRET_ENV_VARS = ['SUPABASE_SERVICE_ROLE_KEY', 'SUPABASE_SECRET_KEY', 'SUPABASE_JWT_SECRET'];
const STATIC_SECRET_ENV_VARS = [
  ...SECRET_ENV_VARS, 'SUPABASE_ANON_KEY', 'NEXT_PUBLIC_SUPABASE_ANON_KEY',
  'SUPABASE_PUBLISHABLE_KEY', 'NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY',
];
// These carry the static database password; OIDC-only resources must not get them.
const POSTGRES_SECRET_ENV_VARS = ['POSTGRES_URL', 'POSTGRES_PRISMA_URL', 'POSTGRES_URL_NON_POOLING', 'POSTGRES_PASSWORD'];
const RESOURCE_ID_RE = /^(store|ir)_/;
const HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i;
const PROJECT_REF_RE = /^[a-z]{20}$/;
const JIT_ROLE = 'postgres';
const READ_ONLY_ROLE = 'supabase_read_only_user';
// SQLSTATE of a refused write: insufficient_privilege, read_only_sql_transaction.
const PERMISSION_ERROR_CODES = ['42501', '25006'];
const MISSING_RELATION_CODES = ['PGRST205', '42P01'];
const MISSING_FUNCTION_CODES = ['PGRST202', '42883'];

const MINT_ERROR_HINTS = {
  not_found: "No matching resource is connected to this project for the deployment's environment.",
  invalid_resource: 'The resource id is empty or malformed; check MARKETPLACE_RESOURCE_ID.',
  invalid_role: "The resource doesn't define the requested role (or defines no roles).",
  forbidden: "The caller isn't a Vercel deployment OIDC token, or can't read the project's integration resources.",
  ambiguous_resource: 'The project has two resources of this product with the same prefix; change one prefix.',
  resource_oidc_not_enabled: "The resource's credentialTypes doesn't include \"oidc\".",
  resource_claims_too_large: 'The resolved token payload exceeds 4 KB; trim customClaims.',
};

function decodeJwtPart(token, index) {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    return JSON.parse(Buffer.from(parts[index], 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

const result = (status, expected = null, actual = null, detail = null) => ({ status, expected, actual, detail });
const pass = (expected, actual, detail) => result('pass', expected, actual, detail);
const warn = (expected, actual, detail) => result('warn', expected, actual, detail);
const fail = (expected, actual, detail) => result('fail', expected, actual, detail);
const skip = (detail) => result('skip', null, null, detail);

const jwksCache = new Map();

async function fetchJwks(url, fetchImpl, now) {
  const cached = jwksCache.get(url);
  if (cached && cached.expiresAt > now) return cached.keys;
  const res = await fetchImpl(url);
  if (!res.ok) throw new Error(`JWKS fetch failed: ${res.status}`);
  const { keys } = await res.json();
  const maxAge = /max-age=(\d+)/.exec(res.headers?.get?.('cache-control') || '');
  const ttl = Math.min(maxAge ? Number(maxAge[1]) * 1000 : JWKS_MAX_AGE_MS, JWKS_MAX_AGE_MS);
  jwksCache.set(url, { keys: keys || [], expiresAt: now + ttl });
  return keys || [];
}

// Verifies the RS256 or ES256 signature of a JWT against the keys at jwksUrl, picked by kid.
async function verifySignature(token, jwksUrl, fetchImpl, now) {
  const header = decodeJwtPart(token, 0);
  const url = jwksUrl;
  let keys = await fetchJwks(url, fetchImpl, now);
  let jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) {
    // Spec: refresh on unknown kid.
    jwksCache.delete(url);
    keys = await fetchJwks(url, fetchImpl, now);
    jwk = keys.find((k) => k.kid === header.kid);
  }
  const expected = `valid ${header.alg} signature`;
  if (!jwk) return fail(`kid in ${url}`, header.kid, 'No published key matches the token kid.');
  const [h, p, s] = token.split('.');
  const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  const data = Buffer.from(`${h}.${p}`);
  const sig = Buffer.from(s, 'base64url');
  const ok = header.alg === 'ES256'
    ? crypto.verify('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, sig)
    : crypto.verify('RSA-SHA256', data, key, sig);
  return ok
    ? pass(expected, 'valid', `Verified with kid ${header.kid} from ${url}.`)
    : fail(expected, 'invalid', `Signature does not verify against kid ${header.kid}.`);
}

function isSecretValue(value) {
  if (typeof value !== 'string') return false;
  if (value.startsWith('sb_secret_')) return true;
  return decodeJwtPart(value, 1)?.role === 'service_role';
}

function parseMintErrorCode(body) {
  try {
    const parsed = JSON.parse(body);
    return parsed?.error?.code ?? parsed?.code ?? (typeof parsed?.error === 'string' ? parsed.error : null);
  } catch {
    return null;
  }
}

function buildContext(data, ctx, env, nowMs) {
  const sc = data.server_credential || {};
  const isOidcPath = sc.auth_path === 'vercel_oidc_marketplace';
  const oidcRaw = ctx?.oidcToken ? decodeJwtPart(ctx.oidcToken, 1) : null;
  const resRaw = ctx?.resourceToken ? decodeJwtPart(ctx.resourceToken, 1) : null;
  return {
    env,
    now: Math.floor(nowMs / 1000),
    nowMs,
    sc,
    isOidcPath,
    mode: parseCredentialMode(env.EXPECTED_CREDENTIAL_TYPES),
    envInfo: classifyEnvironment(env),
    staticProbes: data.static_credentials ?? null,
    jitLogins: data.jit_logins ?? null,
    branching: data.branching ?? null,
    branchSibling: data.branch_sibling ?? null,
    oidcHeader: sc.oidc?.jwt_header ?? null,
    oidc: oidcRaw ?? sc.oidc?.claims ?? null,
    minted: Boolean(ctx?.resourceToken),
    resHeader: sc.resource_token?.jwt_header ?? null,
    res: resRaw ?? sc.resource_token?.claims ?? null,
    resourceToken: ctx?.resourceToken ?? null,
    exchangedToken: ctx?.exchangedToken ?? null,
    db: sc.database_identity ?? null,
    url: data.environment?.supabase_url ?? null,
    controls: sc.controls ?? null,
    jit: data.jit ?? null,
    dbReadOnly: data.db_read_only ?? null,
    apiMatrix: data.api_matrix ?? null,
    soak: data.soak ?? null,
    crossTenant: data.cross_tenant ?? null,
    crossTenantS3: data.cross_tenant_s3 ?? null,
    gatewayV2: data.gateway_v2 ?? null,
    exchange: data.token_exchange ?? null,
    negative: data.negative ?? null,
    burst: data.burst ?? null,
    rotation: data.rotation ?? null,
  };
}

const notOidc = (c) => (c.isOidcPath ? null : skip('Not on the Vercel OIDC path.'));
const needOidc = (c) => notOidc(c) || (c.oidc ? null : skip('No Vercel OIDC token.'));
const needResource = (c) => notOidc(c) || (c.minted && c.res ? null : skip('No resource token was minted.'));
const needDb = (c) =>
  needResource(c) || (c.db && !c.db.skipped ? null : skip('database_identity was not queried.'));

const isSkipped = (r) => !r || r.skipped;

// The JIT checks use a separate token minted with role JIT_ROLE. They fail when that mint failed.
const needJitToken = (c) => {
  const s = needResource(c);
  if (s) return s;
  const t = c.jit?.resource_token;
  if (t?.error) {
    return fail(`JIT token with role ${JIT_ROLE}`, { status: t.status ?? null, error: t.error, response_body: t.response_body ?? null },
      `The token with role ${JIT_ROLE} could not be minted.`);
  }
  return null;
};

const JIT_HINT = 'Check that JIT access is enabled: run `pnpm run enable-jit`.';
const CTRL_2151_HINT = 'Known issue CTRL-2151: the pooler needs `--jit=true`. Existing clients send this option, so this is a warning, not a failure.';
const JIT_ROLE_MISMATCH = 'Token role does not match requested role';
const JIT_ROLE_HINT = `The token role must equal the requested JIT role. Mint the token with ?role=${JIT_ROLE}.`;
const jitApiHint = (r) => (r.status === 403 && r.error?.includes(JIT_ROLE_MISMATCH) ? JIT_ROLE_HINT : JIT_HINT);
const needCrossTenant = (c, ct = c.crossTenant) => {
  if (!ct) return skip('Cross-tenant probes were not run.');
  if (ct.skipped) return skip(ct.skipped);
  return null;
};
const needCrossTenantTargets = (c, ct = c.crossTenant) =>
  needCrossTenant(c, ct) || (ct.targets.length ? null : skip('No valid cross-tenant targets; see cross_tenant_targets.'));

function crossTenantServiceCheck(service) {
  const onGateways = service.noGateway ? '' : ' on api-gateway v1 and v2';
  return {
    id: `cross_tenant_${service.id}`,
    group: 'cross_tenant',
    matrix: ['N-05'],
    description: `${service.label} on other tenants rejects this tenant's default-role resource token${onGateways} (${service.request ?? `${service.method} ${service.path}`})`,
    run: (c) => {
      const ct = service.regional ? c.crossTenantS3 : c.crossTenant;
      const s = needCrossTenantTargets(c, ct);
      if (s) return s;
      const { rows, accepted, inconclusive } = evaluateService(ct, service);
      const expected = `${service.expected} from every target${onGateways}`;
      const ownRef = ct.own.ref;
      if (service.noGateway) {
        if (accepted.length) {
          return fail(expected, rows, accepted
            .map((r) => `regression: ${service.label} on ${r.target} (gateway ${r.gateway_version}) accepted tenant ${ownRef}'s token`)
            .join('; '));
        }
        if (inconclusive.length) {
          return warn(expected, rows, `Inconclusive: ${inconclusive.map((r) => `${r.target}: ${r.reason}`).join('; ')}`);
        }
        return pass(expected, rows);
      }
      if (accepted.length) {
        return fail(expected, rows, accepted
          .map((r) => `regression: ${service.label} on ${r.target} accepted tenant ${ownRef}'s token (${describeVariants(r)})`)
          .join('; '));
      }
      const outcomes = (list) => list.map((r) => `${r.target}: ${describeVariants(r)}`).join('; ');
      if (inconclusive.length) return warn(expected, rows, `Inconclusive: ${outcomes(inconclusive)}`);
      return pass(expected, rows, outcomes(rows));
    },
  };
}

function crossTenantJitCheck(probe) {
  return {
    id: `cross_tenant_${probe.id}`,
    group: 'cross_tenant',
    matrix: ['N-05'],
    description: probe.description,
    run: (c) => {
      const s = needCrossTenantTargets(c);
      if (s) return s;
      const evaluated = evaluateJitProbe(c.crossTenant, c.jit, probe);
      if (evaluated.skipped) return skip(evaluated.skipped);
      const { rows, accepted, inconclusive } = evaluated;
      const ownRef = c.crossTenant.own.ref;
      const note = (r) => (r.note ? ` (${r.note})` : '');
      if (accepted.length) {
        return fail(probe.expected, rows, accepted
          .map((r) => `regression: ${probe.label} on ${r.target} accepted tenant ${ownRef}'s JIT token${note(r)}`)
          .join('; '));
      }
      if (inconclusive.length) {
        return warn(probe.expected, rows, `Inconclusive: ${inconclusive.map((r) => `${r.target}: ${r.reason}${note(r)}`).join('; ')}`);
      }
      const notes = rows.filter((r) => r.note).map((r) => `${r.target}: ${r.note}`).join('; ');
      return pass(probe.expected, rows, notes || undefined);
    },
  };
}

const NO_ROUTE_CODES =['ENETUNREACH', 'EHOSTUNREACH', 'EADDRNOTAVAIL', 'ETIMEDOUT'];
const isAuthFailure = (r) => r.code === '28P01' || /password authentication failed/.test(r.error);
const isNoRoute = (r) => NO_ROUTE_CODES.includes(r.code) || r.error === 'timeout expired';

const EXCHANGE_HINTS = {
  invalid_grant: 'The subject token failed verification, has a role other than service_role, or is not bound to this project (sub, installation or environment).',
  invalid_target: 'The audience is not the project ref of the subject token.',
  unsupported_token_type: 'The subject_token_type must be urn:ietf:params:oauth:token-type:jwt.',
  temporarily_unavailable: 'Rate limited: more than 60 exchanges per project or 600 requests per client address in 60 seconds.',
};
const FLAG_OFF = 'The token-exchange grant is off (enableOAuthTokenExchange). Auth admin and Edge Functions with verify_jwt on cannot accept the Vercel token until it is on.';
const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
const EXCHANGE_MAX_TTL_S = 15 * 60;
const EXCHANGE_TTL_SLACK_S = 2;

const needExchange = (c) => {
  const s = needResource(c);
  if (s) return s;
  if (!c.exchange) return skip('Token exchange was not run.');
  return c.exchange.skipped ? skip(c.exchange.skipped) : null;
};

const EXCHANGE_CHECKS = [
  {
    id: 'token_exchange_ok',
    group: 'token_exchange',
    matrix: ['TX-01'],
    description: 'POST /v1/projects/<ref>/oauth/token (RFC 8693 token exchange) trades the resource token for a project-signed JWT',
    run: (c) => {
      const s = needExchange(c);
      if (s) return s;
      const x = c.exchange;
      const expected = '200 with a Bearer access_token for this project';
      const actual = { status: x.status ?? null, ...(x.error_code && { error_code: x.error_code }), ...(x.error && { error: x.error }) };
      if (x.status === null) return fail(expected, actual, x.error);
      // Flag off: 404 "Unsupported grant_type", or (older API builds) a 400 schema rejection that does not list the grant.
      const grantUnsupported =
        (x.status === 404 && /unsupported grant_type/i.test(x.error ?? '')) ||
        (x.status === 400 && /grant_type: Invalid option/i.test(x.error ?? '') && !/token-exchange/.test(x.error ?? ''));
      if (grantUnsupported) return warn(expected, actual, FLAG_OFF);
      if (x.status !== 200 || x.error) return fail(expected, actual, EXCHANGE_HINTS[x.error_code] ?? x.error);
      const problems = [];
      if (String(x.token_type ?? '').toLowerCase() !== 'bearer') problems.push(`token_type is ${x.token_type ?? 'missing'}, not Bearer`);
      if (x.issued_token_type !== ACCESS_TOKEN_TYPE) problems.push(`issued_token_type is ${x.issued_token_type ?? 'missing'}`);
      if (typeof x.expires_in !== 'number' || x.expires_in > EXCHANGE_MAX_TTL_S) problems.push(`expires_in is ${x.expires_in ?? 'missing'}, not ${EXCHANGE_MAX_TTL_S} or less`);
      const result = { status: x.status, token_type: x.token_type, issued_token_type: x.issued_token_type, expires_in: x.expires_in, ms: x.ms };
      return problems.length ? fail(expected, result, problems.join('; ')) : pass(expected, result);
    },
  },
  {
    id: 'token_exchange_claims',
    group: 'token_exchange',
    matrix: ['TX-02'],
    description: 'The exchanged token is signed by the project (iss supabase), has the ref, role service_role, act and environment of the resource token, and lives at most 15 minutes',
    run: (c) => {
      const s = needExchange(c);
      if (s) return s;
      const x = c.exchange;
      if (x.status !== 200 || x.error) return skip('No token was exchanged.');
      const claims = x.claims ?? {};
      const expected = {
        iss: 'supabase',
        ref: c.url?.project_ref ?? x.project_ref ?? null,
        role: EXPECTED_ROLE,
        'act.sub': c.res.act?.sub ?? null,
        'act.iss': c.res.act?.iss ?? null,
        'act.aud': c.res.act?.aud ?? null,
        environment: c.res.environment ?? null,
      };
      const actual = { iss: claims.iss ?? null, ref: claims.ref ?? null, role: claims.role ?? null, 'act.sub': claims.act?.sub ?? null, 'act.iss': claims.act?.iss ?? null, 'act.aud': claims.act?.aud ?? null, environment: claims.environment ?? null, expires_in: x.expires_in ?? null };
      const wrong = Object.keys(expected).filter((k) => expected[k] !== null && JSON.stringify(expected[k]) !== JSON.stringify(actual[k]));
      const missing = ['environment'].filter((k) => !actual[k]);
      for (const k of ['act.sub', 'act.iss', 'act.aud']) if (!actual[k]) wrong.push(k);
      if (typeof x.expires_in !== 'number' || x.expires_in > EXCHANGE_MAX_TTL_S) wrong.push('expires_in');
      if (wrong.length) return fail(expected, actual, `Unexpected: ${wrong.join(', ')}.`);
      if (missing.length) return warn(expected, actual, `Missing claims: ${missing.join(', ')}.`);
      return pass(expected, actual);
    },
  },
  {
    id: 'token_exchange_signature',
    group: 'token_exchange',
    matrix: ['TX-02'],
    description: "The exchanged token verifies with the project's signing key, found by its kid in <SUPABASE_URL>/auth/v1/.well-known/jwks.json",
    run: async (c, { fetchImpl }) => {
      const s = needExchange(c);
      if (s) return s;
      const x = c.exchange;
      if (x.status !== 200 || x.error) return skip('No token was exchanged.');
      if (!c.exchangedToken) return skip('Raw exchanged token unavailable.');
      if (!c.url?.host) return skip('SUPABASE_URL is not valid.');
      const header = decodeJwtPart(c.exchangedToken, 0) ?? {};
      const expected = "valid signature for a kid in the project's JWKS";
      if (header.alg === 'HS256') {
        return warn(expected, { alg: header.alg, kid: header.kid ?? null }, 'The project signs with the legacy JWT secret, which has no public key, so the signature cannot be verified here. Rotate to asymmetric signing keys.');
      }
      if (!['RS256', 'ES256'].includes(header.alg) || !header.kid) return fail(expected, { alg: header.alg ?? null, kid: header.kid ?? null }, 'The token needs an RS256 or ES256 alg and a kid.');
      try {
        return await verifySignature(c.exchangedToken, `https://${c.url.host}/auth/v1/.well-known/jwks.json`, fetchImpl, c.nowMs);
      } catch (err) {
        return fail(expected, null, err.message);
      }
    },
  },
  {
    id: 'token_exchange_ttl_bound',
    group: 'token_exchange',
    matrix: ['TX-03'],
    description: 'The exchanged token never outlives the resource token it was exchanged for',
    run: (c) => {
      const s = needExchange(c);
      if (s) return s;
      const x = c.exchange;
      if (x.status !== 200 || x.error) return skip('No token was exchanged.');
      const exchangedExp = x.claims?.exp;
      const subjectExp = c.res.exp;
      if (typeof exchangedExp !== 'number' || typeof subjectExp !== 'number') return warn('exchanged exp <= resource token exp', { exchanged_exp: exchangedExp ?? null, subject_exp: subjectExp ?? null }, 'exp is missing from one of the tokens.');
      const actual = { exchanged_exp: exchangedExp, subject_exp: subjectExp, over_s: Math.max(0, exchangedExp - subjectExp) };
      return exchangedExp <= subjectExp + EXCHANGE_TTL_SLACK_S
        ? pass('exchanged exp <= resource token exp', actual)
        : fail('exchanged exp <= resource token exp', actual, `The exchanged token outlives its source by ${actual.over_s}s.`);
    },
  },
];

const SERVICE_HINTS = {
  401: 'The service rejected the resource token. Check that the project accepts the integration issuer for this service.',
  403: 'The service rejected the resource token. Check that the project accepts the integration issuer for this service.',
};

// A check for one service probe of c.sc.services. `gateway` names the probe in gateway_v2.gateway_versions.
function serviceCheck({ id, probe, description, expected, notDeployed, matrix }) {
  return {
    id,
    group: 'services',
    matrix,
    gateway: [probe],
    description,
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      const services = c.sc.services;
      if (!services || services.skipped) return skip(services?.skipped ?? 'Service probes were not run.');
      const r = services[probe];
      if (!r) return skip('Probe was not run.');
      if (r.skipped) return skip(r.skipped);
      const actual = { status: r.status ?? null, ...(r.error_code && { error_code: r.error_code }), ...(r.error && { error: r.error }) };
      if (r.status === null) return fail(expected, actual, r.error);
      if (notDeployed && r.status === 404) return warn(expected, actual, notDeployed);
      if (r.error) {
        // A gateway error carries sb-gateway-version and the gateway's body. An Auth error is in Auth's own format.
        const refusal = r.error_origin === 'auth'
          ? `Auth refused it (${r.error_code ?? 'no code'}): ${r.error}`
          : r.error_origin === 'gateway'
            ? `api-gateway refused it (sb-gateway-version ${r.gateway_version ?? 'unknown'}): ${r.error}`
            : null;
        return fail(expected, actual, refusal ?? SERVICE_HINTS[r.status] ?? r.error);
      }
      return pass(expected, { status: r.status, gateway_version: r.gateway_version ?? null, ms: r.ms, ...(r.user_count !== undefined && { user_count: r.user_count }), ...(r.bucket_count !== undefined && { bucket_count: r.bucket_count }) });
    },
  };
}

const FUNCTIONS_NOT_DEPLOYED = 'The test function is not deployed. Run `pnpm run deploy-functions`.';

// The result of one service probe on the results being checked (v1, or v2 in the v2 context), or the skip result.
function serviceProbe(c, name) {
  const s = needResource(c);
  if (s) return { skip: s };
  const services = c.sc.services;
  if (!services || services.skipped) return { skip: skip(services?.skipped ?? 'Service probes were not run.') };
  const r = services[name];
  if (!r) return { skip: skip('Probe was not run.') };
  if (r.skipped) return { skip: skip(r.skipped) };
  return { r };
}

const EDGE_NOT_DEPLOYED =
  'The Edge Function is not deployed. Deploy supabase/functions/whoami-vercel (`supabase functions deploy whoami-vercel`), or set EDGE_FUNCTION_NAME to a deployed function with verify_jwt on.';

const SERVICE_CHECKS = [
  serviceCheck({
    id: 'service_auth_admin_list_users',
    probe: 'auth_admin_list_users',
    description: 'auth.admin.listUsers() (GET /auth/v1/admin/users) accepts the exchanged project token',
    expected: 'HTTP 200 with a users list',
    matrix: ['TX-04', 'TX-07a'],
  }),
  serviceCheck({
    id: 'service_edge_function',
    probe: 'edge_function',
    description: 'An Edge Function with verify_jwt on (EDGE_FUNCTION_NAME, default whoami-vercel) accepts the exchanged project token',
    expected: 'HTTP 200',
    notDeployed: EDGE_NOT_DEPLOYED,
    matrix: ['TX-05'],
  }),
  {
    id: 'service_edge_function_no_token',
    group: 'services',
    gateway: ['edge_function_no_token'],
    description: 'Control: the Edge Function with verify_jwt on rejects a request with an invalid token (401)',
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      const services = c.sc.services;
      if (!services || services.skipped) return skip(services?.skipped ?? 'Service probes were not run.');
      const r = services.edge_function_no_token;
      if (!r) return skip('Probe was not run.');
      if (r.skipped) return skip(r.skipped);
      const expected = 'HTTP 401';
      const actual = { status: r.status ?? null, ...(r.error && { error: r.error }) };
      if (r.status === 404) return warn(expected, actual, EDGE_NOT_DEPLOYED);
      if (r.status === 401) return pass(expected, actual);
      if (r.status === null) return fail(expected, actual, r.error);
      return fail(expected, actual, 'The function answered a request with an invalid JWT, so verify_jwt is off.');
    },
  },
  serviceCheck({
    id: 'service_storage_list',
    probe: 'storage_list',
    description: 'storage.listBuckets() (GET /storage/v1/bucket) accepts the resource token',
    expected: 'HTTP 200 with a bucket list',
  }),
  {
    id: 'service_edge_function_self_verify',
    group: 'services',
    matrix: ['TX-06'],
    description: 'An Edge Function with verify_jwt off (verify-vercel) verifies the Vercel resource token itself, with no exchange',
    run: (c) => {
      const p = serviceProbe(c, 'edge_function_self_verify');
      if (p.skip) return p.skip;
      const r = p.r;
      const expected = 'HTTP 200, token verified by the function';
      const actual = { status: r.status ?? null, ...(r.error && { error: r.error }) };
      if (r.status === 404) return warn(expected, actual, FUNCTIONS_NOT_DEPLOYED);
      if (r.status === null) return fail(expected, actual, r.error);
      if (r.error) {
        return fail(expected, actual, r.status === 401
          ? `The Functions ingress or the function rejected the Vercel resource token: ${r.error}`
          : r.error);
      }
      return pass(expected, { status: r.status, ms: r.ms, gateway_version: r.gateway_version, request_id: r.request_id ?? null });
    },
  },
  {
    id: 'service_edge_function_header_echo',
    group: 'services',
    matrix: ['TX-07b'],
    description: 'Echo functions with verify_jwt off (echo-headers) and on (echo-headers-jwt) receive the exchanged JWT in Authorization unchanged',
    run: (c) => {
      const off = serviceProbe(c, 'header_echo');
      if (off.skip) return off.skip;
      const on = serviceProbe(c, 'header_echo_jwt');
      if (on.skip) return on.skip;
      const describe = (r) => ({
        function: r.function,
        status: r.status ?? null,
        ...(r.status === 200 ? { authorization_matches: r.authorization_matches, sb_api_key_present: r.sb_api_key_present } : { function_ran: Boolean(r.echo_header) }),
        request_id: r.request_id ?? null,
      });
      const expected = 'verify_jwt off and on: HTTP 200 and Authorization is the exchanged JWT';
      const actual = { verify_jwt_off: describe(off.r), verify_jwt_on: describe(on.r) };
      const problems = [];
      for (const [label, r] of [['verify_jwt off', off.r], ['verify_jwt on', on.r]]) {
        if (r.status === 404) return warn(expected, actual, FUNCTIONS_NOT_DEPLOYED);
        if (r.status === 200) {
          if (!r.authorization_matches) problems.push(`${label}: Authorization differs from the exchanged JWT`);
        } else if (r.status === 401 && !r.echo_header) {
          problems.push(`${label}: 401 and the function did not run, so the Functions ingress refused the exchanged JWT`);
        } else {
          problems.push(`${label}: HTTP ${r.status ?? 'no answer'}${r.error ? ` (${r.error})` : ''}`);
        }
      }
      return problems.length ? fail(expected, actual, problems.join('; ')) : pass(expected, actual);
    },
  },
  {
    id: 'gateway_accepts_extra_claims',
    group: 'services',
    matrix: ['TX-07a'],
    gateway: ['database_identity'],
    description: 'The gateway accepts the resource token with its extra act and environment claims',
    run: (c) => {
      const s = needDb(c);
      if (s) return s;
      const claims = { act: c.res.act ?? null, environment: c.res.environment ?? null };
      const missing = Object.keys(claims).filter((k) => !claims[k]);
      if (missing.length) return warn('token with act and environment claims', claims, `The token has no ${missing.join(' or ')} claim, so acceptance of it is not tested.`);
      if (c.db.error) return fail('accepted', c.db.error_code ?? c.db.error, 'The gateway or Supabase rejected a token that carries act and environment claims.');
      return pass('accepted', { act_sub: claims.act.sub ?? null, environment: claims.environment });
    },
  },
  {
    id: 'api_rest_graphql_exchanged',
    group: 'services',
    matrix: ['API-05'],
    gateway: ['rest_exchanged', 'graphql_exchanged'],
    description: 'Data API select over REST and GraphQL with the exchanged token as bearer and the publishable key as apikey returns 200 and the same rows as with the Vercel token',
    run: (c) => {
      const rest = serviceProbe(c, 'rest_exchanged');
      if (rest.skip) return rest.skip;
      const gql = serviceProbe(c, 'graphql_exchanged');
      if (gql.skip) return gql.skip;
      const expected = '200 on REST and GraphQL, same rows as with the Vercel token (API-01)';
      const shownRead = (r) => ({ status: r.status ?? null, row_count: r.row_count ?? null, ...(r.error && { error: r.error }), gateway_version: r.gateway_version ?? null, request_id: r.request_id ?? null });
      const vercelRows = c.apiMatrix?.rest_graphql?.rest?.rows_sha256 ?? null;
      const actual = { rest: shownRead(rest.r), graphql: shownRead(gql.r) };
      const problems = [];
      for (const [label, r] of [['REST', rest.r], ['GraphQL', gql.r]]) if (!okStatus(r) || r.error) problems.push(describeFailure(label, r));
      if (!problems.length) {
        if (rest.r.rows_sha256 !== gql.r.rows_sha256) problems.push('GraphQL rows differ from the REST rows');
        if (vercelRows && rest.r.rows_sha256 !== vercelRows) problems.push('the rows differ from the rows read with the Vercel token (API-01)');
      }
      if (problems.length) return fail(expected, actual, problems.join('; '));
      if (!rest.r.row_count) return warn(expected, actual, `public.countries has no rows, so equal rows prove little. ${MIGRATION_HINT}`);
      return pass(expected, actual, vercelRows ? undefined : 'API-01 read no rows with the Vercel token, so only REST and GraphQL were compared.');
    },
  },
  {
    id: 'service_edge_function_self_verify_exchanged',
    group: 'services',
    matrix: ['TX-09'],
    description: "An Edge Function with verify_jwt off (verify-supabase) verifies the exchanged token itself against the project's JWKS",
    run: (c) => {
      const p = serviceProbe(c, 'edge_function_self_verify_exchanged');
      if (p.skip) return p.skip;
      const r = p.r;
      const expected = 'HTTP 200, exchanged token verified by the function';
      const actual = { status: r.status ?? null, ...(r.error && { error: r.error }) };
      if (r.status === 404) return warn(expected, actual, FUNCTIONS_NOT_DEPLOYED);
      if (r.status === null) return fail(expected, actual, r.error);
      if (r.error && /HS256/.test(r.error)) {
        return warn(expected, actual, 'The project signs with the legacy JWT secret, which has no public key, so the function cannot verify the token from the JWKS. Rotate to asymmetric signing keys.');
      }
      if (r.error) return fail(expected, actual, `verify-supabase refused the exchanged token: ${r.error}`);
      return pass(expected, { status: r.status, ms: r.ms, gateway_version: r.gateway_version, request_id: r.request_id ?? null });
    },
  },
];

// The result of one API probe (data.api_matrix), or the skip result.
function apiProbe(c, name) {
  const s = needResource(c);
  if (s) return { skip: s };
  const api = c.apiMatrix;
  if (!api) return { skip: skip('API probes were not run.') };
  if (api.skipped) return { skip: skip(api.skipped) };
  const r = api[name];
  if (!r) return { skip: skip('Probe was not run.') };
  return { r };
}

const MIGRATION_HINT = 'Apply the migrations in supabase/migrations (`pnpm run bootstrap`).';
const okStatus = (r) => r?.status >= 200 && r?.status < 300;
const describeFailure = (label, r) => `${label}: HTTP ${r?.status ?? 'no answer'}${r?.error ? ` (${r.error})` : ''}`;

// API-02 (resource token) and API-06 (exchanged token): list, upload, download and delete in the probe bucket.
function storageRoundTripCheck({ id, probe, matrix, description }) {
  return {
    id,
    group: 'api_matrix',
    matrix,
    description,
    run: (c) => {
      const p = apiProbe(c, probe);
      if (p.skip) return p.skip;
      const r = p.r;
      if (r.skipped) return skip(r.skipped);
      const expected = 'list, upload, download (same bytes) and delete succeed';
      const problems = [];
      for (const step of ['list', 'upload', 'download', 'delete']) if (!r[step] || r[step].error || !okStatus(r[step])) problems.push(describeFailure(step, r[step]));
      if (r.download?.matches === false) problems.push('the downloaded bytes differ from the uploaded bytes');
      if (problems.length) {
        const missing = r.list?.status === 404 || r.upload?.status === 404;
        return fail(expected, r, `${problems.join('; ')}${missing ? `. ${MIGRATION_HINT}` : ''}`);
      }
      return pass(expected, r);
    },
  };
}

// API-04 (resource token) and API-07 (exchanged token): a postgres_changes subscription receives an insert.
function realtimeChangesCheck({ id, probe, matrix, description }) {
  return {
    id,
    group: 'api_matrix',
    matrix,
    description,
    run: (c) => {
      const p = apiProbe(c, probe);
      if (p.skip) return p.skip;
      const r = p.r;
      if (r.skipped) return skip(r.skipped);
      const expected = 'channel joins and receives the change';
      const actual = { subscribed: r.subscribed, received: r.received, ms: r.ms, ...(r.error && { error: r.error }) };
      if (r.received) return pass(expected, actual);
      if (r.error && /within \d+ ms/.test(r.error)) return warn(expected, actual, `Inconclusive: ${r.error}.`);
      return fail(expected, actual, r.error ?? 'No change event arrived.');
    },
  };
}

const API_CHECKS = [
  {
    id: 'api_rest_graphql_rows',
    group: 'api_matrix',
    matrix: ['API-01'],
    description: 'Data API select over REST and GraphQL with the token as bearer and the publishable key as apikey returns 200 and the same rows as service_role',
    run: (c) => {
      const p = apiProbe(c, 'rest_graphql');
      if (p.skip) return p.skip;
      const r = p.r;
      const expected = '200 on REST and GraphQL, same rows as the service_role reference';
      const actual = { rest: r.rest, graphql: r.graphql, reference: r.reference, matches_reference: r.matches_reference };
      const problems = [];
      for (const [label, x] of [['REST', r.rest], ['GraphQL', r.graphql]]) if (!okStatus(x) || x.error) problems.push(describeFailure(label, x));
      if (r.reference.status !== undefined && !okStatus(r.reference)) problems.push(describeFailure('service_role reference', r.reference));
      if (r.matches_reference.rest === false) problems.push('REST rows differ from the service_role rows');
      if (r.matches_reference.graphql === false) problems.push('GraphQL rows differ from the service_role rows');
      if (problems.length) return fail(expected, actual, problems.join('; '));
      if (r.reference.skipped) return warn(expected, actual, `No service_role reference: ${r.reference.skipped}. A secretless project has no static service_role key; the reference is the exchanged token.`);
      if (!r.rest.row_count) return warn(expected, actual, `public.countries has no rows, so equal rows prove little. ${MIGRATION_HINT}`);
      return pass(expected, actual);
    },
  },
  storageRoundTripCheck({
    id: 'api_storage_round_trip',
    probe: 'storage_round_trip',
    matrix: ['API-02'],
    description: `Storage list, upload and download over REST with the token (private bucket vercel-oidc-probe) all succeed`,
  }),
  storageRoundTripCheck({
    id: 'api_storage_round_trip_exchanged',
    probe: 'storage_round_trip_exchanged',
    matrix: ['API-06'],
    description: `Storage list, upload and download over REST with the exchanged token (private bucket vercel-oidc-probe) all succeed`,
  }),
  {
    id: 'api_storage_s3',
    group: 'api_matrix',
    matrix: ['API-03'],
    description: 'Storage over the S3 protocol (ListBuckets, SigV4, session token) accepts the token',
    run: (c) => {
      const p = apiProbe(c, 's3');
      if (p.skip) return p.skip;
      const r = p.r;
      const expected = 'HTTP 200 from ListBuckets';
      if (r.skipped) return warn(expected, null, r.skipped);
      const actual = { status: r.status ?? null, region: r.region, ...(r.error && { error: r.error }), ...(r.bucket_count !== undefined && { bucket_count: r.bucket_count }) };
      return okStatus(r) ? pass(expected, actual) : fail(expected, actual, r.error ?? `HTTP ${r.status}`);
    },
  },
  realtimeChangesCheck({
    id: 'api_realtime_postgres_changes',
    probe: 'realtime',
    matrix: ['API-04'],
    description: 'A Realtime subscription with the token and the apikey joins the channel and receives a change (insert into public.realtime_probe)',
  }),
  realtimeChangesCheck({
    id: 'api_realtime_postgres_changes_exchanged',
    probe: 'realtime_exchanged',
    matrix: ['API-07'],
    description: 'A Realtime subscription with the exchanged token and the apikey joins the channel and receives a change (insert into public.realtime_probe)',
  }),
];

// ---- Negative checks (N-xx, X-xx): every request must be refused. ----
// A verdict is one of: rejected, accepted (a regression), wrong (refused with the wrong error), inconclusive, skipped.
const is2xx = (status) => status >= 200 && status < 300;
const INTERNAL_DETAIL = /\bat\s+\S+\s*\(|\w+\.(?:js|ts|go|rs|py):\d+|node_modules|\/(?:usr|app|var|home|src)\/|\b(?:select|insert|update|delete)\b.+\b(?:from|into|set)\b|ECONN|ENOTFOUND|ETIMEDOUT|stack trace|traceback|panic:|goroutine/i;
const MAX_DESCRIPTION_CHARS = 300;
const leaksDetail = (r) => (r.description_length ?? 0) > MAX_DESCRIPTION_CHARS || INTERNAL_DETAIL.test(r.error_description ?? '');
const verdict = (result, reason) => ({ result, ...(reason && { reason }) });

// statuses: a list of statuses, or 'any' for any 3xx or 4xx.
function httpVerdict(r, statuses) {
  if (!r) return verdict('skipped', 'not run');
  if (r.skipped) return verdict('skipped', r.skipped);
  if (r.status === null || r.status === undefined) return verdict('inconclusive', `no answer${r.error ? `: ${r.error}` : ''}`);
  if (is2xx(r.status)) return verdict('accepted');
  if (r.status >= 500) return verdict('inconclusive', `HTTP ${r.status}`);
  const ok = statuses === 'any' ? r.status >= 300 : statuses.includes(r.status);
  return ok ? verdict('rejected') : verdict('inconclusive', `HTTP ${r.status}, expected ${statuses === 'any' ? 'a 3xx or 4xx' : statuses.join(' or ')}`);
}

// A private channel join over the websocket: SUBSCRIBED is accepted, CHANNEL_ERROR is a refusal, anything else proves nothing.
function realtimeJoinVerdict(r) {
  if (!r) return verdict('skipped', 'not run');
  if (r.skipped) return verdict('skipped', r.skipped);
  if (r.status === 'SUBSCRIBED') return verdict('accepted');
  if (r.status === 'CHANNEL_ERROR') return verdict('rejected');
  return verdict('inconclusive', `no answer${r.error ? `: ${r.error}` : ''}`);
}

function loginVerdict(r) {
  if (!r) return verdict('skipped', 'not run');
  if (r.skipped) return verdict('skipped', r.skipped);
  if (r.current_user) return verdict('accepted');
  return isAuthFailure(r) ? verdict('rejected') : verdict('inconclusive', r.error ?? 'no answer');
}

// A refusal proves nothing when its control (the same request with a token the service accepts) did not succeed.
const controlled = (v, control) => (v.result === 'rejected' && control && !control.ok ? verdict('inconclusive', `${control.reason}, so a refusal proves nothing`) : v);

// A direct login is skipped, as in jit_direct_login, when the host has no address or only an IPv6 one this runtime cannot reach.
function directLoginVerdict(r) {
  if (r?.resolve_failed) return verdict('skipped', 'the direct host has no IPv4 or IPv6 address');
  if (r?.family === 6 && isNoRoute(r)) return verdict('skipped', 'the direct host has only an IPv6 address, and this runtime has no IPv6 route');
  return loginVerdict(r);
}

// N-13: the JIT route must refuse the exchanged token before its role check. A 403 role mismatch means mgmt-api
// authenticated the project-signed token, which the OIDC-secretless doc says verifyJwt does not do.
function jitRouteVerdict(r) {
  const v = httpVerdict(r, [401, 403]);
  if (v.result === 'rejected' && r.status === 403 && r.error?.includes(JIT_ROLE_MISMATCH)) {
    return verdict('inconclusive', `403 "${JIT_ROLE_MISMATCH}": mgmt-api authenticated the project-signed token and only the role check refused it`);
  }
  return v;
}

// N-12: the verify_jwt on echo function. A 401 without the x-echo-function header came from the Functions ingress.
function ingressVerdict(r) {
  if (!r) return verdict('skipped', 'not run');
  if (r.skipped) return verdict('skipped', r.skipped);
  if (r.status === null || r.status === undefined) return verdict('inconclusive', `no answer${r.error ? `: ${r.error}` : ''}`);
  if (is2xx(r.status)) return verdict('accepted');
  if (r.status === 404) return verdict('inconclusive', 'echo-headers-jwt is not deployed; run `pnpm run deploy-functions`');
  if (r.status === 401 && !r.echo_header) return verdict('rejected');
  return verdict('inconclusive', `HTTP ${r.status}${r.echo_header ? ' from the function itself' : ''}`);
}

// `status` pins the HTTP status (X-07: 404). `codes` lists the accepted OAuth error codes (empty: any 4xx).
function exchangeVerdict(r, { codes = [], status } = {}) {
  if (!r) return verdict('skipped', 'not run');
  if (r.skipped) return verdict('skipped', r.skipped);
  if (r.status === null || r.status === undefined) return verdict('inconclusive', `no answer${r.error ? `: ${r.error}` : ''}`);
  if (is2xx(r.status) || r.has_access_token) return verdict('accepted');
  if (r.error_code === 'temporarily_unavailable' || r.status === 429 || r.status >= 500) return verdict('inconclusive', `rate limited or server error (HTTP ${r.status})`);
  if (status !== undefined) return r.status === status ? verdict('rejected') : verdict('wrong', `HTTP ${r.status}, expected ${status}`);
  if (r.status < 400) return verdict('wrong', `HTTP ${r.status}, expected a 4xx`);
  if (codes.length && !codes.includes(r.error_code)) return verdict('wrong', `error ${r.error_code ?? 'none'}, expected ${codes.join(' or ')}`);
  return verdict('rejected');
}

const shown = (r) => {
  if (!r || r.skipped) return r ?? null;
  const { status, error_code: errorCode, code, error, error_description: description, current_user: currentUser } = r;
  return { ...(status !== undefined && { status }), ...(errorCode && { error_code: errorCode }), ...(code && { code }), ...(currentUser && { current_user: currentUser }), ...((error ?? description) && { error: error ?? description }) };
};

// items: [{ label, v (a verdict), r (the result) }]. control: { ok, reason } or null. A refusal proves nothing when the control failed.
function refusalResult(expected, items, control, what = 'accepted the token') {
  const ran = items.filter((i) => i.v.result !== 'skipped');
  if (!ran.length) return skip(items.find((i) => i.v.reason)?.v.reason ?? 'Not run.');
  const actual = Object.fromEntries(ran.map((i) => [i.label, shown(i.r)]));
  const accepted = ran.filter((i) => i.v.result === 'accepted');
  if (accepted.length) return fail(expected, actual, accepted.map((i) => `regression: ${i.label} ${what}`).join('; '));
  const wrong = ran.filter((i) => i.v.result === 'wrong');
  if (wrong.length) return fail(expected, actual, wrong.map((i) => `${i.label}: ${i.v.reason}`).join('; '));
  if (control && !control.ok) return warn(expected, actual, `Inconclusive: ${control.reason}. A refusal proves nothing.`);
  const inconclusive = ran.filter((i) => i.v.result === 'inconclusive');
  if (inconclusive.length) return warn(expected, actual, `Inconclusive: ${inconclusive.map((i) => `${i.label}: ${i.v.reason}`).join('; ')}`);
  return pass(expected, actual);
}

const needNegative = (c) => {
  const s = needResource(c);
  if (s) return s;
  if (!c.negative) return skip('The negative probes were not run.');
  return c.negative.skipped ? skip(c.negative.skipped) : null;
};
const exchangeControl = (c) =>
  c.exchange?.status === 200 && !c.exchange.error
    ? { ok: true }
    : { ok: false, reason: `the control exchange (token_exchange_ok) did not return 200 (${c.exchange?.status ?? c.exchange?.error ?? 'not run'})` };
const loginControl = (c) =>
  c.jit?.postgres_login?.current_user === JIT_ROLE
    ? { ok: true }
    : { ok: false, reason: `the control login (jit_postgres_login) did not run as ${JIT_ROLE}` };
const EXCHANGE_NEGATIVE_NOTE = 'The control is the exchange of token_exchange_ok: when it does not return 200, a refusal proves nothing.';

const NEGATIVE_CHECKS = [
  {
    id: 'neg_pooler_default_role',
    group: 'negative',
    matrix: ['N-01'],
    description: `Pooler login as ${JIT_ROLE}.<ref> with the default-role (service_role) resource token and --jit=true is refused`,
    run: (c) => {
      const s = needNegative(c);
      if (s) return s;
      const r = c.negative.pooler?.default_role;
      return refusalResult('authentication error (28P01)', [{ label: 'pooler login', v: loginVerdict(r), r }], loginControl(c), `logged in as ${r?.current_user} with a service_role token`);
    },
  },
  {
    id: 'neg_pooler_read_only_as_postgres',
    group: 'negative',
    matrix: ['N-03'],
    description: `Pooler login as ${JIT_ROLE}.<ref> with a token minted for ${READ_ONLY_ROLE} is refused: the Postgres user must match the role claim (CTRL-2127)`,
    run: (c) => {
      const s = needNegative(c);
      if (s) return s;
      const r = c.negative.pooler?.read_only_as_postgres;
      const ro = c.dbReadOnly?.login?.current_user === READ_ONLY_ROLE;
      const control = ro ? loginControl(c) : { ok: false, reason: `the control login as ${READ_ONLY_ROLE} (db_read_only_role) did not succeed` };
      return refusalResult('authentication error (28P01)', [{ label: 'pooler login', v: loginVerdict(r), r }], control, `logged in as ${r?.current_user} with a ${READ_ONLY_ROLE} token`);
    },
  },
  {
    id: 'neg_tampered_refused',
    group: 'negative',
    matrix: ['N-08'],
    description: 'A token with a tampered signature is refused on Postgres, Storage, Realtime and the exchange (invalid_grant)',
    run: (c) => {
      const s = needNegative(c);
      if (s) return s;
      const n = c.negative;
      return refusalResult('refused on every surface', [
        { label: 'pooler login', v: loginVerdict(n.pooler?.tampered), r: n.pooler?.tampered },
        { label: 'Storage', v: httpVerdict(n.tampered?.storage, 'any'), r: n.tampered?.storage },
        { label: 'Realtime', v: httpVerdict(n.tampered?.realtime, 'any'), r: n.tampered?.realtime },
        { label: 'exchange', v: exchangeVerdict(n.tampered?.exchange, { codes: ['invalid_grant'] }), r: n.tampered?.exchange },
      ], null, 'accepted a tampered token');
    },
  },
  {
    id: 'neg_postgres_role_on_apis',
    group: 'negative',
    matrix: ['N-09'],
    description: `The Data API, Storage and Realtime refuse a token whose role is ${JIT_ROLE}: they accept only service_role`,
    run: (c) => {
      const s = needNegative(c);
      if (s) return s;
      const a = c.negative.postgres_role_apis;
      if (!a) return skip('The JIT token was not minted.');
      if (a.skipped) return skip(a.skipped);
      return refusalResult('REST 401 or 403; Storage 3xx or 4xx; Realtime private channel join refused (CHANNEL_ERROR)', [
        { label: 'REST', v: httpVerdict(a.rest, [401, 403]), r: a.rest },
        { label: 'Storage', v: httpVerdict(a.storage, 'any'), r: a.storage },
        { label: 'Realtime', v: realtimeJoinVerdict(a.realtime), r: a.realtime },
      ], null, `accepted a ${JIT_ROLE} token`);
    },
  },
  {
    id: 'neg_mgmt_api_outside_jit',
    group: 'negative',
    matrix: ['N-10'],
    description: 'A Management API call outside JIT (GET /v1/projects/<ref>/api-keys) returns 403 for the resource token and for the exchanged token',
    run: (c) => {
      const s = needNegative(c);
      if (s) return s;
      const m = c.negative.mgmt_outside_jit ?? {};
      return refusalResult('HTTP 403 for both', [
        { label: 'resource token', v: httpVerdict(m.resource, [403]), r: m.resource },
        { label: 'exchanged token', v: httpVerdict(m.exchanged, [403]), r: m.exchanged },
      ], null, 'was allowed to call the Management API');
    },
  },
  {
    // Not a `gateway` check: runOnGateways would turn a v2 acceptance into a known-issue warning.
    id: 'neg_resource_token_project_jwt_only',
    group: 'negative',
    matrix: ['N-12'],
    description: "Auth admin (api-gateway v1 and v2) and an Edge Function with verify_jwt on (echo-headers-jwt) refuse the Vercel resource token: they accept only JWTs signed with the project's keys",
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      const v1 = c.sc.services;
      if (!v1 || v1.skipped) return skip(v1?.skipped ?? 'Service probes were not run.');
      const v2 = c.gatewayV2?.services && !c.gatewayV2.services.skipped ? c.gatewayV2.services : null;
      const v2Skipped = { skipped: c.gatewayV2?.services?.skipped ?? 'api-gateway v2 requests were not run.' };
      // A refusal proves something only when the same service accepted the exchanged token.
      const exchangedControl = (r, what) => (okStatus(r) && !r.error
        ? { ok: true }
        : { ok: false, reason: `${what} did not accept the exchanged token (${r?.status ?? r?.skipped ?? r?.error ?? 'not run'})` });
      const authV2 = v2?.auth_admin_resource_token ?? v2Skipped;
      const authV2Verdict = () => {
        const v = controlled(httpVerdict(authV2, [401, 403]), exchangedControl(v2?.auth_admin_list_users, 'Auth admin on v2 (TX-07a)'));
        return v.result === 'rejected' && !isForwarded('v2', authV2.gateway_version) ? verdict('inconclusive', notForwardedReason(authV2.gateway_version)) : v;
      };
      const echo = v1.edge_function_jwt_resource_token;
      return refusalResult('HTTP 401 or 403 from Auth admin on v1 and v2; 401 from the Functions ingress before the function runs', [
        { label: 'Auth admin (v1)', v: controlled(httpVerdict(v1.auth_admin_resource_token, [401, 403]), exchangedControl(v1.auth_admin_list_users, 'Auth admin (TX-04)')), r: v1.auth_admin_resource_token },
        { label: 'Auth admin (v2)', v: v2 ? authV2Verdict() : verdict('skipped', v2Skipped.skipped), r: authV2 },
        { label: 'Edge Function with verify_jwt on', v: controlled(ingressVerdict(echo), exchangedControl(v1.header_echo_jwt, 'echo-headers-jwt (TX-07b)')), r: echo },
      ], null, 'accepted the Vercel resource token');
    },
  },
  {
    id: 'neg_exchanged_token_database',
    group: 'negative',
    matrix: ['N-13'],
    description: `The exchanged token is refused as the Postgres password (pooler login as ${JIT_ROLE}.<ref> with --jit=true, and direct login) and on the JIT route, which accepts Vercel tokens and platform JWTs, not project-signed ones`,
    run: (c) => {
      const s = needNegative(c);
      if (s) return s;
      const x = c.negative.exchanged_db;
      if (!x) return skip('The exchanged-token database probes were not run.');
      if (x.skipped) return skip(x.skipped);
      const directControl = c.jit?.direct_login?.current_user === JIT_ROLE
        ? { ok: true }
        : { ok: false, reason: `the control direct login (jit_direct_login) did not run as ${JIT_ROLE}` };
      return refusalResult('pooler and direct logins refused (28P01); JIT route 401 or 403 without authenticating the token', [
        { label: 'pooler login', v: controlled(loginVerdict(x.pooler), loginControl(c)), r: x.pooler },
        { label: 'direct login', v: controlled(directLoginVerdict(x.direct), directControl), r: x.direct },
        { label: 'JIT route', v: jitRouteVerdict(x.jit_route), r: x.jit_route },
      ], null, 'accepted the exchanged token');
    },
  },
];

// K-11: a token with the wrong alg, iss or exp and a kid no key matches is refused on the JIT route (401 or 403) and on
// the exchange (invalid_grant). Whether the JWKS was fetched is only visible in the mgmt-api logs.
const CRAFTED_LABELS = { hs256: 'alg HS256', wrong_iss: 'wrong iss', past_exp: 'past exp' };
const CRAFTED_CHECKS = [
  {
    id: 'neg_crafted_unknown_kid',
    group: 'negative',
    matrix: ['K-11'],
    description: 'A token with alg HS256, a wrong iss or a past exp, each with an unknown kid, is refused on the JIT route (401 or 403) and on the exchange (invalid_grant)',
    run: (c) => {
      const s = needNegative(c);
      if (s) return s;
      const k = c.negative.crafted;
      if (!k) return skip('The crafted-token probes were not run.');
      if (k.skipped) return skip(k.skipped);
      const items = Object.entries(CRAFTED_LABELS).flatMap(([name, label]) => [
        { label: `JIT ${label}`, v: httpVerdict(k[name]?.jit, [401, 403]), r: k[name]?.jit },
        { label: `exchange ${label}`, v: exchangeVerdict(k[name]?.exchange, { codes: ['invalid_grant'] }), r: k[name]?.exchange },
      ]);
      const result = refusalResult('JIT 401 or 403, exchange invalid_grant, for every variant', items, null, 'accepted a crafted token');
      return result.status === 'pass' ? { ...result, detail: 'The count of JWKS fetches is not visible from here: read it in the mgmt-api logs (it should be zero).' } : result;
    },
  },
];

const needExchangeNegative = (c) => {
  const s = needNegative(c);
  if (s) return s;
  return c.exchange?.skipped ? skip(c.exchange.skipped) : null;
};

const EXCHANGE_NEGATIVE_CHECKS = [
  {
    id: 'exchange_bad_params',
    group: 'token_exchange',
    matrix: ['X-02'],
    description: 'A wrong grant_type, subject_token_type or requested_token_type is a 4xx with unsupported_grant_type, unsupported_token_type or invalid_request; error_description has no internal detail',
    run: (c) => {
      const s = needExchangeNegative(c);
      if (s) return s;
      const x = c.negative.exchange;
      const parts = [
        { label: 'grant_type', r: x.bad_grant_type, codes: ['unsupported_grant_type'] },
        { label: 'subject_token_type', r: x.bad_subject_token_type, codes: ['unsupported_token_type', 'invalid_request'] },
        { label: 'requested_token_type', r: x.bad_requested_token_type, codes: ['unsupported_token_type', 'invalid_request'] },
      ];
      const items = parts.map(({ label, r, codes }) => {
        const v = exchangeVerdict(r, { codes });
        return { label, r, v: v.result === 'rejected' && leaksDetail(r) ? verdict('wrong', 'error_description has internal detail or is longer than 300 characters') : v };
      });
      return refusalResult('4xx with the matching OAuth error and no internal detail', items, exchangeControl(c), 'was accepted');
    },
  },
  {
    id: 'exchange_audience_mismatch',
    group: 'token_exchange',
    matrix: ['X-03'],
    description: 'An exchange whose audience differs from the project ref in the path returns invalid_target',
    run: (c) => {
      const s = needExchangeNegative(c);
      if (s) return s;
      const r = c.negative.exchange.audience_mismatch;
      return refusalResult('invalid_target', [{ label: 'exchange', r, v: exchangeVerdict(r, { codes: ['invalid_target'] }) }], exchangeControl(c), 'was accepted');
    },
  },
  {
    id: 'exchange_non_service_role_subject',
    group: 'token_exchange',
    matrix: ['X-04'],
    description: `A subject token whose role is not service_role (${JIT_ROLE}, ${READ_ONLY_ROLE}) is refused and no token is issued`,
    run: (c) => {
      const s = needExchangeNegative(c);
      if (s) return s;
      const x = c.negative.exchange;
      return refusalResult('4xx, no access_token', [
        { label: `${JIT_ROLE} subject`, r: x.subject_jit, v: exchangeVerdict(x.subject_jit) },
        { label: `${READ_ONLY_ROLE} subject`, r: x.subject_read_only, v: exchangeVerdict(x.subject_read_only) },
      ], exchangeControl(c), 'was exchanged for a token');
    },
  },
  {
    id: 'exchange_untrusted_issuer',
    group: 'token_exchange',
    matrix: ['X-05'],
    description: 'A subject token from an issuer the exchange does not trust (the raw Vercel OIDC token, a Supabase-signed JWT) returns invalid_grant',
    run: (c) => {
      const s = needExchangeNegative(c);
      if (s) return s;
      const x = c.negative.exchange;
      return refusalResult('invalid_grant', [
        { label: 'Vercel OIDC subject', r: x.subject_oidc, v: exchangeVerdict(x.subject_oidc, { codes: ['invalid_grant'] }) },
        { label: 'Supabase JWT subject', r: x.subject_exchanged, v: exchangeVerdict(x.subject_exchanged, { codes: ['invalid_grant'] }) },
      ], exchangeControl(c), 'was exchanged for a token');
    },
  },
  {
    id: 'exchange_unknown_ref',
    group: 'token_exchange',
    matrix: ['X-07'],
    description: 'An exchange for an unknown project ref in the path returns 404 before the handler runs',
    run: (c) => {
      const s = needExchangeNegative(c);
      if (s) return s;
      const r = c.negative.exchange.unknown_ref;
      return refusalResult('HTTP 404', [{ label: 'exchange', r, v: exchangeVerdict(r, { status: 404 }) }], exchangeControl(c), 'was accepted');
    },
  },
  {
    id: 'cross_tenant_exchange',
    group: 'cross_tenant',
    matrix: ['N-05'],
    description: "The token exchange of other tenants refuses this tenant's default-role resource token (POST /v1/projects/<target ref>/oauth/token) with invalid_target",
    run: (c) => {
      const s = needCrossTenantTargets(c);
      if (s) return s;
      const ct = c.crossTenant;
      const withResult = ct.targets.filter((t) => t.exchange);
      if (!withResult.length) return skip('The exchange probes were not run.');
      const control = ct.own?.exchange_control;
      const controlOk = control?.status === 200 && control.has_access_token;
      const items = withResult.map((t) => {
        const healthBad = t.health && !(t.health.status >= 200 && t.health.status < 300);
        const v = exchangeVerdict(t.exchange, { codes: ['invalid_target'] });
        return { label: t.ref, r: t.exchange, v: v.result === 'rejected' || v.result === 'wrong' ? (healthBad ? verdict('inconclusive', `the target ref or key is not valid in this environment (health ${t.health.status ?? t.health.error ?? 'no response'})`) : v) : v };
      });
      const reason = `the control exchange on this tenant did not return 200 (${control?.status ?? control?.error ?? control?.skipped ?? 'not run'})`;
      return refusalResult('invalid_target from every target', items, controlOk ? { ok: true } : { ok: false, reason }, `accepted tenant ${ct.own?.ref}'s token`);
    },
  },
];

const SOAK_NOT_RUN = 'Not run: start the 30-minute soak (/api/soak).';
const SOAK_TOLERANCE_S = 2;
const SOAK_ABOUT_S = 30;

// The soak checks come from /api/soak (30 minutes), not from the diagnostics run.
const SOAK_CHECKS = [
  {
    id: 'soak_pool_token_refresh',
    group: 'soak',
    matrix: ['DB-05'],
    description: 'A connection pool with password: () => getIntegrationToken(...), left running for 30 minutes, still logs in after the first token expired',
    run: (c) => {
      const soak = c.soak;
      if (!soak) return skip(SOAK_NOT_RUN);
      if (soak.skipped) return skip(soak.skipped);
      const expected = 'every login succeeds, including logins after the first token expired';
      const failed = soak.logins.filter((l) => !l.ok);
      const after = soak.logins.filter((l) => l.after_first_expiry);
      const actual = { logins: soak.logins.length, after_first_expiry: after.length, failed: failed.length, duration_s: soak.duration_s };
      if (failed.length) return fail(expected, { ...actual, first_failure: failed[0] }, `${failed.length} of ${soak.logins.length} logins failed; the first at ${failed[0].at_s}s: ${failed[0].error}`);
      if (!after.length) return warn(expected, actual, `The run (${soak.duration_s}s) ended before the first token expired, so no login after the expiry was tested. Run the full 30 minutes.`);
      return pass(expected, actual);
    },
  },
  {
    id: 'soak_exchange_near_expiry',
    group: 'soak',
    matrix: ['TX-03'],
    description: 'Exchanging a subject token with 5 minutes left returns expires_in of about 300: the issued token never outlives its source',
    run: (c) => {
      const soak = c.soak;
      if (!soak) return skip(SOAK_NOT_RUN);
      if (soak.skipped) return skip(soak.skipped);
      const x = soak.exchange;
      const expected = 'expires_in about equal to the 300 s left on the subject token, never more';
      if (!x) return warn(expected, null, 'The run never had a subject token with about 5 minutes left. Run the full 30 minutes.');
      const actual = { subject_remaining_s: x.subject_remaining_s, expires_in: x.expires_in };
      if (x.status !== 200 || typeof x.expires_in !== 'number') return fail(expected, { ...actual, status: x.status }, x.error ?? 'The exchange did not return a token.');
      if (x.expires_in > x.subject_remaining_s + SOAK_TOLERANCE_S) return fail(expected, actual, `The issued token outlives its source by ${x.expires_in - x.subject_remaining_s}s.`);
      if (x.expires_in < x.subject_remaining_s - SOAK_ABOUT_S) return fail(expected, actual, `expires_in is ${x.subject_remaining_s - x.expires_in}s shorter than the time left on the subject token.`);
      return pass(expected, actual);
    },
  },
];

const BURST_NOT_RUN = 'Not run: press "Run burst" (/api/negative-burst).';
const KID_P95_FACTOR = 3;
const KID_LATENCY_FLOOR_MS = 50;
const JWKS_NOTE = 'The count of Vercel JWKS fetches is not visible from here: read it in the server logs.';
const median = (values) => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)];
const p95 = (values) => [...values].sort((a, b) => a - b)[Math.max(0, Math.ceil(values.length * 0.95) - 1)];

// The burst checks come from /api/negative-burst, not from the diagnostics run.
const BURST_CHECKS = [
  {
    id: 'burst_exchange_rate_limit',
    group: 'burst',
    matrix: ['X-08'],
    description: 'More than 60 exchanges a minute for one project return temporarily_unavailable; one address trying many project refs trips the per-address limit',
    run: (c) => {
      const b = c.burst;
      if (!b) return skip(BURST_NOT_RUN);
      if (b.skipped) return skip(b.skipped);
      const expected = 'temporarily_unavailable for the project; the per-address limit trips for many refs';
      const p = b.project_limit;
      const i = b.ip_limit;
      const actual = { project: { sent: p.sent, limit_at: p.limit_at, statuses: p.statuses, elapsed_ms: p.elapsed_ms }, ip: { sent: i.sent, limit_at: i.limit_at, statuses: i.statuses, elapsed_ms: i.elapsed_ms } };
      if (p.first_status !== 200) return warn(expected, actual, `Inconclusive: the first exchange returned ${p.first_status ?? 'no answer'}, not 200 (a limit left by an earlier run?). Wait a minute and run again.`);
      if (p.elapsed_ms >= 60_000) return warn(expected, actual, `Inconclusive: the ${p.sent} exchanges took ${Math.round(p.elapsed_ms / 1000)} s, more than the 60 s window.`);
      if (p.limit_at === null) return fail(expected, actual, `${p.sent} exchanges in ${Math.round(p.elapsed_ms / 1000)} s for one project were not limited (the limit is 60 a minute).`);
      if (i.limit_at === null) return warn(expected, actual, `The project limit tripped at request ${p.limit_at}. The per-address limit did not trip in ${i.sent} requests for random refs: an unknown ref may be answered (404) before the limiter.`);
      return pass(expected, actual, `Project limit at request ${p.limit_at}; per-address limit at request ${i.limit_at} (random refs).`);
    },
  },
  {
    id: 'burst_unknown_kid',
    group: 'burst',
    matrix: ['X-09'],
    description: 'A burst of exchanges with unknown kid values is refused with invalid_grant, with no 5xx and flat latency',
    run: (c) => {
      const b = c.burst;
      if (!b) return skip(BURST_NOT_RUN);
      if (b.skipped) return skip(b.skipped);
      const calls = b.unknown_kid?.calls ?? [];
      const expected = 'every call refused with invalid_grant, no 5xx, p95 latency within 3x of the first 5';
      if (!calls.length) return skip('No unknown-kid exchanges ran.');
      const statuses = calls.reduce((o, r) => ({ ...o, [r.status ?? 'none']: (o[r.status ?? 'none'] ?? 0) + 1 }), {});
      const accepted = calls.filter((r) => is2xx(r.status));
      const serverErrors = calls.filter((r) => r.status === null || r.status >= 500);
      const wrong = calls.filter((r) => r.status >= 300 && r.status < 500 && r.error_code !== 'invalid_grant' && r.error_code !== 'temporarily_unavailable' && r.status !== 429);
      const limited = calls.filter((r) => r.error_code === 'temporarily_unavailable' || r.status === 429);
      const first = median(calls.slice(0, 5).map((r) => r.ms ?? 0));
      const later = p95(calls.map((r) => r.ms ?? 0));
      const actual = { calls: calls.length, statuses, first5_median_ms: first, p95_ms: later };
      if (accepted.length) return fail(expected, actual, `regression: ${accepted.length} exchanges with an unknown kid were accepted`);
      if (serverErrors.length) return fail(expected, actual, `${serverErrors.length} of ${calls.length} requests got a 5xx or no answer`);
      if (wrong.length) return fail(expected, actual, `${wrong.length} answers were not invalid_grant (first: ${wrong[0].status} ${wrong[0].error_code ?? 'no error code'})`);
      if (limited.length) return warn(expected, actual, `Inconclusive: ${limited.length} requests were rate limited. ${JWKS_NOTE}`);
      if (later > Math.max(first, KID_LATENCY_FLOOR_MS) * KID_P95_FACTOR) return warn(expected, actual, `p95 latency (${later} ms) is more than ${KID_P95_FACTOR}x the first requests (${first} ms): a JWKS fetch for each kid? ${JWKS_NOTE}`);
      return pass(expected, actual, JWKS_NOTE);
    },
  },
];

// ---- Signing-key rotation (K-01 to K-04, K-07): from /api/rotation, not from the diagnostics run. ----
const ROTATION_NOT_RUN = 'Not run: press "Watch rotation" (/api/rotation), then rotate the key in Vercel.';
const ROTATION_MGMT_NOTE = 'Whether the new kid reached mgmt-api and the TPA worker is not visible from here: read their logs.';
const needRotation = (c) => {
  if (!c.rotation) return skip(ROTATION_NOT_RUN);
  return c.rotation.skipped ? skip(c.rotation.skipped) : null;
};
const acceptBar = (c) => parseAcceptWithin(c.env?.ROTATION_ACCEPT_WITHIN_S);
const surfaceLimit = (surface, bar) => (STRICT_SURFACES.includes(surface) ? JWKS_MAX_AGE_S : bar);
const listSurfaces = (items) => [...new Set(items.map((i) => i.surface))].join(', ');
// Combines per-surface outcomes: fail, then warn, then pass.
const worstOutcome = (parts) => (parts.some((p) => p.level === 'fail') ? 'fail' : parts.some((p) => p.level === 'warn') ? 'warn' : 'pass');
const outcomeResult = (parts, expected, actual, passDetail) => {
  const status = worstOutcome(parts);
  const problems = parts.filter((p) => p.level !== 'ok').map((p) => `${p.surface}: ${p.note}`).join('; ');
  if (status === 'pass') return pass(expected, actual, passDetail);
  return status === 'fail' ? fail(expected, actual, problems) : warn(expected, actual, problems);
};

const ROTATION_CHECKS = [
  {
    id: 'rotation_publish_no_impact',
    group: 'rotation',
    matrix: ['K-01'],
    description: 'After Vercel publishes a new signing key and before it signs with it, every token keeps working on Postgres (JIT), the Data API, Storage, Realtime and the exchange',
    run: (c) => {
      const s = needRotation(c);
      if (s) return s;
      const r = c.rotation;
      const ev = r.events;
      if (ev.published_at_s === null) return skip('No new key was published during the run. Start the watcher, then rotate the key in Vercel.');
      const expected = 'no refused request between the publication of the new key and the first token signed with it';
      const refused = (r.refused ?? []).filter((x) => x.phase === 'published');
      const unclear = (r.inconclusive ?? []).filter((x) => x.phase === 'published');
      const actual = {
        new_kids: r.new_kids, published_at_s: ev.published_at_s, activated_at_s: ev.activated_at_s,
        seconds_published_before_signing: ev.activated_at_s === null ? null : ev.activated_at_s - ev.published_at_s,
        jwks_cache_control: r.last_jwks?.cache_control ?? null, legs_in_phase: r.phase_legs?.published ?? null, refused: refused.length,
      };
      if (refused.length) return fail(expected, actual, `Refused while the new key was only published: ${listSurfaces(refused)} (first at +${refused[0].at_s} s). ${ROTATION_MGMT_NOTE}`);
      if (!(r.phase_legs?.published > 0)) return warn(expected, actual, 'Inconclusive: the new key was published and used within one check, so no probe ran in between.');
      if (unclear.length) return warn(expected, actual, `Inconclusive: no clear answer from ${listSurfaces(unclear)} while the new key was only published.`);
      return pass(expected, actual, `The new kid first showed in the JWKS at +${ev.published_at_s} s. ${ROTATION_MGMT_NOTE}`);
    },
  },
  {
    id: 'rotation_new_kid_accepted',
    group: 'rotation',
    matrix: ['K-02'],
    description: 'Once Vercel signs with the new key, tokens with the new kid work on Postgres (JIT), the Data API, Storage, Realtime and the exchange, with no failed request',
    run: (c) => {
      const s = needRotation(c);
      if (s) return s;
      const r = c.rotation;
      if (r.events.activated_at_s === null) return skip('Vercel did not sign with a new key during the run. Activate the new key in Vercel while the watcher runs.');
      const expected = 'every request with a new-kid token accepted, on every surface';
      const refused = (r.refused ?? []).filter((x) => x.which === 'fresh' && x.new_kid);
      const unclear = (r.inconclusive ?? []).filter((x) => x.which === 'fresh' && x.new_kid);
      const missing = ROTATION_SURFACES.filter((surface) => r.first_accept?.[surface] === undefined);
      const actual = { new_kid: r.new_kid, activated_at_s: r.events.activated_at_s, first_accept: r.first_accept, refused: refused.length };
      if (refused.length) return fail(expected, actual, `Refused a new-kid token: ${listSurfaces(refused)} (first at +${refused[0].at_s} s, ${refused[0].at_s - r.events.activated_at_s} s after the first new-kid token). The new key was published at least 10 minutes earlier, so it should work at once.`);
      if (unclear.length || missing.length) return warn(expected, actual, `Inconclusive: no accepted answer from ${(missing.length ? missing : [...new Set(unclear.map((i) => i.surface))]).join(', ')}.`);
      return pass(expected, actual);
    },
  },
  {
    id: 'rotation_removed_kid_refused',
    group: 'rotation',
    matrix: ['K-03'],
    description: 'After Vercel removes the old key from the JWKS, a token signed with it is refused by JIT and the exchange within the JWKS max-age (5 minutes), and by the Data API, Storage and Realtime within ROTATION_ACCEPT_WITHIN_S',
    run: (c) => {
      const s = needRotation(c);
      if (s) return s;
      const r = c.rotation;
      const removedAt = r.events.removed_at_s;
      if (removedAt === null) return skip('The old key did not leave the JWKS during the run. Activate the new key with a short grace period (10 minutes or less) and keep the run going.');
      if (r.held_valid_at_removal === false) return skip('The old-kid token held by the watcher had expired when the old key was removed, so a refusal could not be told from an expiry. Use a grace period of 10 minutes or less.');
      const bar = acceptBar(c);
      const expected = `old-kid token refused within ${JWKS_MAX_AGE_S} s (JIT, exchange) and ${bar} s (Data API, Storage, Realtime) of the removal`;
      const obs = r.held_after_removal ?? {};
      const parts = ROTATION_SURFACES.map((surface) => {
        const o = obs[surface];
        const limit = surfaceLimit(surface, bar);
        if (!o || !o.valid_probes) return { surface, level: 'warn', note: 'no probe ran with a token that was still valid' };
        if (o.first_refused_at_s !== null) {
          const delay = o.first_refused_at_s - removedAt;
          if (delay <= limit) return { surface, level: 'ok', delay };
          return { surface, level: STRICT_SURFACES.includes(surface) ? 'fail' : 'warn', delay, note: `refused ${delay} s after the removal, more than ${limit} s` };
        }
        const window = o.last_valid_at_s - removedAt;
        return window >= limit
          ? { surface, level: 'fail', note: `still accepted ${window} s after the removal (limit ${limit} s)` }
          : { surface, level: 'warn', note: `not refused in the ${window} s the token stayed valid (limit ${limit} s)` };
      });
      const actual = { removed_at_s: removedAt, refused_after_s: Object.fromEntries(parts.map((p) => [p.surface, p.delay ?? null])) };
      return outcomeResult(parts, expected, actual, `The old kid left the JWKS at +${removedAt} s.`);
    },
  },
  {
    id: 'rotation_activation_latency',
    group: 'rotation',
    matrix: ['K-04'],
    description: 'JIT and the exchange accept the new kid on the first check; the Data API, Storage and Realtime accept it within ROTATION_ACCEPT_WITHIN_S',
    run: (c) => {
      const s = needRotation(c);
      if (s) return s;
      const r = c.rotation;
      const activatedAt = r.events.activated_at_s;
      if (activatedAt === null) return skip('Vercel did not sign with a new key during the run. Activate the new key in Vercel while the watcher runs.');
      const bar = acceptBar(c);
      const observed = r.duration_s - activatedAt;
      const parts = ROTATION_SURFACES.map((surface) => {
        const at = r.first_accept?.[surface];
        const limit = surfaceLimit(surface, bar);
        if (at === undefined) {
          return observed >= limit
            ? { surface, level: 'fail', note: `never accepted in the ${observed} s since the first new-kid token (limit ${limit} s)` }
            : { surface, level: 'warn', note: `not accepted yet; the run watched only ${observed} s (limit ${limit} s)` };
        }
        const delay = at - activatedAt;
        if (STRICT_SURFACES.includes(surface)) {
          if (delay === 0) return { surface, level: 'ok', delay };
          return { surface, level: delay <= limit ? 'warn' : 'fail', delay, note: `accepted ${delay} s after the first new-kid token, not at once` };
        }
        return delay <= limit ? { surface, level: 'ok', delay } : { surface, level: 'warn', delay, note: `accepted ${delay} s after the first new-kid token, more than ${limit} s` };
      });
      const actual = { activated_at_s: activatedAt, accepted_after_s: Object.fromEntries(parts.map((p) => [p.surface, p.delay ?? null])), accept_within_s: bar };
      return outcomeResult(parts, `JIT and exchange at once, other surfaces within ${bar} s`, actual,
        'The staging trigger signs at least 10 minutes after publishing, so this approximates a brand-new key: the agreed bar for a true out-of-band rotation is CTRL-2523.');
    },
  },
  {
    id: 'rotation_service_disruption',
    group: 'rotation',
    matrix: ['K-07'],
    description: 'While a rotation reaches the project, REST requests and a Realtime socket are sampled: PostgREST restarts and Realtime disconnects are known; clients must recover with no manual step',
    run: (c) => {
      const s = needRotation(c);
      if (s) return s;
      const r = c.rotation;
      const sm = r.sampling;
      if (!sm?.legs) return skip('The watcher sampled no requests.');
      if (r.events.published_at_s === null) return skip('No rotation reached the project during the run.');
      const expected = 'no failed request or socket close, or ones that recover with no manual step';
      const actual = { requests: sm.requests, errors: sm.errors, socket_closes: sm.socket_closes, last_bad_at_s: sm.last_bad_at_s, recovered: sm.last_bad_at_s === null ? null : sm.ok_since_last_bad };
      if (!sm.errors && !sm.socket_closes) return pass(expected, actual, `No error in ${sm.requests} REST requests over ${sm.legs} checks, and the socket stayed open. Check the user docs describe the restarts.`);
      if (sm.ok_since_last_bad) return warn(expected, actual, 'Known until CTRL-2244 and CTRL-2246: PostgREST restarts or Realtime disconnects, and the clients recovered with no manual step. Errors outside a rotation count here too.');
      return fail(expected, actual, 'Requests or the Realtime socket were still failing at the end of the run: clients did not recover on their own.');
    },
  },
];

const JIT_KID_WINDOW_MS = 10_000;
const JIT_KID_NOTE = 'The count of JWKS fetches is only in the mgmt-api logs, and the requests may spread over pods: read it there (at most one per throttle interval).';

const JIT_BURST_CHECKS = [
  {
    id: 'burst_jit_unknown_kid',
    group: 'burst',
    matrix: ['K-10'],
    description: '100 JIT requests with random kid values within 10 seconds are all refused with 403, with no 5xx and flat latency',
    run: (c) => {
      const b = c.burst;
      if (!b) return skip(BURST_NOT_RUN);
      if (b.skipped) return skip(b.skipped);
      const j = b.jit_unknown_kid;
      if (!j || j.skipped) return skip(j?.skipped ?? 'No JIT requests ran.');
      const calls = j.calls ?? [];
      if (!calls.length) return skip('No JIT requests ran.');
      const expected = 'every call 403, no 5xx, p95 latency within 3x of the first 5, all sent within 10 s';
      const statuses = calls.reduce((o, r) => ({ ...o, [r.status ?? 'none']: (o[r.status ?? 'none'] ?? 0) + 1 }), {});
      const first = median(calls.slice(0, 5).map((r) => r.ms ?? 0));
      const later = p95(calls.map((r) => r.ms ?? 0));
      const actual = { calls: calls.length, statuses, elapsed_ms: j.elapsed_ms ?? null, first5_median_ms: first, p95_ms: later };
      const accepted = calls.filter((r) => is2xx(r.status));
      const serverErrors = calls.filter((r) => r.status === null || r.status >= 500);
      const limited = calls.filter((r) => r.status === 429);
      const wrong = calls.filter((r) => r.status >= 300 && r.status < 500 && r.status !== 403 && r.status !== 429);
      if (accepted.length) return fail(expected, actual, `regression: ${accepted.length} JIT requests with an unknown kid were accepted`);
      if (serverErrors.length) return fail(expected, actual, `${serverErrors.length} of ${calls.length} requests got a 5xx or no answer`);
      if (wrong.length) return fail(expected, actual, `${wrong.length} answers were not 403 (first: ${wrong[0].status})`);
      if (limited.length) return warn(expected, actual, `Inconclusive: ${limited.length} requests were rate limited. ${JIT_KID_NOTE}`);
      if ((j.elapsed_ms ?? 0) > JIT_KID_WINDOW_MS) return warn(expected, actual, `Inconclusive: the ${calls.length} requests took ${Math.round(j.elapsed_ms / 1000)} s, more than the 10 s throttle window. ${JIT_KID_NOTE}`);
      if (later > Math.max(first, KID_LATENCY_FLOOR_MS) * KID_P95_FACTOR) return warn(expected, actual, `p95 latency (${later} ms) is more than ${KID_P95_FACTOR}x the first requests (${first} ms): a JWKS fetch for each kid? ${JIT_KID_NOTE}`);
      return pass(expected, actual, JIT_KID_NOTE);
    },
  },
];

const SOAK_EXPIRED_CHECKS = [
  {
    id: 'soak_expired_token_refused',
    group: 'soak',
    matrix: ['N-07'],
    description: 'After the soak, the first (expired) tokens are refused on Postgres, the Data API, Storage, Realtime and the exchange',
    run: (c) => {
      const soak = c.soak;
      if (!soak) return skip(SOAK_NOT_RUN);
      if (soak.skipped) return skip(soak.skipped);
      const e = soak.expired;
      if (!e) return skip('The run ended before the first tokens expired, so no expired token was tested. Run the full 30 minutes.');
      return refusalResult('refused on every surface', [
        { label: 'pooler login', r: e.pooler, v: loginVerdict(e.pooler) },
        { label: 'REST', r: e.apis?.rest, v: httpVerdict(e.apis?.rest, [401, 403]) },
        { label: 'Storage', r: e.apis?.storage, v: httpVerdict(e.apis?.storage, 'any') },
        { label: 'Realtime', r: e.apis?.realtime, v: httpVerdict(e.apis?.realtime, 'any') },
        { label: 'exchange', r: e.exchange, v: exchangeVerdict(e.exchange, { codes: ['invalid_grant'] }) },
      ], null, 'accepted an expired token');
    },
  },
];

// ---- Branching (B-), credential mode (M-) and regression (R-) rows -------------------------------------------------

// A check of these rows can combine other checks. part() is one finished result with a label, aggregate() is the worst
// of the parts (fail, warn, skip, pass), and the detail names every part that did not pass.
const part = (label, r) => ({ label, status: r.status, detail: r.detail ?? null });
const aggregate = (expected, actual, parts, extra) => {
  const notes = parts
    .filter((p) => p.status !== 'pass')
    .map((p) => `${p.label}: ${p.status}${p.detail ? ` (${p.detail})` : ''}`)
    .join('; ');
  return result(rowStatus(parts.map((p) => p.status)), expected, actual, [notes, extra].filter(Boolean).join(' ') || null);
};
const runById = async (id, c, deps) => part(id, await runOne(CHECKS.find((x) => x.id === id), c, deps));
const runByIds = (ids, c, deps) => Promise.all(ids.map((id) => runById(id, c, deps)));

const isPreviewLike = (c) => c.envInfo.kind === 'preview' || c.envInfo.kind === 'custom';
const notKind = (c, kinds, row) =>
  kinds.includes(c.envInfo.kind) ? null : skip(`${row} applies to ${kinds.join(' and ')} deployments; this one is ${c.envInfo.kind ?? 'not on Vercel'}.`);

// Names of the env vars that hold a long-lived secret (names only).
function staticSecretNames(env) {
  const secret = [...new Set([
    ...SECRET_ENV_VARS.filter((n) => env[n]),
    ...Object.keys(env).filter((n) => isSecretValue(env[n])),
  ])].sort();
  return { secret, postgres: POSTGRES_SECRET_ENV_VARS.filter((n) => env[n]) };
}

// B-01 (preview) and B-04 (custom environment): the resource token belongs to the project the deployment talks to,
// which is the Supabase branch, and not to its parent.
function branchClaims(c) {
  const urlRef = c.url?.project_ref;
  if (!urlRef) return skip('SUPABASE_URL is not a <ref>.supabase.co host (custom domain?).');
  const parent = c.env.BRANCH_PARENT_PROJECT_REF;
  const claimRef = c.res.sub ?? null;
  const expected = { token_ref: urlRef, parent_ref: parent ? `not ${parent}` : '(set BRANCH_PARENT_PROJECT_REF)', environment: c.envInfo.kind === 'preview' ? 'preview' : c.envInfo.target_env };
  const actual = { token_ref: claimRef, supabase_url_ref: urlRef, environment: c.res.environment ?? null };
  const problems = [];
  if (claimRef !== urlRef) problems.push(`The token sub (${claimRef ?? 'missing'}) is not the project in SUPABASE_URL (${urlRef}).`);
  if (c.res.ref !== undefined && c.res.ref !== urlRef) problems.push(`The token ref claim (${c.res.ref}) is not the project in SUPABASE_URL.`);
  if (parent && (claimRef === parent || urlRef === parent)) problems.push(`The deployment talks to the parent project ${parent}, not a branch.`);
  if (problems.length) return fail(expected, actual, problems.join(' '));
  const env = c.res.environment;
  if (!env) return warn(expected, actual, 'environment claim is absent (it can be removed via customClaims).');
  const accepted = c.envInfo.kind === 'preview' ? ['preview'] : ['preview', c.envInfo.target_env];
  if (!accepted.includes(env)) return warn(expected, actual, `environment claim is "${env}"; expected ${accepted.join(' or ')}.`);
  if (!parent) return warn(expected, actual, 'Set BRANCH_PARENT_PROJECT_REF to the production project ref to prove the token is not the parent\'s.');
  return pass(expected, actual);
}

// B-02 and B-04: no static secrets in the env of the deployment, and, when VERCEL_API_TOKEN is set, none assigned to
// preview or a custom environment in the Vercel project.
function branchNoStaticSecrets(c) {
  if (c.mode.declared && c.mode.static) return skip(`The resource is declared ${c.mode.raw}, so static secrets are expected; see R-03 for the branch env vars.`);
  const { secret, postgres } = staticSecretNames(c.env);
  const found = [...secret, ...postgres];
  const expected = 'no secret key or Postgres password env vars';
  if (found.length) return fail(expected, found, `Static secrets reached this ${c.envInfo.kind} deployment: ${found.join(', ')}. An OIDC-only resource must not sync them (CTRL-2164).`);
  const api = c.branching?.vercel_env_vars;
  if (!api || api.skipped) return warn(expected, 'none in this deployment', `Not verified in the Vercel project: ${api?.skipped ?? 'the Vercel env var list was not read'}. Set VERCEL_API_TOKEN to list the project env vars.`);
  if (api.error) return warn(expected, 'none in this deployment', `The Vercel env var list could not be read: ${api.error}`);
  if (api.static_vars.length) {
    return fail(expected, api.static_vars, `The Vercel project has static secrets for preview or a custom environment: ${api.static_vars.map((v) => `${v.key} (${v.target.join(', ') || 'custom environment'})`).join(', ')}.`);
  }
  return pass(expected, 'none in this deployment or in the Vercel project', `${api.total} env vars read.`);
}

const BRANCH_DOWNSTREAM = ['jit_postgres_login', 'api_rest_graphql_rows', 'token_exchange_ok'];

// The claims and secret rules for a branch-like deployment, with Postgres, the Data API and the exchange running
// against it. The downstream parts are the checks of DB-01, API-01 and TX-01.
async function branchRules(c, deps, { downstream }) {
  const s = needResource(c);
  if (s) return s;
  const claims = branchClaims(c);
  const parts = [part('claims', claims), part('secrets', branchNoStaticSecrets(c))];
  if (downstream) parts.push(...await runByIds(BRANCH_DOWNSTREAM, c, deps));
  return aggregate('token points at the branch; Postgres, Data API and the exchange work; no static secrets', { claims: claims.actual ?? null }, parts);
}

const BRANCH_CHECKS = [
  {
    id: 'branch_claims_point_at_branch',
    group: 'branching',
    matrix: ['B-01'],
    description: "On a preview deployment, the resource token's claims point at the Supabase branch in SUPABASE_URL (not the parent project), and Postgres, the Data API and the exchange work against it",
    run: async (c, deps) => {
      const s = notKind(c, ['preview'], 'B-01') || needResource(c);
      if (s) return s;
      const claims = branchClaims(c);
      const parts = [part('claims', claims), ...await runByIds(BRANCH_DOWNSTREAM, c, deps)];
      return aggregate('token ref = branch ref; Postgres, Data API and the exchange work', claims.actual ?? null, parts);
    },
  },
  {
    id: 'branch_no_static_secrets',
    group: 'branching',
    matrix: ['B-02'],
    description: 'On a preview deployment, no static secrets are in the env vars, and none are synced to preview in the Vercel project (CTRL-2164)',
    run: (c) => {
      const s = notKind(c, ['preview'], 'B-02');
      return s || branchNoStaticSecrets(c);
    },
  },
  {
    id: 'branch_sibling_refused',
    group: 'branching',
    matrix: ['B-03'],
    description: "The sibling project (the parent from a preview deployment, the branch from production) refuses this deployment's resource token on every service and the exchange",
    run: async (c, deps) => {
      const sibling = c.branchSibling;
      if (!sibling) return skip('Set BRANCH_SIBLING_TARGET (<ref>=<publishable key>) and run /api/cross-tenant.');
      if (sibling.error) return fail('a valid BRANCH_SIBLING_TARGET entry', null, sibling.error);
      const s = needCrossTenant(c);
      if (s) return s;
      const only = { ...c, crossTenant: { ...c.crossTenant, targets: c.crossTenant.targets.filter((t) => t.ref === sibling.ref) } };
      if (!only.crossTenant.targets.length) return skip(`The sibling ${sibling.ref} is not among the probed targets.`);
      const direction = c.envInfo.kind === 'production' ? 'production token → branch' : 'branch token → production';
      const ids = CHECKS.filter((x) => x.group === 'cross_tenant' && x.id.startsWith('cross_tenant_') && !BRANCH_SIBLING_SKIP.includes(x.id)).map((x) => x.id);
      const parts = await Promise.all(ids.map(async (id) => part(id.replace('cross_tenant_', ''), await runOne(CHECKS.find((x) => x.id === id), only, deps))));
      // A probe that did not run (for example the JIT probes without a JIT token) is named, not counted.
      const ran = parts.filter((p) => p.status !== 'skip');
      if (!ran.length) return skip('None of the cross-tenant probes ran for the sibling.');
      const notRun = parts.filter((p) => p.status === 'skip').map((p) => p.label);
      return aggregate(`${direction}: refused everywhere`, { sibling: sibling.ref, direction }, ran, notRun.length ? `Not run: ${notRun.join(', ')}.` : undefined);
    },
  },
  {
    id: 'custom_environment_rules',
    group: 'branching',
    matrix: ['B-04'],
    description: 'A custom Vercel environment (VERCEL_TARGET_ENV is not production, preview or development) gets the same rules as preview: token points at the branch, no static secrets',
    run: async (c, deps) => {
      const s = notKind(c, ['custom'], 'B-04');
      return s || branchRules(c, deps, { downstream: true });
    },
  },
];

// The targets list, the gateway coverage and the regional S3 check are not evaluated per sibling.
const BRANCH_SIBLING_SKIP = ['cross_tenant_targets', 'cross_tenant_gateway_coverage', 'cross_tenant_storage_s3'];

const needMode = (c, row, accepts) => {
  if (!c.mode.declared) return skip(`Set EXPECTED_CREDENTIAL_TYPES (${accepts}) to run ${row}.`);
  if (!c.mode.valid) return fail(accepts, c.mode.raw, 'EXPECTED_CREDENTIAL_TYPES must be oidc, static, static,oidc or none.');
  return null;
};

const missingStaticSet = (env) => STATIC_SECRET_SET.filter((n) => !env[n]);

const MODE_CHECKS = [
  {
    id: 'credential_mode_static',
    group: 'credential_mode',
    matrix: ['M-01'],
    description: 'A resource with credentialTypes ["static"] (or none) gets the full static secret set synced, and minting a Vercel token fails with 409 resource_oidc_not_enabled',
    run: (c) => {
      const s = needMode(c, 'M-01', 'static or none');
      if (s) return s;
      if (c.mode.oidc) return skip(`The resource is declared ${c.mode.raw}; M-01 applies to static or none, see M-02.`);
      const expected = { secrets_synced: STATIC_SECRET_SET, mint: '409 resource_oidc_not_enabled' };
      const missing = missingStaticSet(c.env);
      const rt = c.sc.resource_token ?? {};
      const code = parseMintErrorCode(rt.response_body);
      const mint = c.minted ? 'minted' : rt.status ? `${rt.status} ${code ?? ''}`.trim() : (rt.error ?? 'not attempted');
      const actual = { missing_secrets: missing, mint };
      const problems = [];
      if (missing.length) problems.push(`These secrets were not synced: ${missing.join(', ')}.`);
      if (c.minted) problems.push('Vercel minted a token for a resource without oidc in credentialTypes.');
      else if (!rt.status) return rt.error ? skip(`The mint was not attempted: ${rt.error}.`) : skip('No Vercel OIDC token, so minting was not attempted.');
      else if (rt.status !== 409 || code !== 'resource_oidc_not_enabled') problems.push(`Minting returned ${rt.status}${code ? ` ${code}` : ''}, not 409 resource_oidc_not_enabled.`);
      return problems.length ? fail(expected, actual, problems.join(' ')) : pass(expected, actual);
    },
  },
  {
    id: 'credential_mode_static_and_oidc',
    group: 'credential_mode',
    matrix: ['M-02'],
    description: 'A resource with credentialTypes ["static", "oidc"] gets the full static secret set and can mint a Vercel token; Postgres and the Data API work with the static secret and with the minted token',
    run: async (c, deps) => {
      const s = needMode(c, 'M-02', 'static,oidc');
      if (s) return s;
      if (!(c.mode.static && c.mode.oidc)) return skip(`The resource is declared ${c.mode.raw}; M-02 applies to static,oidc.`);
      const expected = 'static secrets synced, token minted, DB-01 and API-01 pass with both credentials';
      const missing = missingStaticSet(c.env);
      const rt = c.sc.resource_token ?? {};
      const code = parseMintErrorCode(rt.response_body);
      const parts = [
        part('static secrets', missing.length ? fail(null, null, `not synced: ${missing.join(', ')}`) : pass()),
        part('mint', c.minted ? pass() : fail(null, null, `${rt.status ?? 'no answer'}${code ? ` ${code}` : ''}: ${MINT_ERROR_HINTS[code] ?? rt.error ?? 'minting failed'}`)),
        ...await runByIds(['static_postgres_url_login', 'static_service_role_rest', 'jit_postgres_login', 'api_rest_graphql_rows'], c, deps),
      ];
      return aggregate(expected, { missing_secrets: missing, minted: c.minted }, parts);
    },
  },
];

const staticDeclared = (c) => (c.mode.declared && !c.mode.static ? skip(`The resource is declared ${c.mode.raw} (no static credentials).`) : null);
const needStatic = (c, key, name) => {
  const s = staticDeclared(c);
  if (s) return s;
  if (!c.staticProbes) return skip('The static credential probes were not run.');
  const r = c.staticProbes[key];
  if (!r || r.skipped) return skip(r?.skipped ?? `${name} was not probed.`);
  return null;
};

const STATIC_CHECKS = [
  {
    id: 'static_postgres_url_login',
    group: 'credential_mode',
    matrix: ['R-01'],
    description: 'A static resource connects to Postgres with POSTGRES_URL (pooler), and reads and writes run (the write is rolled back)',
    run: (c) => {
      const s = needStatic(c, 'postgres_url', 'POSTGRES_URL');
      if (s) return s;
      const r = c.staticProbes.postgres_url;
      const expected = `current_user = ${JIT_ROLE}, read ok, write ok`;
      if (r.error) return fail(expected, { endpoint: r.endpoint, error: r.error, code: r.code }, 'POSTGRES_URL no longer logs in. A rotation or a sync may have changed the password.');
      const actual = { endpoint: r.endpoint, current_user: r.current_user, read: r.read ?? null, write: r.write ?? null, ms: r.ms };
      if (r.current_user !== JIT_ROLE) return fail(expected, actual);
      const problems = ['read', 'write'].filter((k) => !r[k]?.ok).map((k) => `${k} failed: ${r[k]?.error ?? 'not run'}${r[k]?.code ? ` (${r[k].code})` : ''}`);
      return problems.length ? fail(expected, actual, problems.join('; ')) : pass(expected, actual, 'The write ran in a transaction that was rolled back.');
    },
  },
  {
    id: 'static_service_role_rest',
    group: 'credential_mode',
    matrix: ['R-01'],
    description: 'A static resource reads public.countries over REST with SUPABASE_SERVICE_ROLE_KEY',
    run: (c) => {
      const s = needStatic(c, 'rest_service_role', 'SUPABASE_SERVICE_ROLE_KEY');
      if (s) return s;
      const r = c.staticProbes.rest_service_role;
      const expected = 'HTTP 200 with rows';
      const actual = { status: r.status ?? null, row_count: r.row_count ?? null, ms: r.ms };
      if (r.status !== 200) return fail(expected, { ...actual, error: r.error }, 'SUPABASE_SERVICE_ROLE_KEY is refused by the Data API.');
      return r.row_count ? pass(expected, actual) : warn(expected, actual, `public.countries has no rows, so the read proves little. ${MIGRATION_HINT}`);
    },
  },
  {
    id: 'static_rotation_changed',
    group: 'credential_mode',
    matrix: ['R-02'],
    description: 'After a secrets rotation on a static resource and a redeploy, every secret in ROTATION_BASELINE has a new fingerprint, and the static credentials still work',
    run: async (c, deps) => {
      const s = staticDeclared(c);
      if (s) return s;
      const baseline = parseBaseline(c.env.ROTATION_BASELINE);
      if (c.env.ROTATION_BASELINE && !baseline) return fail('ROTATION_BASELINE is the JSON of fingerprints taken before the rotation', null, 'ROTATION_BASELINE is not a JSON object.');
      if (!baseline) return skip('Not run: copy "static_fingerprints" from /api/diagnostics into ROTATION_BASELINE, rotate the secrets in the Vercel dashboard, then redeploy.');
      const current = secretFingerprints(c.env);
      const r = compareRotation(baseline, current);
      const expected = 'every secret in the baseline has a new fingerprint, and the new credentials work';
      const rotation = r.unchanged.length || r.missing.length
        ? fail(expected, { rotated: r.rotated, unchanged: r.unchanged, missing: r.missing }, `${[...r.unchanged, ...r.missing].join(', ')} did not change in the baseline comparison. Redeploy after the rotation.`)
        : pass(expected, { rotated: r.rotated });
      const parts = [part('rotation', rotation), ...await runByIds(['static_postgres_url_login', 'static_service_role_rest'], c, deps)];
      return aggregate(expected, { rotated: r.rotated, unchanged: r.unchanged, missing: r.missing }, parts);
    },
  },
  {
    id: 'static_branch_env_consistent',
    group: 'credential_mode',
    matrix: ['R-03'],
    description: 'On a preview branch of a static resource, every Supabase env var that embeds a project ref (URL, Postgres URLs, user, host, JWT keys) names the same project, and it is not the parent',
    run: (c) => {
      const s = notKind(c, ['preview', 'custom'], 'R-03') || staticDeclared(c);
      if (s) return s;
      if (!c.env.POSTGRES_URL && !c.env.SUPABASE_SERVICE_ROLE_KEY) return skip('No static secrets in this deployment (an OIDC-only resource); see B-01 and B-02.');
      const refs = envRefs(c.env);
      const names = Object.keys(refs);
      if (!names.length) return skip('No env var embeds a project ref.');
      const byRef = {};
      for (const [name, ref] of Object.entries(refs)) (byRef[ref] ??= []).push(name);
      const expected = 'one project ref in every env var, not the parent';
      const problems = [];
      if (Object.keys(byRef).length > 1) problems.push(`The env vars name different projects: ${Object.entries(byRef).map(([ref, list]) => `${ref}: ${list.join(', ')}`).join('; ')}.`);
      const parent = c.env.BRANCH_PARENT_PROJECT_REF;
      if (parent && byRef[parent]) problems.push(`These env vars still point at the parent project ${parent}: ${byRef[parent].join(', ')}.`);
      const actual = { refs: byRef };
      if (problems.length) return fail(expected, actual, problems.join(' '));
      return pass(expected, actual, parent ? undefined : 'BRANCH_PARENT_PROJECT_REF is not set, so only consistency was checked.');
    },
  },
];

function jitLoginCheck(key, id, label, envName) {
  return {
    id,
    group: 'jit',
    matrix: ['R-04'],
    description: `The Management API JIT route and a pooler login (--jit=true) work with ${label}`,
    run: (c) => {
      if (!c.jitLogins) return skip('The JIT login probes were not run.');
      const r = c.jitLogins[key];
      if (!r || r.skipped) return skip(r?.skipped ?? `${envName} is not set.`);
      const expected = `HTTP 200 on the JIT route and a login as ${JIT_ROLE}`;
      const actual = { jit_status: r.management_api?.status ?? null, current_user: r.postgres_login?.current_user ?? null };
      const problems = [];
      if (r.management_api?.status !== 200) problems.push(`JIT route: ${r.management_api?.status ?? 'no answer'}${r.management_api?.error ? ` (${r.management_api.error})` : ''}`);
      if (r.postgres_login?.current_user !== JIT_ROLE) problems.push(`login: ${r.postgres_login?.error ?? r.postgres_login?.skipped ?? `current_user ${r.postgres_login?.current_user}`}`);
      return problems.length ? fail(expected, actual, problems.join('; ')) : pass(expected, actual);
    },
  };
}

const R04_CHECKS = [
  jitLoginCheck('pat', 'jit_login_pat', 'a personal access token (JIT_PAT)', 'JIT_PAT'),
  jitLoginCheck('oauth', 'jit_login_oauth', 'an OAuth or trusted-partner access token (JIT_OAUTH_TOKEN)', 'JIT_OAUTH_TOKEN'),
];

const CHECKS = [
  {
    id: 'supabase_url',
    group: 'config',
    description: 'SUPABASE_URL (or NEXT_PUBLIC_SUPABASE_URL) is set to a valid URL',
    run: (c) => {
      if (!c.url?.env_var) return fail('set', null, 'Set SUPABASE_URL (or NEXT_PUBLIC_SUPABASE_URL).');
      if (!c.url.valid) return fail('valid URL', c.url.env_var, 'Set it to https://<project ref>.supabase.co.');
      return pass('valid URL', { env_var: c.url.env_var, host: c.url.host, project_ref: c.url.project_ref });
    },
  },
  {
    id: 'apikey_public',
    group: 'config',
    description: 'The apikey header carries only a publishable or anon key (the token sets the role)',
    run: (c) => {
      const s = notOidc(c);
      if (s) return s;
      const k = c.sc.apikey;
      const expected = 'publishable or anon key';
      if (!k) return fail(expected, null, 'Set SUPABASE_PUBLISHABLE_KEY to the project\'s publishable key (it is a public key).');
      if (k.key_format === 'sb_secret' || k.role === 'service_role') {
        return fail(expected, k, `${k.env_var} holds a secret key; put the publishable key there and remove the secret.`);
      }
      if (k.key_format === 'unknown') return warn(expected, k, 'Unrecognized key format.');
      return pass(expected, k);
    },
  },
  {
    id: 'resource_id',
    group: 'config',
    description: 'MARKETPLACE_RESOURCE_ID is set to a Vercel resource id (store_… or ir_…)',
    run: (c) => {
      const s = notOidc(c);
      if (s) return s;
      const id = c.env.MARKETPLACE_RESOURCE_ID;
      const hint = 'Find it in the Vercel dashboard under Storage → the Supabase resource; the id is in the page URL.';
      if (!id) return fail('store_… or ir_…', null, `MARKETPLACE_RESOURCE_ID is not set. ${hint}`);
      return RESOURCE_ID_RE.test(id) ? pass('store_… or ir_…', id) : warn('store_… or ir_…', id, hint);
    },
  },
  {
    id: 'pooler_host',
    group: 'config',
    description: 'POSTGRES_POOLER_HOST is set to a pooler host name (no scheme, port or path)',
    run: (c) => {
      const host = c.env.POSTGRES_POOLER_HOST;
      const expected = '<provider>-<cluster>-<region>.pooler.<domain>';
      if (!host) return fail(expected, null, `POSTGRES_POOLER_HOST is not set. ${RESYNC_HINT}`);
      if (!HOSTNAME_RE.test(host)) return fail(expected, host, 'Set it to the host name only, without a scheme, port or path.');
      if (!host.includes('.pooler.')) return fail(expected, host, 'The host name does not contain ".pooler.".');
      return pass(expected, host);
    },
  },
  {
    id: 'project_ref',
    group: 'config',
    description: 'SUPABASE_PROJECT_REF is set to a project ref that matches SUPABASE_URL',
    run: (c) => {
      const ref = c.env.SUPABASE_PROJECT_REF;
      const urlRef = c.url?.project_ref ?? null;
      const expected = urlRef ?? '20 lowercase letters';
      if (!ref) return fail(expected, null, `SUPABASE_PROJECT_REF is not set. ${RESYNC_HINT}`);
      if (!PROJECT_REF_RE.test(ref)) return fail(expected, ref, 'A project ref is 20 lowercase letters.');
      if (!urlRef) return warn(expected, ref, 'SUPABASE_URL is not a <ref>.supabase.co host, so the ref cannot be compared.');
      return ref === urlRef
        ? pass(expected, ref)
        : fail(expected, ref, 'SUPABASE_PROJECT_REF and SUPABASE_URL point to different Supabase projects.');
    },
  },
  {
    id: 'auth_path',
    group: 'path',
    description: 'Server talks to Supabase with a Vercel Marketplace OIDC resource token, not static keys',
    run: (c) =>
      c.mode.declared && !c.mode.oidc
        ? skip(`The resource is declared ${c.mode.raw} (no oidc), so static keys are expected.`)
        : c.isOidcPath
        ? pass('vercel_oidc_marketplace', c.sc.auth_path)
        : fail('vercel_oidc_marketplace', c.sc.auth_path ?? null, 'No Vercel OIDC token was found, so static integration keys were used.'),
  },
  {
    id: 'no_static_secret',
    group: 'path',
    description: 'No long-lived Supabase secret keys or Postgres passwords are present (oidc-only resources have no static secrets)',
    run: (c) => {
      if (c.mode.declared && c.mode.static) return skip(`The resource is declared ${c.mode.raw}, so static secrets are expected; see M-01 and M-02.`);
      const present = STATIC_SECRET_ENV_VARS.filter((n) => c.env[n]);
      // Names only; also catches secret keys stored under other env var names.
      const secret = [...new Set([
        ...SECRET_ENV_VARS.filter((n) => c.env[n]),
        ...Object.keys(c.env).filter((n) => isSecretValue(c.env[n])),
      ])].sort();
      const postgres = POSTGRES_SECRET_ENV_VARS.filter((n) => c.env[n]);
      if (postgres.length) {
        return fail('no secret key env vars', [...secret, ...postgres],
          `Static database password env vars are set: ${postgres.join(', ')}. OIDC-only resources do not get them; remove them from the Vercel project.`);
      }
      if (secret.length) return warn('no secret key env vars', secret, 'A service-role/secret key or JWT secret is still configured.');
      return pass('no secret key env vars', present.length ? `only public keys: ${present.join(', ')}` : 'none');
    },
  },
  {
    id: 'oidc_present',
    group: 'vercel_oidc',
    description: "Deployment's Vercel OIDC token is available (x-vercel-oidc-token or getVercelOidcToken)",
    run: (c) =>
      notOidc(c) ||
      (c.oidc ? pass('token present', c.sc.oidc?.source) : fail('token present', null, 'OIDC token could not be decoded.')),
  },
  {
    id: 'oidc_iss',
    group: 'vercel_oidc',
    description: 'OIDC token is issued by Vercel',
    run: (c) =>
      needOidc(c) ||
      (OIDC_ISS_RE.test(c.oidc.iss || '')
        ? pass('https://oidc.vercel.com[/<team>]', c.oidc.iss)
        : fail('https://oidc.vercel.com[/<team>]', c.oidc.iss ?? null)),
  },
  {
    id: 'oidc_alg_kid',
    group: 'vercel_oidc',
    description: 'OIDC token is RS256-signed with a kid',
    run: (c) =>
      needOidc(c) ||
      (c.oidcHeader?.alg === 'RS256' && c.oidcHeader?.kid
        ? pass({ alg: 'RS256', kid: 'present' }, c.oidcHeader)
        : fail({ alg: 'RS256', kid: 'present' }, c.oidcHeader)),
  },
  {
    id: 'oidc_not_expired',
    group: 'vercel_oidc',
    description: 'OIDC token is within its validity window (60 s tolerance)',
    run: (c) => {
      const s = needOidc(c);
      if (s) return s;
      const { exp, nbf } = c.oidc;
      const actual = { exp, nbf: nbf ?? null, now: c.now };
      if (typeof exp !== 'number' || exp <= c.now - CLOCK_TOLERANCE_S) return fail('exp in the future', actual, 'Token is expired.');
      if (typeof nbf === 'number' && nbf > c.now + CLOCK_TOLERANCE_S) return fail('nbf not in the future', actual, `Token not valid for ${nbf - c.now}s (clock skew?).`);
      return pass('valid now', actual);
    },
  },
  {
    id: 'oidc_owner_project',
    group: 'vercel_oidc',
    description: 'OIDC token identifies owner, project and environment, matching VERCEL_ENV',
    run: (c) => {
      const s = needOidc(c);
      if (s) return s;
      const { owner, project, environment } = c.oidc;
      const actual = { owner: owner ?? null, project: project ?? null, environment: environment ?? null };
      const missing = Object.keys(actual).filter((k) => !actual[k]);
      if (missing.length) return fail('owner, project, environment present', actual, `Missing: ${missing.join(', ')}.`);
      if (c.env.VERCEL_ENV && environment !== c.env.VERCEL_ENV) {
        return warn({ environment: c.env.VERCEL_ENV }, actual, 'Token environment differs from VERCEL_ENV.');
      }
      return pass('owner, project, environment present', actual);
    },
  },
  {
    id: 'oidc_team',
    group: 'vercel_oidc',
    description: 'VERCEL_TEAM_ID, if set, matches the OIDC token owner_id',
    run: (c) => {
      const s = needOidc(c);
      if (s) return s;
      const team = c.env.VERCEL_TEAM_ID;
      if (!team) return skip('VERCEL_TEAM_ID is not set.');
      if (!c.oidc.owner_id) return warn(team, null, 'OIDC token has no owner_id claim.');
      return team === c.oidc.owner_id
        ? pass(team, c.oidc.owner_id)
        : warn(team, c.oidc.owner_id, 'Remove VERCEL_TEAM_ID, or set it to the team that owns the resource.');
    },
  },
  {
    id: 'mint_ok',
    group: 'mint',
    description: 'Vercel minted a Marketplace resource token for MARKETPLACE_RESOURCE_ID',
    run: (c) => {
      const s = needOidc(c);
      if (s) return s;
      if (c.mode.declared && !c.mode.oidc) return skip(`The resource is declared ${c.mode.raw} (no oidc), so minting is expected to fail; see M-01.`);
      const rt = c.sc.resource_token || {};
      if (c.minted) return pass('token minted', { resource_id: rt.resource_id, cached: rt.cached ?? false });
      const code = parseMintErrorCode(rt.response_body);
      const hint = MINT_ERROR_HINTS[code] ?? rt.error ?? 'Mint failed.';
      return fail('token minted', { resource_id: rt.resource_id ?? null, status: rt.status ?? null, code }, hint);
    },
  },
  {
    id: 'resource_alg_kid',
    group: 'resource_token',
    description: 'Resource token is RS256-signed with a kid (only RS256 is used by Vercel)',
    run: (c) =>
      needResource(c) ||
      (c.resHeader?.alg === 'RS256' && c.resHeader?.kid
        ? pass({ alg: 'RS256', kid: 'present' }, c.resHeader)
        : fail({ alg: 'RS256', kid: 'present' }, c.resHeader)),
  },
  {
    id: 'resource_required_claims',
    group: 'resource_token',
    description: 'Resource token has the required claims aud, sub, act, iat, nbf, exp',
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      const missing = REQUIRED_RESOURCE_CLAIMS.filter((k) => c.res[k] === undefined);
      return missing.length
        ? fail(REQUIRED_RESOURCE_CLAIMS, Object.keys(c.res), `Missing: ${missing.join(', ')}.`)
        : pass(REQUIRED_RESOURCE_CLAIMS, 'all present');
    },
  },
  {
    id: 'resource_iss',
    group: 'resource_token',
    description: 'Resource token is issued by our Vercel integration',
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      const id = c.env.VERCEL_INTEGRATION_ID;
      if (id) {
        const expected = `https://integrations.vercel.com/${id}`;
        return c.res.iss === expected ? pass(expected, c.res.iss) : fail(expected, c.res.iss ?? null);
      }
      return RESOURCE_ISS_RE.test(c.res.iss || '')
        ? warn('https://integrations.vercel.com/<VERCEL_INTEGRATION_ID>', c.res.iss, 'Format OK; set VERCEL_INTEGRATION_ID to check the exact issuer.')
        : fail('https://integrations.vercel.com/oac_…', c.res.iss ?? null);
    },
  },
  {
    id: 'resource_aud',
    group: 'resource_token',
    description: 'Resource token audience is our integration installation',
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      const expected = c.env.VERCEL_INTEGRATION_INSTALLATION_ID;
      if (expected) return c.res.aud === expected ? pass(expected, c.res.aud) : fail(expected, c.res.aud ?? null);
      return typeof c.res.aud === 'string' && c.res.aud.startsWith('icfg_')
        ? warn('<VERCEL_INTEGRATION_INSTALLATION_ID>', c.res.aud, 'Format OK; set VERCEL_INTEGRATION_INSTALLATION_ID to check the exact installation.')
        : fail('icfg_…', c.res.aud ?? null);
    },
  },
  {
    id: 'resource_sub',
    group: 'resource_token',
    description: 'Resource token subject is the Supabase resource being accessed',
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      const expected = c.env.SUPABASE_RESOURCE_ID;
      if (!c.res.sub) return fail(expected ?? 'present', null);
      if (expected) return c.res.sub === expected ? pass(expected, c.res.sub) : fail(expected, c.res.sub);
      return warn('<SUPABASE_RESOURCE_ID>', c.res.sub, 'Set SUPABASE_RESOURCE_ID to check the exact resource.');
    },
  },
  {
    id: 'resource_sub_project',
    group: 'resource_token',
    description: 'Resource token subject is the project ref in SUPABASE_URL',
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      const ref = c.url?.project_ref;
      if (!ref) return skip('SUPABASE_URL is not a <ref>.supabase.co host (custom domain?).');
      return c.res.sub === ref
        ? pass(ref, c.res.sub)
        : fail(ref, c.res.sub ?? null, 'MARKETPLACE_RESOURCE_ID and SUPABASE_URL point to different Supabase projects.');
    },
  },
  {
    id: 'resource_role',
    group: 'resource_token',
    description: `Resource token role is "${EXPECTED_ROLE}"`,
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      if (c.res.role === undefined) {
        return fail(EXPECTED_ROLE, null, "No role claim: define roles/defaultRole in the resource's customClaims. Without it Supabase runs as anon.");
      }
      return c.res.role === EXPECTED_ROLE ? pass(EXPECTED_ROLE, c.res.role) : fail(EXPECTED_ROLE, c.res.role);
    },
  },
  {
    id: 'resource_act',
    group: 'resource_token',
    description: 'Resource token act.sub identifies this deployment (matches the OIDC token sub)',
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      const actSub = c.res.act?.sub ?? null;
      const expected = c.oidc?.sub ?? 'owner:<team>:project:<project>:environment:<env>';
      if (!actSub) return fail(expected, null, 'act.sub is missing.');
      if (c.oidc?.sub && actSub !== c.oidc.sub) return fail(expected, actSub, 'act.sub differs from the deployment OIDC sub.');
      const env = /:environment:([^:]+)$/.exec(actSub)?.[1];
      if (c.res.environment && env && env !== c.res.environment) {
        return fail(expected, actSub, `act environment "${env}" differs from environment claim "${c.res.environment}".`);
      }
      return pass(expected, actSub);
    },
  },
  {
    id: 'resource_environment',
    group: 'resource_token',
    description: 'Resource token environment matches the deployment environment',
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      const expected = c.oidc?.environment ?? c.env.VERCEL_ENV ?? null;
      if (!c.res.environment) return warn(expected, null, 'environment claim is absent (it can be removed via customClaims).');
      if (expected && c.res.environment !== expected) return warn(expected, c.res.environment);
      return pass(expected, c.res.environment);
    },
  },
  {
    id: 'resource_time',
    group: 'resource_token',
    description: 'Resource token is within nbf/exp (60 s tolerance)',
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      const { nbf, exp } = c.res;
      const actual = { nbf: nbf ?? null, exp: exp ?? null, now: c.now };
      if (typeof exp !== 'number' || exp <= c.now - CLOCK_TOLERANCE_S) return fail('exp in the future', actual, 'Token is expired.');
      if (typeof nbf === 'number' && nbf > c.now + CLOCK_TOLERANCE_S) {
        return fail('nbf <= now + 60s', actual, `Token not valid for ${nbf - c.now}s (clock skew?).`);
      }
      return pass('valid now', actual);
    },
  },
  {
    id: 'resource_lifetime',
    group: 'resource_token',
    description: 'Resource token lifetime is at most 15 minutes',
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      const { iat, exp } = c.res;
      if (typeof iat !== 'number' || typeof exp !== 'number') return warn(`<= ${MAX_TTL_S}s`, null, 'iat or exp missing.');
      const ttl = exp - iat;
      return ttl <= MAX_TTL_S ? pass(`<= ${MAX_TTL_S}s`, `${ttl}s`) : warn(`<= ${MAX_TTL_S}s`, `${ttl}s`);
    },
  },
  {
    id: 'resource_size',
    group: 'resource_token',
    description: 'Resource token payload fits within 4 KB',
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      if (!c.resourceToken) return skip('Raw token unavailable.');
      const bytes = c.resourceToken.split('.')[1].length;
      return bytes <= MAX_PAYLOAD_BYTES ? pass(`<= ${MAX_PAYLOAD_BYTES} bytes`, bytes) : warn(`<= ${MAX_PAYLOAD_BYTES} bytes`, bytes);
    },
  },
  {
    id: 'resource_signature',
    group: 'resource_token',
    description: "Resource token signature verifies against the integration's published JWKS",
    run: async (c, { fetchImpl }) => {
      const s = needResource(c);
      if (s) return s;
      if (!c.resourceToken) return skip('Raw token unavailable.');
      if (!RESOURCE_ISS_RE.test(c.res.iss || '')) return skip('iss is not a Vercel integration issuer; not fetching its JWKS.');
      if (c.resHeader?.alg !== 'RS256' || !c.resHeader?.kid) return fail('RS256 with kid', c.resHeader);
      try {
        return await verifySignature(c.resourceToken, `${c.res.iss}/jwks.json`, fetchImpl, c.nowMs);
      } catch (err) {
        return fail('valid RS256 signature', null, err.message);
      }
    },
  },
  {
    id: 'gateway_v2_forwarding',
    group: 'path',
    description: `Requests with the ${FORWARD_HEADER} header reach api-gateway v2 (from the sb-gateway-version response header)`,
    run: (c) => {
      const versions = c.gatewayV2?.gateway_versions;
      if (!versions || !Object.keys(versions).length) return skip('No api-gateway v2 requests were sent.');
      const missed = Object.entries(versions).filter(([, version]) => !isForwarded('v2', version));
      if (!missed.length) return pass('v2', versions);
      return warn('v2', versions,
        `Not forwarded to api-gateway v2: ${missed.map(([name, version]) => `${name} (${version === 'loop' ? 'forwarding loop between v1 and v2' : `answered by ${version}`})`).join(', ')}. The v2 results of the database checks are inconclusive. Staging can have no forwarding configured.`);
    },
  },
  {
    id: 'db_accepted',
    group: 'database',
    gateway: ['database_identity'],
    description: 'Supabase accepted the resource token',
    run: (c) => {
      const s = needDb(c);
      if (s) return s;
      if (!c.db.error) return pass('accepted', 'accepted');
      const detail =
        c.db.error_code === 'PGRST301'
          ? `Supabase has no key for this token. Add Third-Party Auth → Custom OIDC with issuer ${c.res.iss}.`
          : MISSING_FUNCTION_CODES.includes(c.db.error_code)
            ? 'public.whoami_vercel() does not exist; apply the migration in supabase/migrations.'
            : c.db.error;
      return fail('accepted', c.db.error_code ?? c.db.error, detail);
    },
  },
  {
    id: 'db_role',
    group: 'database',
    gateway: ['database_identity'],
    description: `Database request runs as "${EXPECTED_ROLE}"`,
    run: (c) => {
      const s = needDb(c);
      if (s) return s;
      if (c.db.error) return skip('Supabase rejected the token.');
      return c.db.current_user === EXPECTED_ROLE
        ? pass(EXPECTED_ROLE, c.db.current_user)
        : fail(EXPECTED_ROLE, c.db.current_user ?? null, c.db.current_user === 'anon' ? 'No role claim reached Supabase.' : null);
    },
  },
  {
    id: 'db_claims_match',
    group: 'database',
    gateway: ['database_identity'],
    description: 'Claims seen by the database match the minted token (iss, sub, aud, role)',
    run: (c) => {
      const s = needDb(c);
      if (s) return s;
      if (c.db.error) return skip('Supabase rejected the token.');
      const dbClaims = c.db.jwt_claims || {};
      const keys = ['iss', 'sub', 'aud', 'role'];
      const expected = Object.fromEntries(keys.map((k) => [k, c.res[k] ?? null]));
      const actual = Object.fromEntries(keys.map((k) => [k, dbClaims[k] ?? null]));
      const diff = keys.filter((k) => JSON.stringify(expected[k]) !== JSON.stringify(actual[k]));
      return diff.length ? fail(expected, actual, `Mismatch: ${diff.join(', ')}.`) : pass(expected, actual);
    },
  },
  {
    id: 'db_rls_bypass',
    group: 'database',
    gateway: ['database_identity'],
    description: `Database role ${EXPECTED_BYPASS_RLS ? 'bypasses' : 'does not bypass'} RLS, as expected for "${EXPECTED_ROLE}"`,
    run: (c) => {
      const s = needDb(c);
      if (s) return s;
      if (c.db.error) return skip('Supabase rejected the token.');
      return c.db.bypasses_rls === EXPECTED_BYPASS_RLS
        ? pass(EXPECTED_BYPASS_RLS, c.db.bypasses_rls)
        : fail(EXPECTED_BYPASS_RLS, c.db.bypasses_rls ?? null);
    },
  },
  {
    id: 'db_table_access',
    group: 'database',
    gateway: ['access'],
    description: 'Probe tables (public.countries) can be read with the resource token',
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      const access = c.sc.access;
      if (!Array.isArray(access)) return skip(access?.skipped ?? 'Tables were not probed.');
      const denied = access.filter((t) => !t.allowed);
      const actual = Object.fromEntries(access.map((t) => [t.table, t.allowed ? `${t.row_count} rows` : t.error_code ?? t.error]));
      if (!denied.length) return pass('readable', actual);
      const missing = denied.filter((t) => MISSING_RELATION_CODES.includes(t.error_code)).map((t) => `public.${t.table}`);
      return fail('readable', actual, missing.length ? `Missing: ${missing.join(', ')}; create it.` : denied[0].error);
    },
  },
  {
    id: 'db_anon_control',
    group: 'database',
    gateway: ['apikey_only', 'database_identity'],
    description: 'Control: without the resource token (apikey only) the request runs as anon',
    run: (c) => {
      const s = needDb(c);
      if (s) return s;
      const r = c.controls?.apikey_only;
      if (isSkipped(r)) return skip(r?.skipped ?? 'Control was not run.');
      if (r.error) return fail('anon', r.error_code ?? r.error, r.error);
      if (r.current_user !== 'anon') {
        return fail('anon', r.current_user ?? null, 'The apikey alone grants a non-anon role; use a publishable or anon key.');
      }
      if (!c.db.error && c.db.current_user === r.current_user) {
        return fail('differs from token role', r.current_user, 'Same role with and without the token, so the role is not coming from the token.');
      }
      return pass('anon', r.current_user);
    },
  },
  {
    id: 'db_tampered_rejected',
    group: 'database',
    matrix: ['N-08'],
    gateway: ['tampered_token'],
    description: 'Control: Supabase rejects the resource token with a tampered signature (401 PGRST301)',
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      const r = c.controls?.tampered_token;
      const expected = { status: 401, error_code: 'PGRST301' };
      if (isSkipped(r)) return skip(r?.skipped ?? 'Control was not run.');
      if (!r.error) return fail(expected, { accepted: true, current_user: r.current_user ?? null }, 'Supabase accepted a token with a broken signature.');
      const actual = { status: r.status ?? null, error_code: r.error_code ?? null };
      return actual.status === 401 && actual.error_code === 'PGRST301' ? pass(expected, actual) : fail(expected, actual, r.error);
    },
  },
  {
    id: 'jit_token_role',
    group: 'jit',
    description: `The JIT token is minted with ?role=${JIT_ROLE} and carries role ${JIT_ROLE}`,
    run: (c) => {
      const s = needJitToken(c);
      if (s) return s;
      const t = c.jit?.resource_token;
      if (!t || t.skipped) return skip(t?.skipped ?? 'No JIT token was minted.');
      const role = t.claims?.role ?? null;
      return role === JIT_ROLE
        ? pass(`role = ${JIT_ROLE}`, { role, expires_in_s: t.claims?.expires_in_s ?? null })
        : fail(`role = ${JIT_ROLE}`, { role }, 'Vercel did not issue the requested role. Check the allowed roles in the resource customClaims.');
    },
  },
  {
    id: 'jit_management_api',
    group: 'jit',
    description: `Management API grants JIT database access (${JIT_ROLE}) for the JIT token`,
    run: (c) => {
      const s = needJitToken(c);
      if (s) return s;
      const r = c.jit?.management_api;
      if (!r) return skip('JIT access was not requested.');
      if (r.skipped) return warn('HTTP 200', null, r.skipped);
      if (r.status === 200) return pass(`HTTP 200, role ${JIT_ROLE}`, { status: r.status, role: r.role ?? null, ms: r.ms });
      return fail(`HTTP 200, role ${JIT_ROLE}`, { status: r.status ?? null, error: r.error ?? null },
        jitApiHint(r));
    },
  },
  {
    id: 'jit_default_role_rejected',
    group: 'jit',
    matrix: ['N-01'],
    description: `Management API rejects JIT access (${JIT_ROLE}) for the default-role (service_role) resource token`,
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      const r = c.jit?.management_api_default_role;
      const expected = `HTTP 403 "${JIT_ROLE_MISMATCH}"`;
      if (!r) return skip('JIT access was not requested with the default-role token.');
      if (r.skipped) return warn(expected, null, r.skipped);
      const actual = { status: r.status ?? null, error: r.error ?? null, ...(r.role && { role: r.role }) };
      if (r.status === 403 && r.error?.includes(JIT_ROLE_MISMATCH)) return pass(expected, actual);
      return fail(expected, actual, r.status === 200
        ? 'A token minted without ?role got JIT access. The Management API does not bind JIT to the token role claim.'
        : null);
    },
  },
  {
    id: 'jit_postgres_login',
    group: 'jit',
    matrix: ['DB-01'],
    description: `Postgres login through the pooler (POSTGRES_POOLER_HOST:6543, user ${JIT_ROLE}.<SUPABASE_PROJECT_REF>) with the JIT token as the password and the --jit=true option runs as ${JIT_ROLE}, and reads and writes run`,
    run: (c) => {
      const s = needJitToken(c);
      if (s) return s;
      const r = c.jit?.postgres_login;
      const expected = `current_user = ${JIT_ROLE}, read ok, write ok`;
      if (!r) return skip('Postgres login was not attempted.');
      if (r.skipped) return fail(expected, null, r.skipped);
      if (r.error) return fail(expected, { endpoint: r.endpoint, error: r.error }, JIT_HINT);
      const actual = { endpoint: r.endpoint, current_user: r.current_user, read: r.read ?? null, write: r.write ?? null, ms: r.ms };
      if (r.current_user !== JIT_ROLE) return fail(expected, actual);
      const problems = ['read', 'write'].filter((k) => !r[k]?.ok).map((k) => `${k} failed: ${r[k]?.error ?? 'not run'}${r[k]?.code ? ` (${r[k].code})` : ''}`);
      return problems.length ? fail(expected, actual, problems.join('; ')) : pass(expected, actual, 'The write ran in a transaction that was rolled back.');
    },
  },
  {
    id: 'jit_postgres_login_session',
    group: 'jit',
    matrix: ['DB-02'],
    description: `Postgres login through the pooler in session mode (POSTGRES_POOLER_HOST:5432, user ${JIT_ROLE}.<SUPABASE_PROJECT_REF>) with the JIT token as the password and the --jit=true option runs as ${JIT_ROLE}`,
    run: (c) => {
      const s = needJitToken(c);
      if (s) return s;
      const r = c.jit?.postgres_login_session;
      const expected = `current_user = ${JIT_ROLE}`;
      if (!r) return skip('Postgres login was not attempted.');
      if (r.skipped) return fail(expected, null, r.skipped);
      if (r.error) return fail(expected, { endpoint: r.endpoint, error: r.error }, JIT_HINT);
      return r.current_user === JIT_ROLE
        ? pass(expected, { endpoint: r.endpoint, current_user: r.current_user, ms: r.ms })
        : fail(expected, { endpoint: r.endpoint, current_user: r.current_user });
    },
  },
  {
    id: 'jit_prisma_transaction_mode',
    group: 'jit',
    matrix: ['DB-04'],
    description: `Prisma through the pooler in transaction mode (port 6543, &pgbouncer=true) with the JIT token as the password runs queries as ${JIT_ROLE}`,
    run: (c) => {
      const s = needJitToken(c);
      if (s) return s;
      const r = c.jit?.prisma_transaction_mode;
      const expected = `queries succeed as ${JIT_ROLE}`;
      if (!r) return skip('Prisma was not run.');
      if (r.skipped) return skip(r.skipped);
      if (r.error) return fail(expected, { endpoint: r.endpoint, error: r.error, code: r.code ?? null }, JIT_HINT);
      const actual = { endpoint: r.endpoint, current_user: r.current_user, row_count: r.row_count, queries: r.queries, ms: r.ms };
      if (r.current_user !== JIT_ROLE) return fail(expected, actual);
      return r.consistent === false ? fail(expected, actual, 'Two reads of the same table returned different counts.') : pass(expected, actual);
    },
  },
  {
    id: 'db_read_only_role',
    group: 'jit',
    matrix: ['DB-03'],
    description: `A token minted with ?role=${READ_ONLY_ROLE} logs in through the pooler as ${READ_ONLY_ROLE}: reads succeed, writes fail with a permission error`,
    run: (c) => {
      const s = needResource(c);
      if (s) return s;
      const ro = c.dbReadOnly;
      if (!ro) return skip('The read-only role was not probed.');
      const expected = `current_user = ${READ_ONLY_ROLE}, read ok, write refused (${PERMISSION_ERROR_CODES.join(' or ')})`;
      const t = ro.resource_token;
      if (t?.skipped) return skip(t.skipped);
      if (t?.error) {
        const code = parseMintErrorCode(t.response_body);
        const hint = code === 'invalid_role'
          ? `The resource does not define the role ${READ_ONLY_ROLE}. Add it to the allowed roles in the resource customClaims.`
          : MINT_ERROR_HINTS[code] ?? t.error;
        return fail(`token with role ${READ_ONLY_ROLE}`, { status: t.status ?? null, code }, hint);
      }
      const r = ro.login;
      if (!r) return skip('Postgres login was not attempted.');
      if (r.skipped) return fail(expected, null, r.skipped);
      if (r.error) return fail(expected, { endpoint: r.endpoint, error: r.error }, JIT_HINT);
      const actual = { endpoint: r.endpoint, current_user: r.current_user, read: r.read ?? null, write: r.write ?? null };
      if (r.current_user !== READ_ONLY_ROLE) return fail(expected, actual);
      if (!r.read?.ok) return fail(expected, actual, `The read failed: ${r.read?.error ?? 'not run'}`);
      if (r.write?.ok) return fail(expected, actual, 'The write succeeded, so the role is not read-only.');
      if (!PERMISSION_ERROR_CODES.includes(r.write?.code)) return fail(expected, actual, `The write failed with ${r.write?.code ?? 'no code'}, not a permission error: ${r.write?.error ?? 'not run'}`);
      return pass(expected, actual);
    },
  },
  {
    id: 'jit_postgres_login_no_jit',
    group: 'jit',
    matrix: ['N-04'],
    description: `Postgres login through the pooler (POSTGRES_POOLER_HOST:6543) with the JIT token as the password and without the --jit=true option (CTRL-2151)`,
    run: (c) => {
      const s = needJitToken(c);
      if (s) return s;
      const r = c.jit?.postgres_login_no_jit;
      const expected = `current_user = ${JIT_ROLE}`;
      if (!r) return skip('Postgres login was not attempted.');
      if (r.skipped) return skip(r.skipped);
      if (r.error) {
        const actual = { endpoint: r.endpoint, error: r.error };
        return isAuthFailure(r) ? warn(expected, actual, CTRL_2151_HINT) : fail(expected, actual);
      }
      return r.current_user === JIT_ROLE
        ? pass(expected, { endpoint: r.endpoint, current_user: r.current_user, ms: r.ms }, 'CTRL-2151 may be fixed.')
        : fail(expected, { endpoint: r.endpoint, current_user: r.current_user });
    },
  },
  {
    id: 'jit_direct_login',
    group: 'jit',
    matrix: ['DB-06'],
    description: `Postgres login to the direct host (db.<project host>, IPv4 if it has an address, else IPv6) with the JIT token as the password runs as ${JIT_ROLE}`,
    run: (c) => {
      const s = needJitToken(c);
      if (s) return s;
      const r = c.jit?.direct_login;
      const expected = `current_user = ${JIT_ROLE}`;
      if (!r) return skip('Direct login was not attempted.');
      if (r.skipped) return skip(r.skipped);
      if (r.resolve_failed) return skip('The direct host has no IPv4 or IPv6 address.');
      if (r.family === 6 && isNoRoute(r)) {
        return skip(`The direct host has only an IPv6 address, and this runtime has no IPv6 route. Add the IPv4 add-on to the project to test it from here. ${r.error} via ${r.endpoint}.`);
      }
      if (r.error) return fail(expected, { endpoint: r.endpoint, error: r.error }, JIT_HINT);
      return r.current_user === JIT_ROLE
        ? pass(expected, { endpoint: r.endpoint, address: r.address, current_user: r.current_user, ms: r.ms })
        : fail(expected, { endpoint: r.endpoint, current_user: r.current_user });
    },
  },
  {
    id: 'cross_tenant_targets',
    group: 'cross_tenant',
    description: 'CROSS_TENANT_TARGETS lists other tenants as <project ref or https:// URL>=<publishable or anon key>[:<legacy anon key>]',
    run: (c) => {
      const s = needCrossTenant(c);
      if (s) return s;
      const { targets, errors } = c.crossTenant;
      const actual = { targets: targets.map((t) => t.url), ...(errors.length && { errors }) };
      if (errors.length) return fail('valid entries for other tenants', actual, errors.map((e) => `${e.target ?? '(empty)'}: ${e.error}`).join(' '));
      return pass('valid entries for other tenants', actual);
    },
  },
  ...BRANCH_CHECKS,
  ...MODE_CHECKS,
  ...STATIC_CHECKS,
  ...R04_CHECKS,
  ...EXCHANGE_CHECKS,
  ...EXCHANGE_NEGATIVE_CHECKS,
  ...NEGATIVE_CHECKS,
  ...CRAFTED_CHECKS,
  ...SERVICE_CHECKS,
  ...API_CHECKS,
  ...SOAK_CHECKS,
  ...SOAK_EXPIRED_CHECKS,
  ...BURST_CHECKS,
  ...JIT_BURST_CHECKS,
  ...ROTATION_CHECKS,
  ...CROSS_TENANT_SERVICES.map(crossTenantServiceCheck),
  ...JIT_PROBES.map(crossTenantJitCheck),
  {
    id: 'cross_tenant_gateway_coverage',
    group: 'cross_tenant',
    description: `Cross-tenant requests reach api-gateway v1 without the ${FORWARD_HEADER} header and api-gateway v2 with it (from the sb-gateway-version response header)`,
    run: (c) => {
      const s = needCrossTenantTargets(c);
      if (s) return s;
      const targets = gatewayCoverage(c.crossTenant);
      const expected = 'for every target: v1 requests answered by api-gateway v1, v2 requests answered by api-gateway v2';
      const missed = targets.filter((t) => t.missing.length);
      if (!missed.length) return pass(expected, targets);
      return warn(expected, targets, missed
        .map((t) => `${t.target}: ${t.missing.map((v) => `${v} requests were answered by ${t[v].join(', ') || 'no gateway'}`).join(', ')}`)
        .join('; '));
    },
  },
];

async function runOne(check, c, deps) {
  try {
    return await check.run(c, deps);
  } catch (err) {
    return fail(null, null, `Check errored: ${err.message}`);
  }
}

// The v2 context replaces the api-gateway results with the results of the requests sent to api-gateway v2.
const v2Context = (c) => ({
  ...c,
  sc: { ...c.sc, access: c.gatewayV2.access, services: c.gatewayV2.services },
  db: c.gatewayV2.database_identity ?? null,
  controls: c.gatewayV2.controls ?? null,
});

const V2_KNOWN_ISSUE = 'Known issue: passes on api-gateway v1 but fails on v2, so this is a warning, not a failure.';

const describeOutcome = (variant, r) => `${variant} ${r.status}${r.detail ? ` (${r.detail})` : ''}`;

// A check with `gateway` (the names of its requests in gateway_v2.gateway_versions) runs on the v1 results and on
// the v2 results. A v2 result is inconclusive when api-gateway v2 did not answer one of its requests. The status
// is the worst of the two: fail, then warn, then pass, then skip. A v2 failure of a check that passes on v1 is a
// known issue and becomes a warning.
async function runOnGateways(check, c, deps) {
  const outcomes = { v1: await runOne(check, c, deps) };
  outcomes.v2 = c.gatewayV2 ? await runOne(check, v2Context(c), deps) : skip('api-gateway v2 requests were not run.');
  if (outcomes.v2.status !== 'skip') {
    const versions = check.gateway.map((name) => c.gatewayV2.gateway_versions?.[name] ?? 'unknown');
    const missed = versions.find((version) => !isForwarded('v2', version));
    if (missed) outcomes.v2 = warn(outcomes.v2.expected, outcomes.v2.actual, notForwardedReason(missed));
  }
  if (outcomes.v1.status === 'pass' && outcomes.v2.status === 'fail') {
    const { expected, actual, detail } = outcomes.v2;
    outcomes.v2 = { ...warn(expected, actual, [V2_KNOWN_ISSUE, detail].filter(Boolean).join(' ')), known_issue: true };
  }
  const statuses = VARIANTS.map((v) => outcomes[v].status);
  if (statuses.every((s) => s === 'skip')) return { ...outcomes.v1, variants: outcomes };
  return {
    status: worstStatus(statuses),
    expected: outcomes.v1.expected ?? outcomes.v2.expected,
    actual: Object.fromEntries(VARIANTS.map((v) => [v, outcomes[v].actual])),
    detail: VARIANTS.map((v) => describeOutcome(v, outcomes[v])).join(', '),
    variants: outcomes,
  };
}

// include and exclude are lists of group names and check ids. The summary covers only the checks that ran.
async function runChecks(data, ctx, { env = process.env, now = Date.now, fetchImpl = fetch, include, exclude } = {}) {
  const c = buildContext(data, ctx, env, now());
  const results = [];
  const matches = (list, check) => list.includes(check.group) || list.includes(check.id);
  const selected = CHECKS.filter((check) => (!include || matches(include, check)) && !(exclude && matches(exclude, check)));
  for (const check of selected) {
    const outcome = check.gateway ? await runOnGateways(check, c, { fetchImpl }) : await runOne(check, c, { fetchImpl });
    results.push({ id: check.id, group: check.group, description: check.description, matrix: check.matrix ?? [], ...outcome });
  }
  const count = (st) => results.filter((r) => r.status === st).length;
  const summary = {
    passed: count('pass'),
    warned: count('warn'),
    failed: count('fail'),
    skipped: count('skip'),
  };
  summary.status = summary.failed ? 'fail' : summary.warned ? 'warn' : 'pass';
  return { spec: SPEC, summary: { status: summary.status, ...summary }, matrix: rollupMatrix(results), results };
}

module.exports = { runChecks };
