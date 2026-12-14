// Edge Function with verify_jwt off. It verifies the Vercel Marketplace resource token itself, with no token exchange:
// the signature against the integration's published JWKS, the issuer, and the subject (this project's ref).
// It returns only non-secret claims.
import { createRemoteJWKSet, decodeJwt, jwtVerify } from 'npm:jose@5';

const ISSUER_RE = /^https:\/\/integrations\.vercel\.com\/oac_[A-Za-z0-9]+$/;
const json = (status: number, body: Record<string, unknown>) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

Deno.serve(async (req) => {
  const token = (req.headers.get('Authorization') ?? '').replace(/^Bearer\s+/i, '');
  try {
    const iss = String(decodeJwt(token).iss ?? '');
    if (!ISSUER_RE.test(iss)) return json(401, { verified: false, error: 'issuer is not a Vercel integration' });
    const { payload } = await jwtVerify(token, createRemoteJWKSet(new URL(`${iss}/jwks.json`)), { issuer: iss, algorithms: ['RS256'] });
    const ref = new URL(Deno.env.get('SUPABASE_URL') ?? '').hostname.split('.')[0];
    if (payload.sub !== ref) return json(401, { verified: false, error: 'subject is not this project' });
    return json(200, { verified: true, iss, sub: payload.sub, role: payload.role, act: payload.act, environment: payload.environment });
  } catch (err) {
    return json(401, { verified: false, error: err instanceof Error ? err.message : String(err) });
  }
});
