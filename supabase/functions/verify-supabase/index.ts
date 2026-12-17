// Edge Function with verify_jwt off (TX-09). It verifies the exchanged token itself: the signature against the
// project's JWKS, `ref` (this project) and `role` (service_role). It returns only non-secret claims.
import { createRemoteJWKSet, decodeProtectedHeader, jwtVerify } from 'npm:jose@5';

const json = (status: number, body: Record<string, unknown>) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const supabaseUrl = Deno.env.get('SUPABASE_URL') ?? '';
const projectRef = supabaseUrl ? new URL(supabaseUrl).hostname.split('.')[0] : '';
const jwks = supabaseUrl ? createRemoteJWKSet(new URL(`${supabaseUrl}/auth/v1/.well-known/jwks.json`)) : null;

Deno.serve(async (req) => {
  const token = (req.headers.get('Authorization') ?? '').replace(/^Bearer\s+/i, '');
  try {
    if (!jwks) return json(500, { verified: false, error: 'SUPABASE_URL is not set' });
    const { alg } = decodeProtectedHeader(token);
    // The legacy JWT secret has no public key in the JWKS, so a token signed with it cannot be verified here.
    if (alg === 'HS256') return json(401, { verified: false, error: 'the token is signed with the legacy HS256 JWT secret, which has no public key' });
    const { payload } = await jwtVerify(token, jwks, { algorithms: ['RS256', 'ES256'] });
    if (payload.ref !== projectRef) return json(401, { verified: false, error: 'ref is not this project' });
    if (payload.role !== 'service_role') return json(401, { verified: false, error: 'role is not service_role' });
    const act = payload.act as { sub?: unknown } | undefined;
    return json(200, { verified: true, iss: payload.iss, ref: payload.ref, role: payload.role, environment: payload.environment, act_sub: act?.sub });
  } catch (err) {
    return json(401, { verified: false, error: err instanceof Error ? err.message : String(err) });
  }
});
