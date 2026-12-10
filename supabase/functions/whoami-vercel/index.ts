// Edge Function with verify_jwt on. The gateway rejects a request without a valid JWT before this code runs.
// It returns only non-secret claims of the caller's token.
Deno.serve((req) => {
  const token = (req.headers.get('Authorization') ?? '').replace(/^Bearer\s+/i, '');
  let claims: Record<string, unknown> = {};
  try {
    claims = JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
  } catch {}
  const { iss, sub, aud, role, act, environment } = claims;
  return new Response(JSON.stringify({ iss, sub, aud, role, act, environment }), {
    headers: { 'Content-Type': 'application/json' },
  });
});
