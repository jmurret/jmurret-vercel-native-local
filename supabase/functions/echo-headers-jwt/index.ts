// Echoes what the Functions ingress passed to the function, as SHA-256 hashes (a token must not be returned).
// The same source is deployed twice: echo-headers (verify_jwt off) and echo-headers-jwt (verify_jwt on). The
// x-echo-function response header shows that the function ran, so a 401 without it came from the ingress.
const sha256 = async (value: string) =>
  [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)))]
    .map((b) => b.toString(16).padStart(2, '0')).join('');

Deno.serve(async (req) => {
  const authorization = (req.headers.get('Authorization') ?? '').replace(/^Bearer\s+/i, '');
  const sbApiKey = req.headers.get('sb-api-key') ?? '';
  const apikey = req.headers.get('apikey') ?? '';
  return new Response(
    JSON.stringify({
      authorization_present: authorization !== '',
      authorization_sha256: await sha256(authorization),
      apikey_sha256: await sha256(apikey),
      sb_api_key_present: sbApiKey !== '',
      sb_api_key_sha256: await sha256(sbApiKey),
    }),
    { headers: { 'Content-Type': 'application/json', 'x-echo-function': '1' } },
  );
});
