// Probes for the API rows of the test matrix (API-01..04, API-06, API-07). They send the Vercel resource token (or, for
// API-06 and API-07, the exchanged token) as the bearer token and the publishable key as apikey. Results keep statuses,
// counts and booleans, never a token or a response body.
const { randomBytes } = require('node:crypto');
const { callService } = require('./service-probes');
const { signRequest, EMPTY_PAYLOAD_SHA256 } = require('./sigv4');
const { REST_PATH, GRAPHQL_QUERY, restRows, graphqlRows, rowsDigest, graphqlError } = require('./data-api');

const BUCKET = 'vercel-oidc-probe';
const REALTIME_TIMEOUT_MS = 8000;
const S3_PATH = '/storage/v1/s3/';

const shape = (r) => ({
  status: r.status ?? null,
  gateway_version: r.gateway_version,
  request_id: r.request_id ?? null,
  ms: r.ms,
  ...(r.error && { error: r.error }),
});

// API-01: the same rows over REST and GraphQL as with the service_role reference (the exchanged token, a
// project-signed service_role JWT: a secretless project has no static service_role key).
async function restAndGraphql(base, token, exchangedToken) {
  const [rest, graphql, reference] = await Promise.all([
    callService({ ...base, token, path: REST_PATH }),
    callService({ ...base, token, method: 'POST', path: '/graphql/v1', body: { query: GRAPHQL_QUERY } }),
    exchangedToken ? callService({ ...base, token: exchangedToken, path: REST_PATH }) : null,
  ]);
  const resourceRows = restRows(rest.parsed);
  const gqlRows = graphqlRows(graphql.parsed);
  const gqlError = graphqlError(graphql);
  const same = (a, b) => (a && b ? JSON.stringify(a) === JSON.stringify(b) : null);
  const referenceRows = restRows(reference?.parsed);
  return {
    rest: { ...shape(rest), ...(rest.error ? {} : { row_count: resourceRows?.length ?? null, rows_sha256: rowsDigest(resourceRows) }) },
    graphql: {
      ...shape(graphql),
      ...(gqlError && { error: gqlError }),
      row_count: gqlRows?.length ?? null,
    },
    reference: reference ? { ...shape(reference), row_count: referenceRows?.length ?? null } : { skipped: 'no exchanged token' },
    matches_reference: { rest: same(resourceRows, referenceRows), graphql: same(gqlRows, referenceRows) },
  };
}

// API-02: list, upload, download and delete an object in the probe bucket.
async function storageRoundTrip(base, token) {
  const name = `matrix-${randomBytes(6).toString('hex')}.txt`;
  const content = `vercel-oidc-${randomBytes(8).toString('hex')}`;
  const objectPath = `/storage/v1/object/${BUCKET}/${name}`;
  const out = {};
  out.list = shape(await callService({ ...base, token, method: 'POST', path: `/storage/v1/object/list/${BUCKET}`, body: { prefix: '', limit: 1 } }));
  const upload = await callService({ ...base, token, method: 'POST', path: objectPath, rawBody: content, contentType: 'text/plain' });
  out.upload = shape(upload);
  if (!upload.error) {
    const download = await callService({ ...base, token, path: `/storage/v1/object/authenticated/${BUCKET}/${name}` });
    out.download = { ...shape(download), ...(download.error ? {} : { matches: download.text === content }) };
    out.delete = shape(await callService({ ...base, token, method: 'DELETE', path: objectPath }));
  }
  return { bucket: BUCKET, ...out };
}

const xmlField = (text, name) => new RegExp(`<${name}>([^<]*)</${name}>`).exec(text)?.[1];

// API-03: S3 ListBuckets signed with SigV4: access key id = project ref, secret = legacy anon key, session token = token.
async function s3ListBuckets({ baseUrl, ref, s3Key, s3KeyIssue, token, region, fetchImpl = fetch, now, timeoutMs = 8000 }) {
  if (!s3Key && s3KeyIssue) return { skipped: s3KeyIssue };
  if (!s3Key) return { skipped: 'SUPABASE_ANON_KEY (the legacy anon key) is not set; the S3 protocol signs requests with it.' };
  if (!region) return { skipped: 'The region is unknown: POSTGRES_POOLER_HOST does not name one.' };
  const started = Date.now();
  const target = `${baseUrl}${S3_PATH}`;
  const scrub = (text) => [token, s3Key].reduce((out, secret) => out.split(secret).join('<redacted>'), String(text)).slice(0, 300);
  try {
    const { headers } = signRequest({
      url: target, region, service: 's3', accessKeyId: ref, secretAccessKey: s3Key, sessionToken: token,
      headers: { 'x-amz-content-sha256': EMPTY_PAYLOAD_SHA256 }, now,
    });
    const res = await fetchImpl(target, { method: 'GET', headers, signal: AbortSignal.timeout(timeoutMs) });
    const text = await res.text();
    const out = { status: res.status, region, ms: Date.now() - started };
    if (res.status >= 200 && res.status < 300) return { ...out, bucket_count: (text.match(/<Bucket>/g) ?? []).length };
    return { ...out, error: scrub([xmlField(text, 'Code'), xmlField(text, 'Message')].filter(Boolean).join(': ') || text) };
  } catch (err) {
    return { status: null, region, error: scrub(err.message), ms: Date.now() - started };
  }
}

// API-04 and API-07: join a channel with the token and the apikey, insert a row over REST and wait for the change
// event. Each probe inserts its own note and listens only for it: API-04 and API-07 run at the same time, and one must
// not take the other's insert as its own.
async function realtimeChanges({ baseUrl, apikey, token, fetchImpl = fetch, createClientImpl = (...a) => require('@supabase/supabase-js').createClient(...a), timeoutMs = REALTIME_TIMEOUT_MS }) {
  const started = Date.now();
  const base = { baseUrl, apikey, token, fetchImpl };
  const scrub = (text) => [token, apikey].filter(Boolean).reduce((out, secret) => out.split(secret).join('<redacted>'), String(text)).slice(0, 300);
  const note = `matrix-${randomBytes(6).toString('hex')}`;
  let client;
  let rowId = null;
  try {
    client = createClientImpl(baseUrl, apikey, { auth: { persistSession: false, autoRefreshToken: false }, realtime: { transport: globalThis.WebSocket } });
    await client.realtime.setAuth(token);
    const result = await new Promise((resolve) => {
      const timer = setTimeout(() => resolve({ subscribed, received: false, error: `no ${subscribed ? 'change event' : 'channel answer'} within ${timeoutMs} ms` }), timeoutMs);
      let subscribed = false;
      const channel = client
        .channel(`matrix-probe-${randomBytes(6).toString('hex')}`)
        .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'realtime_probe', filter: `note=eq.${note}` }, (payload) => {
          // The server filters on the note. This guards against an event that still names another probe's note.
          const seen = payload?.new?.note;
          if (typeof seen === 'string' && seen !== note) return;
          clearTimeout(timer);
          resolve({ subscribed: true, received: true });
        });
      channel.subscribe(async (status, err) => {
        if (status === 'SUBSCRIBED') {
          subscribed = true;
          const insert = await callService({ ...base, method: 'POST', path: '/rest/v1/realtime_probe', body: { note }, headers: { Prefer: 'return=representation' } });
          if (insert.error) {
            clearTimeout(timer);
            resolve({ subscribed, received: false, error: `the insert failed: ${insert.error}` });
          } else {
            rowId = insert.parsed?.[0]?.id ?? null;
          }
        } else if (status === 'CHANNEL_ERROR' || status === 'TIMED_OUT' || status === 'CLOSED') {
          clearTimeout(timer);
          resolve({ subscribed, received: false, error: `${status}${err?.message ? `: ${err.message}` : ''}` });
        }
      });
    });
    return { ...result, ms: Date.now() - started, ...(result.error && { error: scrub(result.error) }) };
  } catch (err) {
    return { subscribed: false, received: false, error: scrub(err.message), ms: Date.now() - started };
  } finally {
    try {
      if (rowId !== null) await callService({ ...base, method: 'DELETE', path: `/rest/v1/realtime_probe?id=eq.${rowId}` });
      await client?.removeAllChannels?.();
      client?.realtime?.disconnect?.();
    } catch {}
  }
}

// Runs the API probes on api-gateway v1: API-01..04 with the resource token, and Storage (API-06) and Realtime (API-07)
// again with the exchanged token, when the exchange returned one.
async function runApiProbes({ baseUrl, ref, apikey, resourceToken, exchangedToken, s3Key, s3KeyIssue, region, fetchImpl, createClientImpl, now, realtimeTimeoutMs }) {
  if (!resourceToken || !apikey) return { skipped: 'no resource token or publishable key' };
  const base = { baseUrl, apikey, variant: 'v1', fetchImpl };
  const noExchange = { skipped: 'no exchanged token' };
  const realtimeWith = (token) => realtimeChanges({ baseUrl, apikey, token, fetchImpl, createClientImpl, timeoutMs: realtimeTimeoutMs });
  const [restGraphql, storage, s3, realtime, storageExchanged, realtimeExchanged] = await Promise.all([
    restAndGraphql(base, resourceToken, exchangedToken),
    storageRoundTrip(base, resourceToken),
    s3ListBuckets({ baseUrl, ref, s3Key, s3KeyIssue, token: resourceToken, region, fetchImpl, now }),
    realtimeWith(resourceToken),
    exchangedToken ? storageRoundTrip(base, exchangedToken) : noExchange,
    exchangedToken ? realtimeWith(exchangedToken) : noExchange,
  ]);
  return {
    rest_graphql: restGraphql,
    storage_round_trip: storage,
    s3,
    realtime,
    storage_round_trip_exchanged: storageExchanged,
    realtime_exchanged: realtimeExchanged,
  };
}

module.exports = { BUCKET, restAndGraphql, storageRoundTrip, s3ListBuckets, realtimeChanges, runApiProbes };
