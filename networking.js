// TX-07c is a human step: ask Networking for the api-gateway v1/v2 dry-run diffs for our test project. This lists the
// requests of one diagnostics run that carried a Vercel token or an exchanged JWT, so Networking can find them.
// Statuses and request ids only, never a token.
function collectRequests({ exchange, v1, v2, api, negative }) {
  const rows = [];
  const add = (name, variant, r) => {
    if (!r || r.skipped || (r.status === undefined && !r.request_id)) return;
    rows.push({ name, variant, status: r.status ?? null, gateway_version: r.gateway_version ?? null, request_id: r.request_id ?? null });
  };
  add('token_exchange', 'mgmt', exchange?.info ?? exchange);
  for (const [variant, results] of [['v1', v1], ['v2', v2]]) {
    for (const [name, r] of Object.entries(results?.services ?? {})) add(name, variant, r);
  }
  if (api && !api.skipped) {
    for (const [name, r] of Object.entries(api.rest_graphql ?? {})) add(`rest_graphql.${name}`, 'v1', r);
    for (const [name, r] of Object.entries(api.storage_round_trip ?? {})) if (r && typeof r === 'object') add(`storage.${name}`, 'v1', r);
    for (const [name, r] of Object.entries(api.storage_round_trip_exchanged ?? {})) if (r && typeof r === 'object') add(`storage_exchanged.${name}`, 'v1', r);
  }
  if (negative && !negative.skipped) {
    for (const [name, r] of Object.entries(negative.exchange ?? {})) add(`negative.exchange.${name}`, 'mgmt', r);
    for (const group of ['tampered', 'postgres_role_apis']) {
      for (const [name, r] of Object.entries(negative[group] ?? {})) if (name !== 'exchange') add(`negative.${group}.${name}`, 'v1', r);
    }
  }
  return rows;
}

function networkingReport({ ref, timestamp, requests }) {
  const lines = requests.map((r) => `${r.name} ${r.variant} status=${r.status} gateway=${r.gateway_version ?? '-'} request_id=${r.request_id ?? '-'}`);
  return [`project ${ref ?? 'unknown'} at ${timestamp}`, ...lines].join('\n');
}

module.exports = { collectRequests, networkingReport };
