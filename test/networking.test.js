const test = require('node:test');
const assert = require('node:assert/strict');
const { collectRequests, networkingReport } = require('../networking');

test('lists the requests with their request ids and no tokens', () => {
  const requests = collectRequests({
    exchange: { info: { status: 200, request_id: 'x1', access_token: 'secret' } },
    v1: { services: { auth_admin_list_users: { status: 200, gateway_version: 'v1', request_id: 'r1' }, edge_function: { skipped: 'x' } } },
    v2: { services: { auth_admin_list_users: { status: 200, gateway_version: 'v2', request_id: 'r2' } } },
    api: { rest_graphql: { rest: { status: 200, gateway_version: 'v1', request_id: 'r3' }, matches_reference: { rest: true } } },
  });
  assert.deepEqual(requests.map((r) => r.request_id), ['x1', 'r1', 'r2', 'r3']);
  const report = networkingReport({ ref: 'abc', timestamp: 'T', requests });
  assert.match(report, /^project abc at T\nexchange|^project abc at T\ntoken_exchange/);
  assert.match(report, /auth_admin_list_users v1 status=200 gateway=v1 request_id=r1/);
  assert.doesNotMatch(report, /secret/);
});
