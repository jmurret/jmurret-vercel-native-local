const test = require('node:test');
const assert = require('node:assert/strict');
const html = require('../dashboard');

const OTHER = 'zyxwvutsrqponmlkjihg';
const SCRIPT = /<script>([\s\S]*)<\/script>/.exec(html)[1];
const flush = () => new Promise((resolve) => setImmediate(resolve));

function fakeNode() {
  return {
    children: [],
    dataset: {},
    classList: { toggle() {} },
    append(...c) {
      this.children.push(...c);
    },
    replaceChildren(...c) {
      this.children = c;
    },
    setAttribute() {},
    addEventListener() {},
  };
}

const check = (id, status) => ({ id, group: 'cross_tenant', description: id, status });
const ok = (body) => ({ ok: true, status: 200, json: async () => body });

// Runs the dashboard script. Each fetch waits until the test answers it with respond(path, response).
function loadDashboard(storage = {}) {
  const nodes = {};
  const store = { ...storage };
  const pending = [];
  const fetchImpl = (url) =>
    new Promise((resolve) => {
      pending.push({ url, resolve });
    });
  const localStorage = {
    getItem: (k) => (k in store ? store[k] : null),
    setItem: (k, v) => {
      store[k] = v;
    },
    removeItem: (k) => {
      delete store[k];
    },
  };
  const document = { createElement: fakeNode, getElementById: (id) => (nodes[id] ??= fakeNode()), querySelectorAll: () => [] };
  const run = new Function('document', 'localStorage', 'fetch', 'location', 'history', 'window', `${SCRIPT}\nreturn { get results() { return results; } };`);
  const page = run(document, localStorage, fetchImpl, { hash: '', pathname: '/', search: '' }, { replaceState() {} }, { addEventListener() {} });
  const urls = () => pending.map((p) => p.url);
  async function respond(prefix, response) {
    const call = pending.find((p) => p.url.startsWith(prefix) && !p.done);
    assert.ok(call, `no pending call for ${prefix}: ${urls().join(', ')}`);
    call.done = true;
    call.resolve(response);
    await flush();
    await flush();
  }
  return { page, store, urls, respond, nodes };
}

const DIAGNOSTICS = ok({ checks: { results: [{ id: 'auth_path', group: 'path', description: 'x', status: 'pass' }] }, data: {} });
const s3Row = (page) => page.results.find((r) => r.id === 'cross_tenant_storage_s3');

test('dashboard: without saved regions, S3 waits for /api/cross-tenant and uses its regions', async () => {
  const { page, store, urls, respond } = loadDashboard();
  assert.deepEqual(urls(), ['/api/diagnostics', '/api/cross-tenant']);
  await respond('/api/diagnostics', DIAGNOSTICS);
  assert.deepEqual([s3Row(page).status, s3Row(page).detail], ['pending', 'Loading… (waiting for target region)']);
  const host = 'aws-0-us-west-1.pooler.supabase.com';
  await respond('/api/cross-tenant', ok({
    checks: { results: [check('cross_tenant_storage', 'pass'), check('cross_tenant_gateway_coverage', 'pass')] },
    data: { cross_tenant: { targets: [{ ref: OTHER, jit_pooler: { pooler_host: host, region: 'us-west-1' } }] } },
  }));
  assert.equal(urls()[2], `/api/cross-tenant-s3?regions=${encodeURIComponent(`${OTHER}:us-west-1`)}`);
  assert.deepEqual(JSON.parse(store.cross_tenant_targets), [OTHER]);
  assert.deepEqual(JSON.parse(store.pooler_hints), { [OTHER]: host });
  assert.deepEqual(page.results.filter((r) => r.group === 'cross_tenant').map((r) => r.id), ['cross_tenant_storage', 'cross_tenant_storage_s3', 'cross_tenant_gateway_coverage']);
  await respond('/api/cross-tenant-s3', ok({ checks: { results: [check('cross_tenant_storage_s3', 'warn')] }, data: {} }));
  assert.equal(s3Row(page).status, 'warn');
  assert.equal(s3Row(page).placeholder, undefined);
});

test('dashboard: with a saved region for every saved target, S3 starts at once and runs once', async () => {
  const { page, urls, respond } = loadDashboard({
    cross_tenant_targets: JSON.stringify([OTHER]),
    pooler_hints: JSON.stringify({ [OTHER]: 'aws-1-eu-west-2.pooler.supabase.com' }),
  });
  const query = `/api/cross-tenant-s3?regions=${encodeURIComponent(`${OTHER}:eu-west-2`)}`;
  assert.deepEqual(urls().slice(1).sort(), [`/api/cross-tenant?pooler_hints=${encodeURIComponent(`${OTHER}:aws-1-eu-west-2.pooler.supabase.com`)}`, query].sort());
  await respond('/api/diagnostics', DIAGNOSTICS);
  await respond('/api/cross-tenant-s3', ok({ checks: { results: [check('cross_tenant_storage_s3', 'pass')] }, data: {} }));
  assert.equal(s3Row(page).status, 'pass');
  await respond('/api/cross-tenant', ok({ checks: { results: [check('cross_tenant_rest', 'pass')] }, data: { cross_tenant: { targets: [{ ref: OTHER, jit_pooler: {} }] } } }));
  assert.equal(urls().length, 3);
  assert.equal(s3Row(page).status, 'pass');
});

test('dashboard: an S3 error becomes a warning row', async () => {
  const { page, respond } = loadDashboard();
  await respond('/api/diagnostics', DIAGNOSTICS);
  await respond('/api/cross-tenant', ok({ checks: { results: [] }, data: { cross_tenant: { skipped: 'not set' } } }));
  await respond('/api/cross-tenant-s3?regions=', { ok: false, status: 500, json: async () => ({ error: 'boom' }) });
  assert.deepEqual([s3Row(page).status, s3Row(page).detail], ['warn', 'Failed to load the Storage S3 check: boom']);
});

const { IDS } = require('../matrix');
const rowsOf = (nodes) => nodes.checks.children.filter((c) => c && IDS.includes(c.id));

test('the matrix ids are listed in catalog order before any data arrives, as loading', () => {
  const { nodes } = loadDashboard();
  const rows = rowsOf(nodes);
  assert.deepEqual(rows.map((r) => r.id), IDS);
  assert.ok(rows.filter((r) => r.id !== 'TX-07c').every((r) => r.className.endsWith('pending')));
});

test('a matrix row takes its status from the checks that name it; unmapped checks go under supporting checks', async () => {
  const { nodes, respond } = loadDashboard();
  await respond('/api/diagnostics', ok({
    checks: {
      results: [
        { id: 'a', group: 'services', description: 'a', status: 'pass', matrix: ['TX-04'] },
        { id: 'b', group: 'services', description: 'b', status: 'fail', matrix: ['TX-05'], detail: 'boom' },
        { id: 'c', group: 'path', description: 'c', status: 'pass', matrix: [] },
      ],
    },
    data: {},
  }));
  const byId = Object.fromEntries(rowsOf(nodes).map((r) => [r.id, r]));
  assert.match(byId['TX-04'].className, /pass$/);
  assert.match(byId['TX-05'].className, /fail$/);
  assert.match(byId['TX-01'].className, /skip$/);
  assert.match(byId['TX-07c'].className, /manual$/);
  const supporting = nodes.checks.children.find((c) => c && c.children && c.children.some((k) => k && k.textContent === 'Supporting checks'));
  assert.ok(supporting, 'supporting checks section');
});

const SOAK_RESULT = { data: { soak: { logins: [] } }, checks: { results: [check('soak_pool_token_refresh', 'pass')] } };

test('dashboard: a saved soak run is resumed on load, and its result replaces the soak checks', async () => {
  const { page, store, urls, respond, nodes } = loadDashboard({ soakRunId: 'wrun_1' });
  assert.ok(urls().includes('/api/soak?runId=wrun_1'));
  await respond('/api/diagnostics', DIAGNOSTICS);
  await respond('/api/soak?runId=wrun_1', ok({ status: 'completed', progress: { logins: [], exchange: null }, result: SOAK_RESULT }));
  assert.equal(nodes['soak-progress'].textContent, 'Soak finished.');
  assert.equal(store.soakRunId, undefined, 'the saved run id is cleared');
  assert.ok(page.results.some((r) => r.id === 'soak_pool_token_refresh'));
});

test('dashboard: a failed soak run is reported and forgotten', async () => {
  const { store, respond, nodes } = loadDashboard({ soakRunId: 'wrun_2' });
  await respond('/api/soak?runId=wrun_2', ok({ status: 'failed', error: { message: 'boom' }, progress: { logins: [], exchange: null } }));
  assert.equal(nodes['soak-progress'].textContent, 'Soak failed: the run failed: boom');
  assert.equal(store.soakRunId, undefined);
});

test('dashboard: a run the server does not know is reported and forgotten', async () => {
  const { store, respond, nodes } = loadDashboard({ soakRunId: 'wrun_3' });
  await respond('/api/soak?runId=wrun_3', { ok: false, status: 404, json: async () => ({ error: 'Unknown run' }) });
  assert.match(nodes['soak-progress'].textContent, /^Soak failed: the run is unknown to the server/);
  assert.equal(store.soakRunId, undefined);
});
