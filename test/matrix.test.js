const test = require('node:test');
const assert = require('node:assert/strict');
const { CATALOG, IDS, rowStatus, rollupMatrix } = require('../matrix');
const { runChecks } = require('../checks');

// Rows whose checks are not written yet. Remove an id here when its check lands.
const NOT_YET_MAPPED = ['DB-02', 'DB-03', 'DB-04', 'DB-05', 'API-01', 'API-02', 'API-03', 'API-04', 'TX-03', 'TX-06', 'TX-07b'];

test('the catalog lists the 18 rows in the order given', () => {
  assert.deepEqual(IDS, [
    'DB-01', 'DB-02', 'DB-03', 'DB-04', 'DB-05', 'API-01', 'API-02', 'API-03', 'API-04',
    'TX-01', 'TX-02', 'TX-03', 'TX-04', 'TX-05', 'TX-06', 'TX-07a', 'TX-07b', 'TX-07c',
  ]);
  for (const row of CATALOG) assert.ok(row.test && row.expected, row.id);
});

test('rowStatus: fail, then warn, then skip, then pass; no checks is skip', () => {
  assert.equal(rowStatus(['pass', 'fail', 'skip']), 'fail');
  assert.equal(rowStatus(['pass', 'warn', 'skip']), 'warn');
  assert.equal(rowStatus(['pass', 'skip']), 'skip');
  assert.equal(rowStatus(['skip']), 'skip');
  assert.equal(rowStatus(['pass', 'pass']), 'pass');
  assert.equal(rowStatus([]), 'skip');
});

test('rollupMatrix lists every row in catalog order and marks the manual row', () => {
  const rows = rollupMatrix([
    { id: 'a', status: 'pass', matrix: ['TX-04'] },
    { id: 'b', status: 'fail', matrix: ['TX-04', 'TX-07a'] },
  ]);
  assert.deepEqual(rows.map((r) => r.id), IDS);
  assert.deepEqual(rows.find((r) => r.id === 'TX-04'), { id: 'TX-04', status: 'fail', checks: ['a', 'b'] });
  assert.equal(rows.find((r) => r.id === 'TX-01').status, 'skip');
  assert.equal(rows.find((r) => r.id === 'TX-07c').status, 'manual');
});

test('every check names only catalog rows, and every row but the pending and manual ones has a check', async () => {
  const { results, matrix } = await runChecks({}, {}, { env: {} });
  for (const r of results) for (const id of r.matrix) assert.ok(IDS.includes(id), `${r.id} names unknown row ${id}`);
  const unmapped = matrix.filter((row) => !row.checks.length && row.status !== 'manual').map((row) => row.id);
  assert.deepEqual(unmapped, NOT_YET_MAPPED);
});
