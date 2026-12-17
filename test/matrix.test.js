const test = require('node:test');
const assert = require('node:assert/strict');
const { CATALOG, IDS, rowStatus, rollupMatrix } = require('../matrix');
const { runChecks } = require('../checks');

// Rows whose checks are not written yet.
const NOT_YET_MAPPED = [];

test('the catalog lists the 57 rows in the order given', () => {
  assert.deepEqual(IDS, [
    'DB-01', 'DB-02', 'DB-03', 'DB-04', 'DB-05', 'DB-06', 'API-01', 'API-02', 'API-03', 'API-04', 'API-05', 'API-06', 'API-07',
    'TX-01', 'TX-02', 'TX-03', 'TX-04', 'TX-05', 'TX-06', 'TX-07a', 'TX-07b', 'TX-07c', 'TX-09',
    'N-01', 'N-03', 'N-04', 'N-05', 'N-07', 'N-08', 'N-09', 'N-10', 'N-12', 'N-13', 'X-02', 'X-03', 'X-04', 'X-05', 'X-07', 'X-08', 'X-09',
    'B-01', 'B-02', 'B-03', 'B-04', 'M-01', 'M-02', 'R-01', 'R-02', 'R-03', 'R-04',
    'K-01', 'K-02', 'K-03', 'K-04', 'K-07', 'K-10', 'K-11',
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
