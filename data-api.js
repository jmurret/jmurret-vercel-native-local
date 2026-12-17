// The Data API read shared by API-01 (api-probes.js) and API-05 (service-probes.js): public.countries over REST and
// GraphQL. Results keep a row count and a SHA-256 digest of the rows, never the rows.
const { createHash } = require('node:crypto');

const REST_PATH = '/rest/v1/countries?select=id,name&order=id.asc';
const GRAPHQL_QUERY = '{ countriesCollection(orderBy: [{ id: AscNullsLast }]) { edges { node { id name } } } }';

const restRows = (parsed) => (Array.isArray(parsed) ? parsed.map((row) => `${row.id}:${row.name}`) : null);

function graphqlRows(parsed) {
  const edges = parsed?.data?.countriesCollection?.edges;
  return Array.isArray(edges) ? edges.map(({ node }) => `${node.id}:${node.name}`) : null;
}

const rowsDigest = (rows) => (rows ? createHash('sha256').update(JSON.stringify(rows)).digest('hex') : null);

// A GraphQL answer can be 200 with errors in the body.
const graphqlError = (r) => (!r.error && r.parsed?.errors ? String(r.parsed.errors[0]?.message ?? 'GraphQL errors').slice(0, 300) : null);

module.exports = { REST_PATH, GRAPHQL_QUERY, restRows, graphqlRows, rowsDigest, graphqlError };
