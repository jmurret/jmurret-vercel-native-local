const http = require('http');
const diagnostics = require('./api/diagnostics');
const crossTenant = require('./api/cross-tenant');
const crossTenantS3 = require('./api/cross-tenant-s3');
const soak = require('./api/soak');
const negativeBurst = require('./api/negative-burst');
const dashboardHtml = require('./dashboard');

async function handler(req, res) {
  const path = req.url.split('?')[0];
  if (path === '/' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(dashboardHtml);
  } else if (path === '/api/diagnostics') {
    await diagnostics(req, res);
  } else if (path === '/api/cross-tenant') {
    await crossTenant(req, res);
  } else if (path === '/api/cross-tenant-s3') {
    await crossTenantS3(req, res);
  } else if (path === '/api/soak') {
    await soak(req, res);
  } else if (path === '/api/negative-burst') {
    await negativeBurst(req, res);
  } else {
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  }
}

// Nitro mounts the handler (nitro.config.ts); `node server.js` still serves it locally.
if (require.main === module) {
  http.createServer(handler).listen(3000, () => {
    console.log('Server running on http://localhost:3000');
  });
}

module.exports = handler;
