'use strict';

// Mock upstream used by tests/run_e2e.js:
//   HTTP  127.0.0.1:28080   records the Host header the proxy sends
//   HTTPS 127.0.0.1:28443   same, using tests/tmp/mock-leaf.{pem,key}
//   TCP   127.0.0.1:28022   echo server (stands in for the SSH upstream)
//
// GET /__stats   -> JSON { host, method, tls, count, requests }
// GET /big       -> 20 MiB deterministic body + X-Body-Sha256 header
// POST /echo     -> JSON with body length + sha256 (also used for 100-continue)
// GET /__shutdown-> stops the mock
//
// Env overrides: MOCK_HTTP_PORT, MOCK_HTTPS_PORT, MOCK_SSH_PORT, MOCK_CERT_DIR.

const http = require('http');
const https = require('https');
const net = require('net');
const tls = require('tls');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT_HTTP = Number(process.env.MOCK_HTTP_PORT || 28080);
const PORT_HTTPS = Number(process.env.MOCK_HTTPS_PORT || 28443);
const PORT_SSH = Number(process.env.MOCK_SSH_PORT || 28022);
const CERT_DIR = process.env.MOCK_CERT_DIR || path.join(__dirname, 'tmp');
const BIG_SIZE = 20 * 1024 * 1024;

const requests = [];
let lastSni = '';

function sha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function makeBigBody() {
  const buffer = Buffer.allocUnsafe(BIG_SIZE);
  for (let i = 0; i < BIG_SIZE; i++) {
    buffer[i] = (i * 31 + (i >> 8)) & 0xff;
  }
  return buffer;
}

const BIG_BODY = makeBigBody();
const BIG_SHA = sha256(BIG_BODY);

function readBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => resolve(Buffer.concat(chunks)));
    request.on('error', reject);
  });
}

function sendJson(response, value) {
  const body = Buffer.from(JSON.stringify(value));
  response.writeHead(200, {
    'Content-Type': 'application/json',
    'Content-Length': body.length,
  });
  response.end(body);
}

function record(method, url, host, isTls) {
  const item = { method: method, url: url, host: host, tls: isTls };
  requests.push(item);
  return item;
}

async function handle(request, response, isTls) {
  const host = request.headers.host || '';

  if (request.url === '/__shutdown') {
    sendJson(response, { ok: true, bye: true });
    setTimeout(shutdown, 50);
    return;
  }

  if (request.url === '/__stats') {
    sendJson(response, {
      host: host,
      method: request.method,
      tls: isTls,
      sni: lastSni,
      count: requests.length,
      requests: requests.slice(-20),
    });
    return;
  }

  if (request.url === '/big') {
    record(request.method, request.url, host, isTls);
    response.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Content-Length': BIG_BODY.length,
      'X-Body-Sha256': BIG_SHA,
    });
    response.end(BIG_BODY);
    return;
  }

  const body = await readBody(request);
  const item = record(request.method, request.url, host, isTls);
  item.bodyLength = body.length;
  item.bodySha256 = sha256(body);
  sendJson(response, item);
}

function fail500(response, error) {
  const text = Buffer.from(String(error && error.stack ? error.stack : error));
  try {
    response.writeHead(500, {
      'Content-Type': 'text/plain',
      'Content-Length': text.length,
    });
    response.end(text);
  } catch (writeError) {
    // Response may already be partially sent; nothing useful to do.
  }
}

const httpServer = http.createServer((request, response) => {
  handle(request, response, false).catch((error) => fail500(response, error));
});

let httpsServer = null;
try {
  const key = fs.readFileSync(path.join(CERT_DIR, 'mock-leaf.key'));
  const cert = fs.readFileSync(path.join(CERT_DIR, 'mock-leaf.pem'));
  const secureContext = tls.createSecureContext({ key: key, cert: cert });
  httpsServer = https.createServer(
    {
      key: key,
      cert: cert,
      SNICallback: (servername, callback) => {
        lastSni = servername;
        callback(null, secureContext);
      },
    },
    (request, response) => {
      handle(request, response, true).catch((error) => fail500(response, error));
    }
  );
} catch (error) {
  console.error('mock_upstream: cannot load mock TLS certificate from ' + CERT_DIR);
  console.error(String(error && error.message ? error.message : error));
  console.error('run tests/gen_test_certs.sh first');
  process.exit(1);
}

const echoServer = net.createServer((socket) => {
  socket.on('error', () => {});
  socket.on('data', (chunk) => socket.write(chunk));
});

let stopping = false;
function shutdown() {
  if (stopping) return;
  stopping = true;
  try { httpServer.close(); } catch (error) { /* ignore */ }
  try { httpsServer.close(); } catch (error) { /* ignore */ }
  try { echoServer.close(); } catch (error) { /* ignore */ }
  setTimeout(() => process.exit(0), 100);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

let listening = 0;
function started(name, port) {
  listening += 1;
  if (listening === 3) {
    console.log('mock_upstream ready http=' + PORT_HTTP + ' https=' + PORT_HTTPS + ' echo=' + PORT_SSH);
  }
}

for (const spec of [
  { server: httpServer, port: PORT_HTTP, name: 'http' },
  { server: httpsServer, port: PORT_HTTPS, name: 'https' },
  { server: echoServer, port: PORT_SSH, name: 'tcp-echo' },
]) {
  spec.server.on('error', (error) => {
    console.error('mock_upstream: ' + spec.name + ' listen failed on port ' + spec.port + ': ' + String(error));
    process.exit(1);
  });
  spec.server.listen(spec.port, '127.0.0.1', () => started(spec.name, spec.port));
}
