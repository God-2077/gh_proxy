'use strict';

// End-to-end test for gh_proxy. Requires the integrated build (gh_proxy.exe at
// the repository root), Git for Windows (bash + openssl) and Node.
//
// What it does:
//   1. generates the mock upstream certificates (tests/gen_test_certs.sh)
//   2. creates a test-only CN=github.com certificate in Cert:\CurrentUser\My
//   3. starts tests/mock_upstream.js (HTTP 28080, HTTPS 28443, TCP echo 28022)
//   4. starts gh_proxy.exe on HTTP 18080 / HTTPS 18443 / SSH 18022
//   5. asserts Host/SNI rewriting for the main and asset routes, a 20 MiB
//      download sha256, HTTPS MITM, an Expect: 100-continue POST and the SSH
//      echo relay
//   6. kills both processes and removes the test certificate
//
// Exit code 0 when every assertion passed, 1 otherwise.

const { spawn, spawnSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const net = require('net');
const path = require('path');
const tls = require('tls');

const ROOT = path.resolve(__dirname, '..');
const TMP_DIR = path.join(__dirname, 'tmp');
const STATE_DIR = path.join(TMP_DIR, 'state');
const PROXY_EXE = path.join(ROOT, 'gh_proxy.exe');

const MOCK_HTTP_PORT = 28080;
const MOCK_HTTPS_PORT = 28443;
const MOCK_SSH_PORT = 28022;
const PROXY_HTTP_PORT = 18080;
const PROXY_HTTPS_PORT = 18443;
const PROXY_SSH_PORT = 18022;

const MIRROR_HOST_HEADER = 'gh.example.com';
const SNI_HOST = 'gh.example.com';
const ASSET_MIRROR = 'localhost';
const ASSET_HOSTS = [
  'github.githubassets.com',
  'avatars.githubusercontent.com',
  'camo.githubusercontent.com',
];
const BIG_SIZE = 20 * 1024 * 1024;

let checks = 0;
let failures = 0;
let proxyProcess = null;
let mockProcess = null;
let proxyLogStream = null;
const proxyLines = [];
const mockLines = [];

function log(message) {
  console.log('[e2e] ' + message);
}

function check(name, condition, detail) {
  checks += 1;
  if (condition) {
    console.log('[PASS] ' + name);
    return true;
  }
  failures += 1;
  console.log('[FAIL] ' + name + (detail ? ' :: ' + detail : ''));
  return false;
}

function sleep(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function runSync(command, args, options) {
  return spawnSync(command, args, Object.assign({
    cwd: ROOT,
    encoding: 'utf8',
    windowsHide: true,
  }, options || {}));
}

function appendLines(target, data) {
  const text = data.toString();
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    target.push(line);
    if (target.length > 400) target.shift();
  }
}

// ---------------------------------------------------------------------------
// Process / port helpers
// ---------------------------------------------------------------------------

function tryConnect(port) {
  return new Promise((resolve) => {
    const socket = net.connect({ host: '127.0.0.1', port: port });
    let settled = false;
    function finish(result) {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(result);
    }
    socket.setTimeout(400, () => finish(false));
    socket.once('connect', () => finish(true));
    socket.once('error', () => finish(false));
  });
}

async function waitForPort(port, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await tryConnect(port)) return true;
    await sleep(120);
  }
  return false;
}

function waitForExit(child, timeoutMs) {
  return new Promise((resolve) => {
    if (!child || child.exitCode !== null) {
      resolve(true);
      return;
    }
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      resolve(false);
    }, timeoutMs);
    child.once('exit', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(true);
    });
  });
}

// ---------------------------------------------------------------------------
// Test material setup
// ---------------------------------------------------------------------------

function findBash() {
  const candidates = [
    process.env.BASH,
    'bash',
    'C:\\Program Files\\Git\\bin\\bash.exe',
    'C:\\Program Files\\Git\\usr\\bin\\bash.exe',
  ];
  for (const candidate of candidates) {
    if (!candidate) continue;
    const result = runSync(candidate, ['--version'], { timeout: 20000 });
    if (result.status === 0) return candidate;
  }
  return null;
}

function generateMockCerts() {
  const bash = findBash();
  if (!bash) {
    check('mock TLS certificates generated', false, 'bash not found (install Git for Windows)');
    return false;
  }
  const script = path.join(__dirname, 'gen_test_certs.sh').replace(/\\/g, '/');
  const result = runSync(bash, [script], { timeout: 120000 });
  const output = ((result.stdout || '') + (result.stderr || '')).trim();
  const haveLeaf = fs.existsSync(path.join(TMP_DIR, 'mock-leaf.pem')) &&
    fs.existsSync(path.join(TMP_DIR, 'mock-leaf.key'));
  return check('mock TLS certificates generated', result.status === 0 && haveLeaf, output);
}

function setupUserCert() {
  const script = path.join(__dirname, 'setup_user_cert.ps1');
  const result = runSync('powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', script], { timeout: 120000 });
  const output = ((result.stdout || '') + (result.stderr || '')).trim();
  return check('test certificate CN=github.com available in Cert:\\CurrentUser\\My',
    result.status === 0 && /thumbprint:/i.test(output), output);
}

function cleanupUserCert() {
  const script = path.join(__dirname, 'setup_user_cert.ps1');
  const result = runSync('powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', script, '-Cleanup'], { timeout: 120000 });
  const output = ((result.stdout || '') + (result.stderr || '')).trim();
  check('test certificate cleanup', result.status === 0, output);
}

// ---------------------------------------------------------------------------
// Child processes
// ---------------------------------------------------------------------------

function startMock() {
  const env = Object.assign({}, process.env, {
    MOCK_HTTP_PORT: String(MOCK_HTTP_PORT),
    MOCK_HTTPS_PORT: String(MOCK_HTTPS_PORT),
    MOCK_SSH_PORT: String(MOCK_SSH_PORT),
    MOCK_CERT_DIR: TMP_DIR,
  });
  mockProcess = spawn(process.execPath, [path.join(__dirname, 'mock_upstream.js')], {
    cwd: ROOT,
    env: env,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });
  mockProcess.stdout.on('data', (data) => {
    appendLines(mockLines, data);
    const text = data.toString().trim();
    if (text) log('mock: ' + text);
  });
  mockProcess.stderr.on('data', (data) => {
    appendLines(mockLines, data);
    const text = data.toString().trim();
    if (text) log('mock(stderr): ' + text);
  });
  mockProcess.on('exit', (code) => log('mock exited with code ' + code));
}

function startProxy() {
  const args = [
    'run',
    '--no-elevate',
    '--no-hosts',
    '--cert-store', 'user',
    '--state-dir', STATE_DIR,
    '--http-port', String(PROXY_HTTP_PORT),
    '--https-port', String(PROXY_HTTPS_PORT),
    '--ssh-port', String(PROXY_SSH_PORT),
    '--mirror-host', '127.0.0.1',
    '--mirror-http-port', String(MOCK_HTTP_PORT),
    '--mirror-https-port', String(MOCK_HTTPS_PORT),
    '--sni', SNI_HOST,
    '--host-header', MIRROR_HOST_HEADER,
    '--assets-mirror', ASSET_MIRROR,
    '--avatars-mirror', ASSET_MIRROR,
    '--camo-mirror', ASSET_MIRROR,
    '--ssh-upstream', '127.0.0.1:' + MOCK_SSH_PORT,
    '--insecure-upstream',
    '--verbose',
  ];
  proxyProcess = spawn(PROXY_EXE, args, {
    cwd: ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });
  const onData = (data) => {
    if (proxyLogStream) proxyLogStream.write(data);
    appendLines(proxyLines, data);
  };
  proxyProcess.stdout.on('data', onData);
  proxyProcess.stderr.on('data', onData);
  proxyProcess.on('exit', (code) => log('gh_proxy exited with code ' + code));
}

async function stopProxy() {
  if (!proxyProcess) return;
  try { proxyProcess.kill(); } catch (error) { /* ignore */ }
  const stopped = await waitForExit(proxyProcess, 5000);
  if (!stopped && proxyProcess.pid) {
    runSync('taskkill.exe', ['/PID', String(proxyProcess.pid), '/F', '/T']);
    await waitForExit(proxyProcess, 3000);
  }
  proxyProcess = null;
}

function httpGetSimple(options) {
  return new Promise((resolve) => {
    const request = http.request(options, (response) => {
      response.resume();
      response.on('end', () => resolve(true));
      response.on('error', () => resolve(false));
    });
    request.setTimeout(3000, () => request.destroy());
    request.on('error', () => resolve(false));
    request.end();
  });
}

async function stopMock() {
  if (!mockProcess) return;
  await httpGetSimple({
    host: '127.0.0.1',
    port: MOCK_HTTP_PORT,
    method: 'GET',
    path: '/__shutdown',
  });
  const stopped = await waitForExit(mockProcess, 3000);
  if (!stopped) {
    try { mockProcess.kill(); } catch (error) { /* ignore */ }
    await waitForExit(mockProcess, 3000);
  }
  mockProcess = null;
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

function httpGet(options, timeoutMs) {
  return new Promise((resolve, reject) => {
    const request = http.request(options, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => resolve({
        status: response.statusCode,
        headers: response.headers,
        body: Buffer.concat(chunks),
      }));
      response.on('error', reject);
    });
    request.setTimeout(timeoutMs || 30000, () => request.destroy(new Error('timeout')));
    request.on('error', reject);
    request.end();
  });
}

function tlsRawRequest(requestText, servername) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: '127.0.0.1',
      port: PROXY_HTTPS_PORT,
      servername: servername || 'github.com',
      rejectUnauthorized: false,
    }, () => {
      socket.write(requestText);
    });
    let data = Buffer.alloc(0);
    socket.setTimeout(30000, () => socket.destroy(new Error('timeout')));
    socket.on('data', (chunk) => { data = Buffer.concat([data, chunk]); });
    socket.on('end', () => resolve(data));
    socket.on('error', reject);
  });
}

function parseHttpResponse(buffer) {
  const text = buffer.toString('latin1');
  const headerEnd = text.indexOf('\r\n\r\n');
  if (headerEnd < 0) throw new Error('incomplete HTTP response');
  const head = text.slice(0, headerEnd);
  const lines = head.split('\r\n');
  const statusLine = lines[0] || '';
  const statusParts = statusLine.split(' ');
  const status = Number(statusParts[1]);
  const headers = {};
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    const colon = line.indexOf(':');
    if (colon < 0) continue;
    headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
  }
  return {
    status: status,
    statusLine: statusLine,
    headers: headers,
    body: buffer.slice(headerEnd + 4),
  };
}

function parseJsonBody(body) {
  try {
    return JSON.parse(body.toString('utf8'));
  } catch (error) {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Assertions
// ---------------------------------------------------------------------------

async function testHttpHostRewrite() {
  const result = await httpGet({
    host: '127.0.0.1',
    port: PROXY_HTTP_PORT,
    method: 'GET',
    path: '/__stats',
    headers: { Host: 'github.com', 'User-Agent': 'gh_proxy-e2e' },
  });
  const data = parseJsonBody(result.body);
  check('HTTP: upstream reachable through the proxy', result.status === 200 && data !== null,
    'status=' + result.status);
  check('HTTP: mock received Host=' + MIRROR_HOST_HEADER,
    data !== null && data.host === MIRROR_HOST_HEADER, data ? 'host=' + data.host : 'no json');
}

async function testBigDownload() {
  const result = await httpGet({
    host: '127.0.0.1',
    port: PROXY_HTTP_PORT,
    method: 'GET',
    path: '/big',
    headers: { Host: 'github.com', 'User-Agent': 'gh_proxy-e2e' },
  }, 120000);
  const digest = crypto.createHash('sha256').update(result.body).digest('hex');
  const expected = result.headers['x-body-sha256'];
  check('HTTP: 20MB response length', result.status === 200 && result.body.length === BIG_SIZE,
    'status=' + result.status + ' length=' + result.body.length);
  check('HTTP: 20MB response sha256 matches the mock', digest === expected,
    'expected=' + expected + ' got=' + digest);
}

async function testHttpsHostRewrite() {
  const raw = await tlsRawRequest(
    'GET /__stats HTTP/1.1\r\nHost: github.com\r\nUser-Agent: gh_proxy-e2e\r\nConnection: close\r\n\r\n');
  const response = parseHttpResponse(raw);
  const data = parseJsonBody(response.body);
  check('HTTPS: MITM listener answered over TLS (SNI github.com)',
    response.status === 200 && data !== null, response.statusLine);
  check('HTTPS: mock received Host=' + MIRROR_HOST_HEADER + ' (TLS upstream)',
    data !== null && data.host === MIRROR_HOST_HEADER && data.tls === true,
    data ? 'host=' + data.host + ' tls=' + data.tls : 'no json');
  check('HTTPS: mock received SNI=' + SNI_HOST,
    data !== null && data.sni === SNI_HOST, data ? 'sni=' + data.sni : 'no json');
}

async function testAssetRoutes() {
  for (const assetHost of ASSET_HOSTS) {
    const result = await httpGet({
      host: '127.0.0.1',
      port: PROXY_HTTP_PORT,
      method: 'GET',
      path: '/__stats',
      headers: { Host: assetHost, 'User-Agent': 'gh_proxy-e2e' },
    });
    const data = parseJsonBody(result.body);
    check('HTTP asset: ' + assetHost + ' routed to ' + ASSET_MIRROR,
      result.status === 200 && data !== null && data.host === ASSET_MIRROR,
      data ? 'host=' + data.host : 'status=' + result.status);
  }

  const raw = await tlsRawRequest(
    'GET /__stats HTTP/1.1\r\nHost: ' + ASSET_HOSTS[0] +
      '\r\nUser-Agent: gh_proxy-e2e\r\nConnection: close\r\n\r\n',
    ASSET_HOSTS[0]);
  const response = parseHttpResponse(raw);
  const data = parseJsonBody(response.body);
  check('HTTPS asset: MITM answered for ' + ASSET_HOSTS[0],
    response.status === 200 && data !== null, response.statusLine);
  check('HTTPS asset: mock received Host/SNI=' + ASSET_MIRROR,
    data !== null && data.host === ASSET_MIRROR && data.sni === ASSET_MIRROR,
    data ? 'host=' + data.host + ' sni=' + data.sni : 'no json');
}

function expectContinuePost(body) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: '127.0.0.1', port: PROXY_HTTP_PORT });
    let data = Buffer.alloc(0);
    let bodySent = false;
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(new Error('timeout waiting for the 100-continue exchange'));
    }, 30000);

    function finish(error) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (error) reject(error);
      else resolve(data);
    }

    socket.on('connect', () => {
      const head = 'POST /echo HTTP/1.1\r\n' +
        'Host: github.com\r\n' +
        'User-Agent: gh_proxy-e2e\r\n' +
        'Content-Length: ' + body.length + '\r\n' +
        'Expect: 100-continue\r\n' +
        'Connection: close\r\n\r\n';
      socket.write(head);
    });
    socket.on('data', (chunk) => {
      data = Buffer.concat([data, chunk]);
      if (bodySent) return;
      const text = data.toString('latin1');
      if (text.indexOf('HTTP/1.1 100') === 0 && text.indexOf('\r\n\r\n') >= 0) {
        bodySent = true;
        socket.write(body);
      }
    });
    socket.on('end', () => finish(null));
    socket.on('error', (error) => finish(error));
  });
}

function splitResponses(buffer) {
  const text = buffer.toString('latin1');
  const responses = [];
  let cursor = 0;
  while (cursor < text.length) {
    const headerEnd = text.indexOf('\r\n\r\n', cursor);
    if (headerEnd < 0) break;
    const head = text.slice(cursor, headerEnd);
    const statusParts = head.split('\r\n')[0].split(' ');
    const status = Number(statusParts[1]);
    const contentLengthMatch = head.match(/content-length:\s*(\d+)/i);
    const bodyLength = contentLengthMatch ? Number(contentLengthMatch[1]) : 0;
    const bodyStart = headerEnd + 4;
    responses.push({
      status: status,
      head: head,
      bodyText: text.slice(bodyStart, bodyStart + bodyLength),
      complete: bodyStart + bodyLength <= text.length,
    });
    if (!contentLengthMatch) {
      cursor = bodyStart;
      continue;
    }
    cursor = bodyStart + bodyLength;
  }
  return responses;
}

async function testExpectContinue() {
  const body = Buffer.from('hello-100-continue-body');
  const raw = await expectContinuePost(body);
  const responses = splitResponses(raw);
  const hasContinue = responses.some((item) => item.status === 100);
  let finalResponse = null;
  for (const item of responses) {
    if (item.status !== 100) finalResponse = item;
  }
  check('HTTP: Expect: 100-continue interim response relayed', hasContinue,
    'statuses=' + responses.map((item) => item.status).join(','));
  const json = finalResponse ? parseJsonBody(Buffer.from(finalResponse.bodyText, 'latin1')) : null;
  const expectedSha = crypto.createHash('sha256').update(body).digest('hex');
  check('HTTP: 100-continue POST body forwarded intact',
    json !== null && json.bodyLength === body.length && json.bodySha256 === expectedSha,
    JSON.stringify(json));
}

function sshEchoRoundtrip(payload) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: '127.0.0.1', port: PROXY_SSH_PORT });
    let received = Buffer.alloc(0);
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(new Error('timeout waiting for the SSH echo'));
    }, 20000);
    socket.on('connect', () => socket.write(payload));
    socket.on('data', (chunk) => {
      received = Buffer.concat([received, chunk]);
      if (received.length < payload.length) return;
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(received);
    });
    socket.on('error', (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(error);
    });
  });
}

async function testSshEcho() {
  const payload = crypto.randomBytes(64 * 1024);
  const echoed = await sshEchoRoundtrip(payload);
  check('SSH: 64KB echo roundtrip through the relay',
    echoed.length >= payload.length && echoed.slice(0, payload.length).equals(payload),
    'echoed=' + echoed.length + ' sent=' + payload.length);
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

function printLogTail() {
  if (proxyLines.length > 0) {
    console.log('');
    console.log('--- gh_proxy output (last 60 lines) ---');
    console.log(proxyLines.slice(-60).join('\n'));
  }
  if (mockLines.length > 0) {
    console.log('--- mock output (last 20 lines) ---');
    console.log(mockLines.slice(-20).join('\n'));
  }
}

async function main() {
  fs.mkdirSync(TMP_DIR, { recursive: true });
  fs.mkdirSync(STATE_DIR, { recursive: true });
  proxyLogStream = fs.createWriteStream(path.join(TMP_DIR, 'gh_proxy.log'), { flags: 'w' });

  if (!fs.existsSync(PROXY_EXE)) {
    console.error('[e2e] gh_proxy.exe was not found at ' + PROXY_EXE);
    console.error('[e2e] build the integrated binary first; the E2E test only runs after integration.');
    proxyLogStream.end();
    process.exit(1);
  }

  try {
    if (!generateMockCerts()) return;
    if (!setupUserCert()) return;

    startMock();
    const mockReady = await waitForPort(MOCK_HTTP_PORT, 10000) &&
      await waitForPort(MOCK_HTTPS_PORT, 10000) &&
      await waitForPort(MOCK_SSH_PORT, 10000);
    if (!check('mock upstream listeners ready', mockReady)) return;

    startProxy();
    const proxyReady = await waitForPort(PROXY_HTTP_PORT, 10000) &&
      await waitForPort(PROXY_HTTPS_PORT, 10000) &&
      await waitForPort(PROXY_SSH_PORT, 10000);
    if (!check('gh_proxy listeners ready on 18080/18443/18022', proxyReady,
      'see the gh_proxy output below')) return;

    await testHttpHostRewrite();
    await testBigDownload();
    await testHttpsHostRewrite();
    await testAssetRoutes();
    await testExpectContinue();
    await testSshEcho();
  } catch (error) {
    failures += 1;
    console.error('[e2e] unexpected error: ' + String(error && error.stack ? error.stack : error));
  } finally {
    log('shutting down');
    await stopProxy();
    await stopMock();
    cleanupUserCert();
    if (proxyLogStream) {
      proxyLogStream.end();
      proxyLogStream = null;
    }
    console.log('');
    console.log('[e2e] ' + checks + ' check(s), ' + failures + ' failure(s)');
    if (failures > 0) printLogTail();
    process.exit(failures === 0 ? 0 : 1);
  }
}

main().catch((error) => {
  console.error('[e2e] fatal: ' + String(error && error.stack ? error.stack : error));
  process.exit(1);
});
