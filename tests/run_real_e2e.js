'use strict';
// 真实镜像 E2E：用户作用域测试证书 + 高端口，不修改系统 hosts/根证书。
const { spawn, spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const https = require('https');
const http = require('http');
const net = require('net');

const ROOT = path.resolve(__dirname, '..');
const TMP = path.join(__dirname, 'tmp', 'real');
const EXE = path.join(ROOT, 'gh_proxy.exe');
const CERT_SCRIPT = path.join(ROOT, 'scripts', 'make-certs.ps1');
const CERT_DIR = path.join(TMP, 'certs');
const STATE_DIR = path.join(TMP, 'state');
const CA_PEM = path.join(CERT_DIR, 'gh_proxy_ca.pem');

const MIRROR = 'gh.example.com';
const HTTPS_PORT = 18444;
const HTTP_PORT = 18081;

let proxy = null;
let proxyLog = '';
let failures = 0;

function record(name, ok, detail) {
  if (!ok) failures++;
  console.log('[' + (ok ? 'PASS' : 'FAIL') + '] ' + name + (detail ? ' - ' + detail : ''));
}

function runPS(args, timeout = 120000) {
  return spawnSync('powershell.exe',
    ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', CERT_SCRIPT, ...args],
    { encoding: 'utf8', timeout });
}

function sleep(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }

function waitPort(port, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve) => {
    const attempt = () => {
      const sock = net.connect({ host: '127.0.0.1', port });
      sock.once('connect', () => { sock.destroy(); resolve(true); });
      sock.once('error', () => {
        sock.destroy();
        if (Date.now() > deadline) resolve(false);
        else setTimeout(attempt, 200);
      });
    };
    attempt();
  });
}

function request(secure, options) {
  const mod = secure ? https : http;
  return new Promise((resolve, reject) => {
    const req = mod.request(options, (res) => {
      let body = '';
      res.on('data', (chunk) => { if (body.length < 8192) body += chunk.toString('latin1'); });
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body,
        cert: secure && res.socket ? res.socket.getPeerCertificate() : null,
      }));
    });
    req.on('error', reject);
    req.setTimeout(45000, () => req.destroy(new Error('timeout')));
    req.end();
  });
}

function httpsViaProxy(p) {
  return request(true, {
    host: '127.0.0.1', port: HTTPS_PORT, method: 'GET', path: p,
    servername: 'github.com',
    ca: fs.readFileSync(CA_PEM),
    headers: { Host: 'github.com', 'User-Agent': 'gh_proxy-real-e2e', Accept: '*/*' },
  });
}

function httpViaProxy(p) {
  return request(false, {
    host: '127.0.0.1', port: HTTP_PORT, method: 'GET', path: p,
    headers: { Host: 'github.com', 'User-Agent': 'gh_proxy-real-e2e', Accept: '*/*' },
  });
}

function controlDirectMirror() {
  return new Promise((resolve, reject) => {
    const req = https.request({
      host: MIRROR, port: 443, method: 'GET',
      path: '/torvalds/linux.git/info/refs?service=git-upload-pack',
      servername: MIRROR, rejectUnauthorized: false,
      headers: { Host: 'github.com', 'User-Agent': 'gh_proxy-real-e2e' },
    }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
    req.on('error', reject);
    req.setTimeout(20000, () => req.destroy(new Error('timeout')));
    req.end();
  });
}

async function main() {
  if (!fs.existsSync(EXE)) {
    console.error('缺少 gh_proxy.exe，请先运行 build.bat');
    process.exit(2);
  }
  if (!fs.existsSync(CERT_SCRIPT)) {
    console.error('缺少 scripts/make-certs.ps1');
    process.exit(2);
  }
  fs.mkdirSync(TMP, { recursive: true });
  fs.mkdirSync(CERT_DIR, { recursive: true });

  console.log('== 准备用户作用域测试证书 ==');
  const install = runPS(['-Mode', 'Install', '-Scope', 'User', '-SkipTrust', '-StateDir', CERT_DIR, '-Force']);
  if (install.status !== 0 || !fs.existsSync(CA_PEM)) {
    console.error('测试证书生成失败:');
    console.error((install.stdout || '') + (install.stderr || ''));
    process.exit(2);
  }

  const proxyOut = path.join(TMP, 'proxy.log');
  proxy = spawn(EXE, [
    'run', '--no-elevate', '--no-hosts', '--yes',
    '--cert-store', 'user', '--state-dir', STATE_DIR,
    '--http-port', String(HTTP_PORT), '--https-port', String(HTTPS_PORT), '--ssh-port', '18023',
    '--mirror-host', MIRROR, '--sni', MIRROR, '--host-header', MIRROR,
    '--verbose', '--log-file', proxyOut,
  ], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
  proxy.stdout.on('data', (d) => { proxyLog += d.toString(); });
  proxy.stderr.on('data', (d) => { proxyLog += d.toString(); });

  try {
    const ready = (await waitPort(HTTPS_PORT, 15000)) && (await waitPort(HTTP_PORT, 15000));
    record('代理启动并监听高端口', ready);
    if (!ready) throw new Error('proxy did not start');

    console.log('== HTTPS MITM -> 真实镜像 ==');
    const httpsRes = await httpsViaProxy('/torvalds/linux.git/info/refs?service=git-upload-pack');
    record('经代理 HTTPS 返回 200', httpsRes.status === 200, 'status=' + httpsRes.status);
    record('响应为 git 智能协议 pkt-line', /^[0-9a-f]{4}# service=git-upload-pack/.test(httpsRes.body),
      JSON.stringify(httpsRes.body.slice(0, 80)));
    const issuer = httpsRes.cert && httpsRes.cert.issuer
      ? String(httpsRes.cert.issuer.CN || httpsRes.cert.issuer.O || '') : '';
    record('客户端看到本地 CA 签发的叶证书', /gh_proxy Local Root CA/.test(issuer), 'issuer=' + issuer);

    console.log('== HTTP :80 Host 改写 ==');
    const httpRes = await httpViaProxy('/torvalds/linux.git/info/refs?service=git-upload-pack');
    const location = String(httpRes.headers.location || '');
    record('经代理 HTTP 返回 301', httpRes.status === 301, 'status=' + httpRes.status);
    record('301 指向镜像域名（证明 Host 已被改写）', location.startsWith('https://' + MIRROR + '/'),
      'location=' + location);

    console.log('== 对照：直连镜像但 Host=github.com ==');
    try {
      const directStatus = await controlDirectMirror();
      record('对照组返回 418（证明必须改写 Host）', directStatus === 418, 'status=' + directStatus);
    } catch (e) {
      record('对照组请求（网络问题，非致命）', true, 'skipped: ' + e.message);
    }
  } finally {
    if (proxy) {
      spawnSync('taskkill', ['/F', '/T', '/PID', String(proxy.pid)], { stdio: 'ignore' });
      await sleep(500);
    }
    runPS(['-Mode', 'Uninstall', '-Scope', 'User', '-SkipTrust', '-StateDir', CERT_DIR]);
  }

  if (failures > 0) {
    console.error('\n代理输出:\n' + proxyLog.split('\n').slice(-40).join('\n'));
    console.error('\n失败 ' + failures + ' 项');
    process.exit(1);
  }
  console.log('\n全部真实镜像 E2E 通过');
}

main().catch((e) => {
  console.error('E2E 异常:', e && e.stack ? e.stack : e);
  process.exit(1);
});
