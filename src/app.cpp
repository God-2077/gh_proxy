#include "app.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "cert_store.h"
#include "dns.h"
#include "hosts.h"
#include "net.h"
#include "proxy.h"
#include "tls.h"
#include "win_util.h"

namespace {

using gh::Config;
using gh::Log;
using gh::Stream;
using gh::kVersion;
using gh::SplitHostPort;
using gh::Trim;
using gh::IEquals;

std::mutex g_cleanupMu;
std::string g_cleanupHostsPath;
std::string g_cleanupRunStatePath;
std::atomic<bool> g_cleanupNeeded{false};

std::string HostsPath(const Config& cfg) {
  return cfg.hostsFile.empty() ? hosts::SystemHostsPath() : cfg.hostsFile;
}

// In transparent mode the 443 listener has no per-SNI routing, so mapping the
// optional asset domains would only break HTTPS. Keep them out of hosts.
std::vector<std::string> EnabledExtraHosts(const Config& cfg) {
  std::vector<std::string> hostnames;
  if (cfg.transparent) return hostnames;
  for (const gh::ExtraRoute& route : gh::ExtraRoutes(cfg)) {
    hostnames.push_back(route.domain);
  }
  return hostnames;
}

std::string HostsSummary(const Config& cfg) {
  std::string summary = "127.0.0.1 github.com";
  for (const std::string& host : EnabledExtraHosts(cfg)) {
    summary += ", " + host;
  }
  return summary;
}

std::string StateDir(const Config& cfg) {
  return cfg.stateDir.empty() ? win::DefaultStateDir() : cfg.stateDir;
}

std::string RunStatePath(const Config& cfg) {
  return win::JoinPath(StateDir(cfg), "run_state.txt");
}

void RestoreHostsNow() {
  std::lock_guard<std::mutex> lock(g_cleanupMu);
  if (!g_cleanupNeeded.exchange(false)) return;
  std::string err;
  if (!g_cleanupHostsPath.empty()) hosts::RemoveBlock(g_cleanupHostsPath, &err);
  if (!g_cleanupRunStatePath.empty()) win::DeleteFileIfExists(g_cleanupRunStatePath);
  win::FlushDnsCache();
}

BOOL WINAPI ConsoleCtrlHandler(DWORD type) {
  win::g_stop.store(true);
  if (type == CTRL_CLOSE_EVENT || type == CTRL_LOGOFF_EVENT || type == CTRL_SHUTDOWN_EVENT) {
    RestoreHostsNow();
  }
  return TRUE;
}

std::wstring CurrentExePathW() {
  wchar_t buffer[32768];
  DWORD len = GetModuleFileNameW(nullptr, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
  if (len == 0) return std::wstring();
  return std::wstring(buffer, len);
}

std::wstring QuoteArgW(const std::wstring& arg) {
  if (arg.find_first_of(L" \t\"") == std::wstring::npos) return arg;
  std::wstring out = L"\"";
  for (wchar_t c : arg) {
    if (c == L'"') out += L"\\\"";
    else out += c;
  }
  out += L"\"";
  return out;
}

std::wstring BuildElevatedParams(int argc, char** argv) {
  std::wstring params;
  for (int i = 1; i < argc; ++i) {
    if (!params.empty()) params += L' ';
    params += QuoteArgW(win::Widen(std::string(argv[i])));
  }
  if (!params.empty()) params += L' ';
  params += L"--elevated";
  return params;
}

bool NeedsAdmin(const Config& cfg) {
  const std::string& sub = cfg.subcommand;
  if (sub == "install" || sub == "uninstall") return true;
  // A custom --hosts-file is used by the test suite / advanced users and does
  // not grant the privilege to write the system hosts file (the OS enforces
  // that separately), so do not force UAC for it.
  if (sub == "install-hosts" || sub == "uninstall-hosts") return cfg.hostsFile.empty();
  if (sub == "install-cert" || sub == "uninstall-cert") return !gh::IEquals(cfg.certStore, "user");
  if (sub == "run") {
    if (!cfg.noHosts && cfg.hostsFile.empty()) return true;
    if (!cfg.transparent && cfg.certStore != "user") return true;
  }
  return false;
}

// Returns -1 when execution should continue, otherwise the process exit code.
int HandleElevation(const Config& cfg, int argc, char** argv) {
  if (!NeedsAdmin(cfg) || win::IsElevated()) return -1;
  if (cfg.elevated) {
    std::fprintf(stderr, "gh_proxy: 需要管理员权限，但当前进程未提权（UAC 可能被取消）。\n");
    return gh::kExitPermission;
  }
  if (cfg.noElevate) {
    std::fprintf(stderr, "gh_proxy: 需要管理员权限。请右键以管理员身份运行，或去掉 --no-elevate。\n");
    return gh::kExitPermission;
  }
  std::wstring exe = CurrentExePathW();
  if (exe.empty()) {
    std::fprintf(stderr, "gh_proxy: 无法取得自身路径，请手动以管理员身份运行。\n");
    return gh::kExitPermission;
  }
  DWORD errorCode = 0;
  if (!win::SelfElevate(win::Narrow(exe), BuildElevatedParams(argc, argv), &errorCode)) {
    if (errorCode == ERROR_CANCELLED) {
      std::fprintf(stderr, "gh_proxy: UAC 已取消，未做任何修改。\n");
    } else {
      std::fprintf(stderr, "gh_proxy: 自动提权失败: %s\n", win::LastErrorText(errorCode).c_str());
    }
    return gh::kExitPermission;
  }
  std::printf("已请求管理员权限，新的 gh_proxy 窗口即将打开；本窗口退出。\n");
  return gh::kExitOk;
}

bool Confirm(const Config& cfg, const std::string& prompt) {
  if (cfg.yes) return true;
  std::fputs(prompt.c_str(), stdout);
  std::fflush(stdout);
  char buffer[64];
  if (!std::fgets(buffer, static_cast<int>(sizeof(buffer)), stdin)) return false;
  std::string value = Trim(buffer);
  return IEquals(value, "y") || IEquals(value, "yes") || value == "是";
}

std::string FormatFileTime(const FILETIME& fileTime) {
  FILETIME localTime;
  FileTimeToLocalFileTime(&fileTime, &localTime);
  SYSTEMTIME st;
  FileTimeToSystemTime(&localTime, &st);
  char buffer[40];
  std::snprintf(buffer, sizeof(buffer), "%04d-%02d-%02d %02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour,
                st.wMinute);
  return buffer;
}

std::string CertSubject(PCCERT_CONTEXT ctx) {
  wchar_t name[512];
  DWORD len = CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, 512);
  if (len <= 1) return std::string("<unknown>");
  return win::Narrow(std::wstring(name, len - 1));
}

void PrintCertStatus(const Config& cfg) {
  cert::LeafCert leaf;
  std::string err;
  if (!cert::AcquireLeaf(cfg, &leaf, &err)) {
    std::printf("叶证书: [--] 未找到 (%s)\n", err.c_str());
  } else {
    std::printf("叶证书: [OK] %s, 到期 %s\n", CertSubject(leaf.ctx).c_str(),
                FormatFileTime(leaf.ctx->pCertInfo->NotAfter).c_str());
    cert::FreeLeaf(&leaf);
  }
  bool trusted = false;
  std::string trustErr;
  if (cert::CaTrusted(cfg, &trusted, &trustErr)) {
    std::printf("根 CA:  %s\n", trusted ? "[OK] 已受信任" : "[--] 未受信任");
  } else {
    std::printf("根 CA:  [--] 无法查询 (%s)\n", trustErr.c_str());
  }
  std::string caThumb, leafThumb, notAfter, pem, cer, stateErr, dnsNames;
  if (cert::ReadState(cfg, &caThumb, &leafThumb, &notAfter, &pem, &cer, &stateErr, &dnsNames)) {
    if (!dnsNames.empty()) std::printf("叶证书 SAN: %s\n", dnsNames.c_str());
    std::printf("CA 文件: %s\n", cer.c_str());
    std::printf("CA PEM:  %s\n", pem.c_str());
  }
}

void PrintTrustHints(const Config& cfg) {
  std::string caThumb, leafThumb, notAfter, pem, cer, err;
  if (!cert::ReadState(cfg, &caThumb, &leafThumb, &notAfter, &pem, &cer, &err)) return;
  std::printf("\n信任配置提示（按需使用）:\n");
  std::printf("  Git (Schannel 后端): 无需额外证书配置\n");
  std::printf("    若报 CRYPT_E_NO_REVOCATION_CHECK: git config --global http.schannelCheckRevoke false\n");
  std::printf("  Git (OpenSSL 后端):  git config --global http.sslBackend schannel\n");
  std::printf("                       或 git config --global http.sslCAInfo \"%s\"\n", pem.c_str());
  std::printf("  curl (Schannel): 加 --ssl-no-revoke（本地 CA 没有 CRL/OCSP）\n");
  std::printf("  Firefox: 导入 %s\n", cer.c_str());
  std::printf("  Node.js: --use-system-ca 或 NODE_EXTRA_CA_CERTS=\"%s\"\n", pem.c_str());
  std::printf("  Python:  SSL_CERT_FILE=\"%s\"\n", pem.c_str());
}

void PrintCaPlan(const Config& cfg) {
  const std::string scope = cfg.certStore == "user" ? "CurrentUser" : "LocalMachine";
  std::printf("准备安装本地证书（用于 443 端口的 TLS 解密）:\n");
  std::printf("  * 在 %s 存储中创建 CN=github.com 叶证书（含 GitHub 资产域名 SAN）\n",
              scope.c_str());
  std::printf("  * 在 %s 的 Root 存储中安装本地根 CA\n", scope.c_str());
  std::printf("  * 可用 gh_proxy.exe uninstall 完整移除\n");
  std::printf("注意: 本地 CA 可解密本机 github.com 的 HTTPS 流量，请勿在共享机器使用。\n\n");
}

void PrintBanner(const Config& cfg, bool mitm) {
  std::printf("\n=== gh_proxy %s (%s) ===\n", kVersion, mitm ? "MITM" : "transparent");
  std::printf("监听  %s:%u -> %s:%u (Host: %s)\n", cfg.bindAddr.c_str(), cfg.httpPort, cfg.mirrorHost.c_str(),
              cfg.mirrorHttpPort, cfg.hostHeader.c_str());
  if (mitm) {
    std::printf("监听  %s:%u -> %s:%u (TLS MITM, SNI: %s)\n", cfg.bindAddr.c_str(), cfg.httpsPort,
                cfg.mirrorHost.c_str(), cfg.mirrorHttpsPort, cfg.sni.c_str());
  } else {
    std::printf("监听  %s:%u -> %s:%u (TCP 透传)\n", cfg.bindAddr.c_str(), cfg.httpsPort,
                cfg.mirrorHost.c_str(), cfg.mirrorHttpsPort);
  }
  for (const gh::ExtraRoute& route : gh::ExtraRoutes(cfg)) {
    if (cfg.transparent) {
      std::printf("路由  %s -> %s (transparent 模式不支持，仅显示配置)\n",
                  route.domain.c_str(), route.mirror.c_str());
    } else {
      std::printf("路由  %s -> %s (Host/SNI: %s)\n", route.domain.c_str(),
                  route.mirror.c_str(), route.mirror.c_str());
    }
  }
  std::printf("监听  %s:%u -> %s (TCP 中继)\n", cfg.bindAddr.c_str(), cfg.sshPort, cfg.sshUpstream.c_str());
  std::printf("按 Ctrl+C 停止%s\n\n", (!cfg.noHosts && !cfg.keepHosts) ? "并恢复 hosts" : "");
  std::fflush(stdout);
}

struct RunStateInfo {
  bool exists = false;
  bool addedHosts = false;
};

RunStateInfo ReadRunState(const std::string& path) {
  RunStateInfo info;
  std::string data;
  std::string err;
  if (!win::ReadFileBytes(path, &data, &err)) return info;
  info.exists = true;
  size_t pos = 0;
  while (pos < data.size()) {
    size_t nl = data.find('\n', pos);
    std::string line = data.substr(pos, (nl == std::string::npos ? data.size() : nl) - pos);
    pos = (nl == std::string::npos) ? data.size() : nl + 1;
    line = Trim(line);
    if (line.rfind("ADDED_HOSTS=", 0) == 0) info.addedHosts = line.substr(12) == "1";
  }
  return info;
}

bool WriteRunState(const std::string& path, bool addedHosts) {
  char buffer[256];
  std::snprintf(buffer, sizeof(buffer), "ADDED_HOSTS=%d\nPID=%lu\nSTARTED=%s\n", addedHosts ? 1 : 0,
                static_cast<unsigned long>(GetCurrentProcessId()), win::Timestamp().c_str());
  std::string err;
  return win::WriteFileAtomic(path, buffer, &err);
}

bool IsIpLiteral(const std::string& host) {
  IN_ADDR v4;
  IN6_ADDR v6;
  return InetPtonA(AF_INET, host.c_str(), &v4) == 1 || InetPtonA(AF_INET6, host.c_str(), &v6) == 1;
}

std::string ReadLineFromStream(Stream& stream, std::string* err) {
  std::string line;
  char ch = 0;
  while (line.size() < 512) {
    int n = stream.Read(&ch, 1, err);
    if (n <= 0) break;
    if (ch == '\n') break;
    if (ch != '\r') line.push_back(ch);
  }
  return line;
}

int CmdInstall(const Config& cfgIn) {
  Config cfg = cfgIn;
  std::string err;
  win::EnsureDir(StateDir(cfg), &err);
  gh::Log log(cfg.verbose, cfg.logFile);
  std::printf("gh_proxy %s 安装\n", kVersion);
  if (!cfg.transparent && !cfg.yes) {
    PrintCaPlan(cfg);
    if (!Confirm(cfg, "继续? [y/N] ")) {
      log.Error("用户取消");
      return gh::kExitPermission;
    }
  } else if (cfg.transparent) {
    std::printf("transparent 模式: 只写入 hosts，不安装证书。\n");
  }
  if (!cfg.transparent) {
    if (!cert::EnsureInstalled(cfg, win::ExeDir(), log, &err)) {
      log.Error("证书安装失败: " + err);
      return gh::kExitCert;
    }
    bool trusted = false;
    if (cert::CaTrusted(cfg, &trusted, &err) && !trusted) {
      log.Warn("根 CA 未受信任，请检查 Root 存储或重新运行 install --yes");
    }
  }
  const std::string hostsPath = HostsPath(cfg);
  if (!hosts::AddBlock(hostsPath, &err, EnabledExtraHosts(cfg))) {
    log.Error("hosts 写入失败: " + err);
    return gh::kExitHosts;
  }
  win::FlushDnsCache();
  std::printf("hosts: [OK] %s (%s)\n", HostsSummary(cfg).c_str(), hostsPath.c_str());
  PrintCertStatus(cfg);
  PrintTrustHints(cfg);
  std::printf("\n安装完成。运行 gh_proxy.exe run 启动代理（需要管理员权限）。\n");
  return gh::kExitOk;
}

int CmdUninstall(const Config& cfgIn) {
  Config cfg = cfgIn;
  gh::Log log(cfg.verbose, cfg.logFile);
  if (win::IsInstanceRunning()) {
    log.Error("gh_proxy 正在运行，请先按 Ctrl+C 停止代理再卸载");
    return gh::kExitError;
  }
  if (!cfg.yes && !Confirm(cfg, "将移除 hosts 受管块与本地证书，继续? [y/N] ")) {
    return gh::kExitPermission;
  }
  std::string err;
  const std::string hostsPath = HostsPath(cfg);
  if (!hosts::RemoveBlock(hostsPath, &err)) {
    log.Warn("hosts 恢复失败: " + err);
  } else {
    log.Info("hosts 受管块已移除");
  }
  win::DeleteFileIfExists(RunStatePath(cfg));
  win::FlushDnsCache();
  if (!cert::Uninstall(cfg, win::ExeDir(), log, &err)) {
    log.Error("证书卸载失败: " + err);
    return gh::kExitCert;
  }
  log.Info("卸载完成，github.com 已恢复直连");
  return gh::kExitOk;
}

int CmdInstallHosts(const Config& cfgIn) {
  Config cfg = cfgIn;
  std::string err;
  Log log(cfg.verbose, cfg.logFile);
  const std::string hostsPath = HostsPath(cfg);
  bool present = false;
  if (!hosts::ContainsBlock(hostsPath, &present, &err)) {
    log.Error("读取 hosts 失败: " + err);
    return gh::kExitHosts;
  }
  if (present) {
    if (!hosts::AddBlock(hostsPath, &err, EnabledExtraHosts(cfg))) {
      log.Error("更新 hosts 受管块失败: " + err);
      return gh::kExitHosts;
    }
    win::FlushDnsCache();
    log.Info("hosts 受管块已存在并已更新为最新配置 (" + hostsPath + ")");
    return gh::kExitOk;
  }
  if (!cfg.yes &&
      !Confirm(cfg, "将向 hosts 写入 \"" + HostsSummary(cfg) +
                        "\"（只改 hosts，不安装证书）。继续? [y/N] ")) {
    log.Error("用户取消");
    return gh::kExitPermission;
  }
  bool other = false;
  std::string detail;
  if (hosts::FindOtherGithubMapping(hostsPath, &other, &detail, &err) && other) {
    log.Warn("hosts 中另有 github.com 映射（可能优先生效）: " + detail);
  }
  if (!hosts::AddBlock(hostsPath, &err, EnabledExtraHosts(cfg))) {
    log.Error("写入 hosts 失败: " + err);
    return gh::kExitHosts;
  }
  win::FlushDnsCache();
  log.Info("hosts 已写入: " + HostsSummary(cfg) + " (" + hostsPath + ")");
  log.Info("注意：本次未安装本地证书；443 的 MITM 需要再运行 install-cert");
  return gh::kExitOk;
}

int CmdInstallCert(const Config& cfgIn) {
  Config cfg = cfgIn;
  std::string err;
  Log log(cfg.verbose, cfg.logFile);
  if (gh::IEquals(cfg.certStore, "user")) {
    log.Error("install-cert 目前只支持 --cert-store machine；user 作用域请运行 scripts/make-certs.ps1 -Scope User -SkipTrust");
    return gh::kExitUsage;
  }
  PrintCaPlan(cfg);
  if (!cfg.yes && !Confirm(cfg, "继续安装本地根 CA 与 CN=github.com 叶证书? [y/N] ")) {
    log.Error("用户取消");
    return gh::kExitPermission;
  }
  if (!cert::EnsureInstalled(cfg, win::ExeDir(), log, &err)) {
    log.Error("证书安装失败: " + err);
    return gh::kExitCert;
  }
  bool trusted = false;
  std::string trustErr;
  if (cert::CaTrusted(cfg, &trusted, &trustErr) && !trusted) {
    log.Warn("根 CA 未受信任，请检查 Root 存储或重新运行 install-cert --yes");
  }
  std::printf("\n证书安装结果:\n");
  PrintCertStatus(cfg);
  PrintTrustHints(cfg);
  log.Info("本地证书安装完成（本次未修改 hosts）");
  return gh::kExitOk;
}

int CmdUninstallHosts(const Config& cfgIn) {
  Config cfg = cfgIn;
  Log log(cfg.verbose, cfg.logFile);
  if (win::IsInstanceRunning()) {
    log.Error("gh_proxy 正在运行，请先按 Ctrl+C 停止代理再操作");
    return gh::kExitError;
  }
  if (!cfg.yes && !Confirm(cfg, "将移除 hosts 受管块（不删除证书）。继续? [y/N] ")) {
    return gh::kExitPermission;
  }
  std::string err;
  const std::string hostsPath = HostsPath(cfg);
  if (!hosts::RemoveBlock(hostsPath, &err)) {
    log.Error("hosts 恢复失败: " + err);
    return gh::kExitHosts;
  }
  win::DeleteFileIfExists(RunStatePath(cfg));
  win::FlushDnsCache();
  log.Info("hosts 受管块已移除（本地证书未改动）");
  return gh::kExitOk;
}

int CmdUninstallCert(const Config& cfgIn) {
  Config cfg = cfgIn;
  Log log(cfg.verbose, cfg.logFile);
  if (win::IsInstanceRunning()) {
    log.Error("gh_proxy 正在运行，请先按 Ctrl+C 停止代理再操作");
    return gh::kExitError;
  }
  if (!cfg.yes && !Confirm(cfg, "将删除本地根 CA 与 CN=github.com 叶证书（不改动 hosts）。继续? [y/N] ")) {
    return gh::kExitPermission;
  }
  std::string err;
  if (!cert::Uninstall(cfg, win::ExeDir(), log, &err)) {
    log.Error("证书卸载失败: " + err);
    return gh::kExitCert;
  }
  log.Info("本地证书已卸载（hosts 未改动）");
  return gh::kExitOk;
}

int CmdStatus(const Config& cfg) {
  std::printf("=== gh_proxy %s 状态 ===\n", kVersion);
  const std::string hostsPath = HostsPath(cfg);
  bool present = false;
  std::string err;
  if (hosts::ContainsBlock(hostsPath, &present, &err)) {
    std::printf("hosts: %s (%s)\n", present ? "[OK] 受管块存在" : "[--] 无受管块", hostsPath.c_str());
  } else {
    std::printf("hosts: [FAIL] %s\n", err.c_str());
  }
  PrintCertStatus(cfg);
  const uint16_t ports[3] = {cfg.sshPort, cfg.httpPort, cfg.httpsPort};
  const char* labels[3] = {"SSH", "HTTP", "HTTPS"};
  for (int i = 0; i < 3; ++i) {
    std::string bindErr;
    SOCKET sock = net::ListenOn(cfg.bindAddr, ports[i], &bindErr);
    if (sock == INVALID_SOCKET) {
      std::printf("端口 %u (%s): [使用中/不可用] %s\n", ports[i], labels[i], bindErr.c_str());
    } else {
      closesocket(sock);
      std::printf("端口 %u (%s): [空闲]\n", ports[i], labels[i]);
    }
  }
  std::printf("上游: %s (HTTP %u / HTTPS %u), SSH -> %s\n", cfg.mirrorHost.c_str(), cfg.mirrorHttpPort,
              cfg.mirrorHttpsPort, cfg.sshUpstream.c_str());
  for (const gh::ExtraRoute& route : gh::ExtraRoutes(cfg)) {
    std::printf("资产路由: %s -> %s%s\n", route.domain.c_str(), route.mirror.c_str(),
                cfg.transparent ? " (transparent 模式不支持)" : "");
  }
  return gh::kExitOk;
}

bool CheckMirrorHttps(const Config& cfg) {
  std::string err;
  SOCKET sock = net::Dial(cfg.mirrorHost, cfg.mirrorHttpsPort, cfg.connectTimeoutSec, 20, &err);
  if (sock == INVALID_SOCKET) {
    std::printf("  [FAIL] 连接 %s:%u 失败: %s\n", cfg.mirrorHost.c_str(), cfg.mirrorHttpsPort, err.c_str());
    return false;
  }
  tls::ClientStream stream(sock, cfg.sni, cfg.insecureUpstream, 20);
  if (!stream.Handshake(15, &err)) {
    std::printf("  [FAIL] TLS 握手失败: %s\n", err.c_str());
    return false;
  }
  std::printf("  [OK] TLS 握手成功%s\n", cfg.insecureUpstream ? "（跳过校验）" : "（证书校验通过）");
  const std::string request = "GET /torvalds/linux.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: " +
                              cfg.hostHeader + "\r\nUser-Agent: gh_proxy-check\r\nAccept: */*\r\nConnection: close\r\n\r\n";
  if (!stream.WriteAll(request.data(), static_cast<int>(request.size()), &err)) {
    std::printf("  [FAIL] 发送请求失败: %s\n", err.c_str());
    return false;
  }
  std::string status = ReadLineFromStream(stream, &err);
  if (status.empty()) {
    std::printf("  [FAIL] 未收到响应: %s\n", err.c_str());
    return false;
  }
  std::printf("  [OK] 响应: %s\n", status.c_str());
  return true;
}

bool CheckMirrorHttp(const Config& cfg) {
  std::string err;
  SOCKET sock = net::Dial(cfg.mirrorHost, cfg.mirrorHttpPort, cfg.connectTimeoutSec, 20, &err);
  if (sock == INVALID_SOCKET) {
    std::printf("  [FAIL] 连接 %s:%u 失败: %s\n", cfg.mirrorHost.c_str(), cfg.mirrorHttpPort, err.c_str());
    return false;
  }
  net::PlainStream stream(sock, 20);
  const std::string request = "GET /torvalds/linux.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: " +
                              cfg.hostHeader + "\r\nUser-Agent: gh_proxy-check\r\nAccept: */*\r\nConnection: close\r\n\r\n";
  if (!stream.WriteAll(request.data(), static_cast<int>(request.size()), &err)) {
    std::printf("  [FAIL] 发送请求失败: %s\n", err.c_str());
    return false;
  }
  std::string status = ReadLineFromStream(stream, &err);
  if (status.empty()) {
    std::printf("  [FAIL] 未收到响应: %s\n", err.c_str());
    return false;
  }
  std::printf("  [OK] 响应: %s\n", status.c_str());
  return true;
}

bool CheckSsh(const Config& cfg) {
  std::string host;
  uint16_t port = 22;
  if (!SplitHostPort(cfg.sshUpstream, &host, &port)) {
    std::printf("  [FAIL] --ssh-upstream 格式错误: %s\n", cfg.sshUpstream.c_str());
    return false;
  }
  std::vector<std::string> candidates;
  std::string err;
  if (!cfg.sshIp.empty()) {
    candidates.push_back(cfg.sshIp);
  } else if (IsIpLiteral(host)) {
    candidates.push_back(host);
  } else {
    candidates = dns::ResolveBypassHosts(host, &err);
    if (candidates.empty()) {
      std::printf("  [FAIL] 绕过 hosts 解析 %s 失败: %s\n", host.c_str(), err.c_str());
      return false;
    }
  }
  for (const std::string& ip : candidates) {
    SOCKET sock = net::Dial(ip, port, cfg.connectTimeoutSec, 10, &err);
    if (sock == INVALID_SOCKET) continue;
    net::PlainStream stream(sock, 10);
    std::string banner = ReadLineFromStream(stream, &err);
    if (!banner.empty()) {
      std::printf("  [OK] %s:%u 可达，banner: %s\n", ip.c_str(), port, banner.c_str());
      return true;
    }
  }
  std::printf("  [FAIL] 无法连接 %s:%u（可用 --ssh-ip 手动指定）\n", host.c_str(), port);
  return false;
}

int CmdCheck(const Config& cfg) {
  std::printf("=== gh_proxy %s 诊断 ===\n", kVersion);
  bool ok = true;
  std::printf("[1/4] 镜像 HTTPS (SNI=%s, Host=%s)\n", cfg.sni.c_str(), cfg.hostHeader.c_str());
  if (!CheckMirrorHttps(cfg)) ok = false;
  std::printf("[2/4] 镜像 HTTP (Host=%s)\n", cfg.hostHeader.c_str());
  if (!CheckMirrorHttp(cfg)) ok = false;
  std::printf("[3/4] SSH 转发目标\n");
  if (!CheckSsh(cfg)) ok = false;
  std::printf("[4/4] 本地证书\n");
  PrintCertStatus(cfg);
  std::printf("\n结果: %s\n", ok ? "网络链路正常" : "存在失败项，请根据上面的提示排查");
  return ok ? gh::kExitOk : gh::kExitError;
}

int CmdRun(const Config& cfgIn) {
  Config cfg = cfgIn;
  std::string err;
  gh::Log log(cfg.verbose, cfg.logFile);
  if (!win::AcquireSingleton(&err)) {
    log.Error(err);
    return gh::kExitAlreadyRunning;
  }
  if (!win::EnsureDir(StateDir(cfg), &err)) {
    log.Error("无法创建状态目录: " + err);
    win::ReleaseSingleton();
    return gh::kExitError;
  }

  const std::string runState = RunStatePath(cfg);
  RunStateInfo stale = ReadRunState(runState);
  if (stale.exists) {
    log.Warn("检测到上次异常退出残留，正在清理 hosts");
    if (stale.addedHosts && !cfg.noHosts) {
      std::string cleanupErr;
      if (!hosts::RemoveBlock(HostsPath(cfg), &cleanupErr)) log.Warn("清理残留 hosts 失败: " + cleanupErr);
    }
    win::DeleteFileIfExists(runState);
    win::FlushDnsCache();
  }

  const bool needMitm = !cfg.transparent;
  cert::LeafCert leaf;
  if (needMitm) {
    bool haveLeaf = false;
    {
      cert::LeafCert probe;
      std::string probeErr;
      haveLeaf = cert::AcquireLeaf(cfg, &probe, &probeErr);
      if (haveLeaf) cert::FreeLeaf(&probe);
    }
    if (!haveLeaf && cfg.certStore == "machine" && !cfg.yes) {
      PrintCaPlan(cfg);
      if (!Confirm(cfg, "继续安装本地根 CA? [y/N] ")) {
        log.Error("用户取消");
        win::ReleaseSingleton();
        return gh::kExitPermission;
      }
    }
    if (!cert::EnsureInstalled(cfg, win::ExeDir(), log, &err)) {
      log.Error("证书准备失败: " + err);
      win::ReleaseSingleton();
      return gh::kExitCert;
    }
    if (!cert::AcquireLeaf(cfg, &leaf, &err)) {
      log.Error("读取叶证书失败: " + err);
      win::ReleaseSingleton();
      return gh::kExitCert;
    }
    bool trusted = false;
    std::string trustErr;
    if (cert::CaTrusted(cfg, &trusted, &trustErr) && !trusted) {
      log.Warn("本地根 CA 未被信任，浏览器/git 可能报证书错误；请运行 install 重装");
    }
  }

  const std::string hostsPath = HostsPath(cfg);
  bool addedByUs = false;
  if (!cfg.noHosts) {
    bool present = false;
    if (!hosts::ContainsBlock(hostsPath, &present, &err)) {
      log.Error("读取 hosts 失败: " + err);
      if (needMitm) cert::FreeLeaf(&leaf);
      win::ReleaseSingleton();
      return gh::kExitHosts;
    }
    bool other = false;
    std::string detail;
    if (hosts::FindOtherGithubMapping(hostsPath, &other, &detail, &err) && other) {
      log.Warn("hosts 中另有 github.com 映射（可能优先生效）: " + detail);
    }
    if (!present) {
      if (!hosts::AddBlock(hostsPath, &err, EnabledExtraHosts(cfg))) {
        log.Error("写入 hosts 失败: " + err);
        if (needMitm) cert::FreeLeaf(&leaf);
        win::ReleaseSingleton();
        return gh::kExitHosts;
      }
      addedByUs = true;
      win::FlushDnsCache();
      log.Info("hosts 已添加: " + HostsSummary(cfg));
    } else {
      if (!hosts::AddBlock(hostsPath, &err, EnabledExtraHosts(cfg))) {
        log.Error("更新 hosts 失败: " + err);
        if (needMitm) cert::FreeLeaf(&leaf);
        win::ReleaseSingleton();
        return gh::kExitHosts;
      }
      log.Info("hosts 受管块已存在，退出时保留");
    }
  }

  WriteRunState(runState, addedByUs);
  {
    std::lock_guard<std::mutex> lock(g_cleanupMu);
    g_cleanupHostsPath = hostsPath;
    g_cleanupRunStatePath = runState;
    g_cleanupNeeded.store(addedByUs && !cfg.keepHosts);
  }

  proxy::Server server(cfg, log, needMitm ? leaf.ctx : nullptr);
  if (!server.Start(&err)) {
    log.Error("启动监听失败: " + err);
    if (addedByUs && !cfg.keepHosts) {
      std::string cleanupErr;
      if (hosts::RemoveBlock(hostsPath, &cleanupErr)) win::FlushDnsCache();
    }
    win::DeleteFileIfExists(runState);
    {
      std::lock_guard<std::mutex> lock(g_cleanupMu);
      g_cleanupNeeded.store(false);
    }
    if (needMitm) cert::FreeLeaf(&leaf);
    win::ReleaseSingleton();
    return gh::kExitBind;
  }

  PrintBanner(cfg, needMitm);
  server.Wait();
  server.Stop();

  if (addedByUs && !cfg.keepHosts) {
    std::string cleanupErr;
    if (hosts::RemoveBlock(hostsPath, &cleanupErr)) {
      log.Info("hosts 已恢复");
    } else {
      log.Warn("hosts 恢复失败: " + cleanupErr);
    }
    win::FlushDnsCache();
  }
  win::DeleteFileIfExists(runState);
  {
    std::lock_guard<std::mutex> lock(g_cleanupMu);
    g_cleanupNeeded.store(false);
  }
  if (needMitm) cert::FreeLeaf(&leaf);
  win::ReleaseSingleton();
  log.Info("gh_proxy 已退出");
  return gh::kExitOk;
}

}  // namespace

namespace app {

int Run(const Config& cfg, int argc, char** argv) {
  SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

  const int elevation = HandleElevation(cfg, argc, argv);
  if (elevation >= 0) return elevation;

  if (cfg.subcommand == "install") return CmdInstall(cfg);
  if (cfg.subcommand == "uninstall") return CmdUninstall(cfg);
  if (cfg.subcommand == "install-hosts") return CmdInstallHosts(cfg);
  if (cfg.subcommand == "install-cert") return CmdInstallCert(cfg);
  if (cfg.subcommand == "uninstall-hosts") return CmdUninstallHosts(cfg);
  if (cfg.subcommand == "uninstall-cert") return CmdUninstallCert(cfg);
  if (cfg.subcommand == "status") return CmdStatus(cfg);
  if (cfg.subcommand == "check") return CmdCheck(cfg);
  return CmdRun(cfg);
}

}  // namespace app
