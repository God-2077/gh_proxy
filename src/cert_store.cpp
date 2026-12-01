#include "cert_store.h"

#include "win_util.h"

#include <map>

namespace cert {
namespace {

const wchar_t* kLeafSubjectW = L"github.com";
const char* kStateFileName = "cert_state.txt";
const char* kExpectedLeafDnsNames =
    "github.com,www.github.com,github.githubassets.com,avatars.githubusercontent.com,"
    "camo.githubusercontent.com";

DWORD StoreLocationFlag(const Config& cfg) {
  return gh::IEquals(cfg.certStore, "user") ? CERT_SYSTEM_STORE_CURRENT_USER
                                           : CERT_SYSTEM_STORE_LOCAL_MACHINE;
}

std::string ScopeName(const Config& cfg) {
  return gh::IEquals(cfg.certStore, "user") ? "CurrentUser" : "LocalMachine";
}

std::string ResolveStateDir(const Config& cfg) {
  return cfg.stateDir.empty() ? win::DefaultStateDir() : cfg.stateDir;
}

std::string StateFilePath(const Config& cfg) {
  return win::JoinPath(ResolveStateDir(cfg), kStateFileName);
}

HCERTSTORE OpenMyStore(const Config& cfg) {
  const DWORD flags = StoreLocationFlag(cfg) | CERT_STORE_READONLY_FLAG;
  return CertOpenStore(reinterpret_cast<LPCSTR>(CERT_STORE_PROV_SYSTEM_W), 0, 0, flags,
                       static_cast<const void*>(L"MY"));
}

HCERTSTORE OpenRootStore(const Config& cfg) {
  const DWORD flags = StoreLocationFlag(cfg) | CERT_STORE_READONLY_FLAG;
  return CertOpenStore(reinterpret_cast<LPCSTR>(CERT_STORE_PROV_SYSTEM_W), 0, 0, flags,
                       static_cast<const void*>(L"ROOT"));
}

FILETIME FileTimeAddDays(const FILETIME& base, int days) {
  ULARGE_INTEGER value;
  value.LowPart = base.dwLowDateTime;
  value.HighPart = base.dwHighDateTime;
  value.QuadPart += static_cast<ULONGLONG>(days) * 24ULL * 60ULL * 60ULL * 10000000ULL;
  FILETIME result;
  result.dwLowDateTime = value.LowPart;
  result.dwHighDateTime = value.HighPart;
  return result;
}

// True when the certificate's NotAfter is at least |days| days in the future.
bool ExpiresAfterDays(PCCERT_CONTEXT ctx, int days) {
  if (ctx == nullptr || ctx->pCertInfo == nullptr) return false;
  FILETIME now;
  GetSystemTimeAsFileTime(&now);
  FILETIME threshold = FileTimeAddDays(now, days);
  return CompareFileTime(&ctx->pCertInfo->NotAfter, &threshold) > 0;
}

bool HasPrivateKey(PCCERT_CONTEXT ctx) {
  if (ctx == nullptr) return false;
  DWORD size = 0;
  if (CertGetCertificateContextProperty(ctx, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &size)) return true;
  size = 0;
  if (CertGetCertificateContextProperty(ctx, CERT_KEY_CONTEXT_PROP_ID, nullptr, &size)) return true;
#ifdef CERT_HAS_PRIVATE_KEY_PROP_ID
  size = 0;
  if (CertGetCertificateContextProperty(ctx, CERT_HAS_PRIVATE_KEY_PROP_ID, nullptr, &size)) return true;
#endif
  return false;
}

int HexValue(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

// Accepts "AABB...", "aa:bb:..." and "aa bb ..."; requires exactly 40 hex digits.
bool ParseThumbprint(const std::string& text, BYTE out[20]) {
  std::string hex;
  hex.reserve(40);
  for (char c : text) {
    const int value = HexValue(c);
    if (value >= 0) hex.push_back(static_cast<char>(c));
  }
  if (hex.size() != 40) return false;
  for (size_t i = 0; i < 20; ++i) {
    const int hi = HexValue(hex[i * 2]);
    const int lo = HexValue(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<BYTE>((hi << 4) | lo);
  }
  return true;
}

std::string ToUpperHex(std::string text) {
  for (char& c : text) {
    if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
  }
  return text;
}

void AppendText(std::string* err, const std::string& text) {
  if (err != nullptr) *err = text;
}

void LogOutputLines(Log& log, const std::string& output, const char* prefix) {
  size_t start = 0;
  int printed = 0;
  while (start < output.size() && printed < 200) {
    size_t end = output.find('\n', start);
    if (end == std::string::npos) end = output.size();
    std::string line = gh::Trim(output.substr(start, end - start));
    start = end + 1;
    if (line.empty()) continue;
    log.Info(std::string(prefix) + line);
    ++printed;
  }
  if (printed >= 200) log.Warn(std::string(prefix) + "... (输出过多，已截断)");
}

std::string FindErrorLine(const std::string& output) {
  size_t start = 0;
  while (start < output.size()) {
    size_t end = output.find('\n', start);
    if (end == std::string::npos) end = output.size();
    std::string line = gh::Trim(output.substr(start, end - start));
    start = end + 1;
    if (line.compare(0, 6, "ERROR=") == 0) return gh::Trim(line.substr(6));
  }
  return std::string();
}

std::wstring PowerShellPath() {
  static const wchar_t* kFallback = L"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
  wchar_t buffer[MAX_PATH];
  const DWORD length = GetEnvironmentVariableW(L"SystemRoot", buffer, MAX_PATH);
  if (length > 0 && length < MAX_PATH) {
    return std::wstring(buffer, length) + L"\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
  }
  return kFallback;
}

std::wstring QuoteArg(const std::wstring& value) { return L"\"" + value + L"\""; }

bool FindScript(const std::string& exeDir, std::string* scriptPath, std::string* err) {
  std::vector<std::string> candidates;
  if (!exeDir.empty()) {
    candidates.push_back(win::JoinPath(win::JoinPath(exeDir, "scripts"), "make-certs.ps1"));
  }
  candidates.push_back(win::JoinPath("scripts", "make-certs.ps1"));
  for (const std::string& candidate : candidates) {
    if (win::FileExists(candidate)) {
      if (scriptPath != nullptr) *scriptPath = candidate;
      return true;
    }
  }
  std::string message = "未找到 scripts\\make-certs.ps1（已查找:";
  for (const std::string& candidate : candidates) message += " " + candidate;
  message += "）";
  AppendText(err, message);
  return false;
}

bool RunPowerShell(const std::wstring& commandLine, Log& log, std::string* err,
                   const std::string& action) {
  log.Info("执行: " + win::Narrow(commandLine));
  std::string output;
  std::string runErr;
  const bool ok = win::RunCapture(commandLine, 120000, &output, &runErr);
  LogOutputLines(log, output, "make-certs: ");
  if (ok) return true;
  std::string detail = FindErrorLine(output);
  if (detail.empty()) detail = runErr;
  if (detail.empty()) detail = "未知错误";
  AppendText(err, "make-certs.ps1 " + action + "失败: " + detail);
  return false;
}

}  // namespace

bool AcquireLeaf(const Config& cfg, LeafCert* leaf, std::string* err) {
  if (leaf == nullptr) {
    AppendText(err, "内部错误: leaf 输出参数为空");
    return false;
  }
  leaf->ctx = nullptr;
  HCERTSTORE store = OpenMyStore(cfg);
  if (store == nullptr) {
    const DWORD code = GetLastError();
    AppendText(err, "无法打开证书存储 MY (" + ScopeName(cfg) + "): " + win::LastErrorText(code));
    return false;
  }

  const DWORD encodings = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
  PCCERT_CONTEXT previous = nullptr;
  PCCERT_CONTEXT found = nullptr;
  std::string skipReason;

  for (;;) {
    PCCERT_CONTEXT current = CertFindCertificateInStore(
        store, encodings, 0, CERT_FIND_SUBJECT_STR_W, kLeafSubjectW, previous);
    if (previous != nullptr) {
      CertFreeCertificateContext(previous);
      previous = nullptr;
    }
    if (current == nullptr) break;
    if (!HasPrivateKey(current)) {
      skipReason = "证书没有私钥";
      previous = current;
      continue;
    }
    if (!ExpiresAfterDays(current, 1)) {
      skipReason = "证书将在 1 天内过期";
      previous = current;
      continue;
    }
    found = CertDuplicateCertificateContext(current);
    CertFreeCertificateContext(current);
    if (found != nullptr) break;
  }
  if (previous != nullptr) CertFreeCertificateContext(previous);
  CertCloseStore(store, 0);

  if (found == nullptr) {
    std::string message = "未找到 CN=github.com 有效叶证书（存储 " + ScopeName(cfg);
    if (!skipReason.empty()) message += "，" + skipReason;
    message += "）";
    AppendText(err, message);
    return false;
  }
  leaf->ctx = found;
  return true;
}

void FreeLeaf(LeafCert* leaf) {
  if (leaf == nullptr || leaf->ctx == nullptr) return;
  CertFreeCertificateContext(leaf->ctx);
  leaf->ctx = nullptr;
}

bool ReadState(const Config& cfg, std::string* caThumbprint, std::string* leafThumbprint,
               std::string* leafNotAfter, std::string* caPemPath, std::string* caCerPath,
               std::string* err, std::string* leafDnsNames) {
  if (caThumbprint != nullptr) caThumbprint->clear();
  if (leafThumbprint != nullptr) leafThumbprint->clear();
  if (leafNotAfter != nullptr) leafNotAfter->clear();
  if (caPemPath != nullptr) caPemPath->clear();
  if (caCerPath != nullptr) caCerPath->clear();
  if (leafDnsNames != nullptr) leafDnsNames->clear();

  const std::string path = StateFilePath(cfg);
  if (!win::FileExists(path)) {
    AppendText(err, "没有证书状态文件");
    return false;
  }
  std::string data;
  std::string readErr;
  if (!win::ReadFileBytes(path, &data, &readErr)) {
    AppendText(err, "读取证书状态文件失败 '" + path + "': " + readErr);
    return false;
  }

  std::map<std::string, std::string> values;
  size_t start = 0;
  while (start < data.size()) {
    size_t end = data.find('\n', start);
    if (end == std::string::npos) end = data.size();
    std::string line = gh::Trim(data.substr(start, end - start));
    start = end + 1;
    if (line.empty() || line[0] == '#') continue;
    const size_t equals = line.find('=');
    if (equals == std::string::npos || equals == 0) continue;
    const std::string key = gh::Trim(line.substr(0, equals));
    const std::string value = gh::Trim(line.substr(equals + 1));
    if (!key.empty()) values[key] = value;
  }

  auto assign = [&values](const char* key, std::string* out) {
    if (out == nullptr) return;
    auto it = values.find(key);
    if (it != values.end()) *out = it->second;
  };
  assign("CA_THUMBPRINT", caThumbprint);
  assign("LEAF_THUMBPRINT", leafThumbprint);
  assign("LEAF_NOT_AFTER", leafNotAfter);
  assign("LEAF_DNS_NAMES", leafDnsNames);
  assign("CA_PEM", caPemPath);
  assign("CA_CER", caCerPath);
  return true;
}

bool CaTrusted(const Config& cfg, bool* trusted, std::string* err) {
  if (trusted == nullptr) {
    AppendText(err, "内部错误: trusted 输出参数为空");
    return false;
  }
  *trusted = false;
  std::string caThumbprint;
  std::string leafThumbprint;
  std::string leafNotAfter;
  std::string caPem;
  std::string caCer;
  if (!ReadState(cfg, &caThumbprint, &leafThumbprint, &leafNotAfter, &caPem, &caCer, err)) {
    return false;
  }
  BYTE hash[20];
  if (!ParseThumbprint(caThumbprint, hash)) {
    AppendText(err, "证书状态文件中的 CA_THUMBPRINT 无效: " + ToUpperHex(caThumbprint));
    return false;
  }
  HCERTSTORE root = OpenRootStore(cfg);
  if (root == nullptr) {
    const DWORD code = GetLastError();
    AppendText(err, "无法打开证书存储 ROOT (" + ScopeName(cfg) + "): " + win::LastErrorText(code));
    return false;
  }
  const DWORD encodings = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
  CRYPT_HASH_BLOB hashBlob{};
  hashBlob.cbData = static_cast<DWORD>(sizeof(hash));
  hashBlob.pbData = hash;
  PCCERT_CONTEXT found =
      CertFindCertificateInStore(root, encodings, 0, CERT_FIND_SHA1_HASH, &hashBlob, nullptr);
  if (found != nullptr) CertFreeCertificateContext(found);
  CertCloseStore(root, 0);
  *trusted = (found != nullptr);
  return true;
}

bool EnsureInstalled(Config& cfg, const std::string& exeDir, Log& log, std::string* err) {
  const bool userScope = gh::IEquals(cfg.certStore, "user");
  const std::string stateDir = ResolveStateDir(cfg);

  LeafCert leaf;
  std::string leafErr;
  const bool haveLeaf = AcquireLeaf(cfg, &leaf, &leafErr);
  bool leafFresh = false;
  if (haveLeaf) {
    leafFresh = ExpiresAfterDays(leaf.ctx, 7);
    FreeLeaf(&leaf);
  }
  bool trusted = false;
  const bool trustKnown = CaTrusted(cfg, &trusted, nullptr);
  std::string leafDnsNames;
  const bool stateKnown =
      ReadState(cfg, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &leafDnsNames);
  const bool namesMatch = stateKnown && leafDnsNames == kExpectedLeafDnsNames;

  if (haveLeaf && leafFresh) {
    if (userScope) {
      if (stateKnown && !namesMatch) {
        log.Warn("用户存储叶证书缺少资产域名 SAN；资产 HTTPS 可能失败。请重新运行 "
                 "scripts/make-certs.ps1 -Scope User -SkipTrust -Force -StateDir <目录>");
      }
      log.Info("已找到用户存储中的 CN=github.com 叶证书，跳过证书安装（不要求本地 CA 受信任）");
      return true;
    }
    if (namesMatch && trustKnown && trusted) {
      log.Info("本地根 CA 与 CN=github.com 叶证书已就绪");
      return true;
    }
  }

  std::string script;
  if (!FindScript(exeDir, &script, err)) return false;

  if (userScope) {
    // Never install certificates into the user store implicitly: the CA trust
    // step can show a confirmation dialog. Ask the user to run the script.
    if (err != nullptr) {
      *err = "未找到 CN=github.com 用户证书，请先运行 scripts/make-certs.ps1 -Scope User -SkipTrust";
    }
    return false;
  }

  const bool needForce = haveLeaf;
  if (haveLeaf && !leafFresh) {
    log.Warn("现有叶证书将在 7 天内过期，将重新生成证书");
  } else if (haveLeaf && !namesMatch) {
    log.Warn("现有叶证书未包含 GitHub 资产域名 SAN，将重新生成证书");
  } else if (haveLeaf) {
    log.Warn("本地根 CA 未受信任，将重新安装证书");
  } else if (!leafErr.empty()) {
    log.Info("未找到可用叶证书: " + leafErr);
  }

  std::wstring command = QuoteArg(PowerShellPath()) +
                         L" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File " +
                         QuoteArg(win::Widen(script)) + L" -Mode Install -Scope Machine -StateDir " +
                         QuoteArg(win::Widen(stateDir));
  if (needForce) command += L" -Force";

  log.Info("正在通过 scripts/make-certs.ps1 安装本地根 CA（状态目录: " + stateDir + "）");
  if (!RunPowerShell(command, log, err, "安装")) return false;

  LeafCert installed;
  std::string installedErr;
  if (!AcquireLeaf(cfg, &installed, &installedErr)) {
    AppendText(err, "证书安装后仍未找到有效叶证书: " + installedErr);
    return false;
  }
  FreeLeaf(&installed);

  bool trustedAfter = false;
  std::string trustErr;
  if (!CaTrusted(cfg, &trustedAfter, &trustErr)) {
    AppendText(err, "证书安装后无法检查根 CA 信任状态: " + trustErr);
    return false;
  }
  if (!trustedAfter) {
    AppendText(err, "证书安装后根 CA 未出现在 Root 存储中（可能未提权或信任导入被拒绝）");
    return false;
  }
  log.Info("本地根 CA 与 CN=github.com 叶证书已就绪");
  return true;
}

bool Uninstall(Config& cfg, const std::string& exeDir, Log& log, std::string* err) {
  std::string script;
  if (!FindScript(exeDir, &script, err)) return false;
  const std::string scope = gh::IEquals(cfg.certStore, "user") ? "User" : "Machine";
  const std::string stateDir = ResolveStateDir(cfg);
  std::wstring command = QuoteArg(PowerShellPath()) +
                         L" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File " +
                         QuoteArg(win::Widen(script)) + L" -Mode Uninstall -Scope " +
                         win::Widen(scope) + L" -StateDir " + QuoteArg(win::Widen(stateDir));
  log.Info("正在通过 scripts/make-certs.ps1 卸载本地根 CA（scope: " + scope + "）");
  return RunPowerShell(command, log, err, "卸载");
}

}  // namespace cert
