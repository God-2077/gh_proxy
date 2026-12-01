#include "cli.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

bool ParseInt(const std::string& text, long minValue, long maxValue, long* out) {
  if (text.empty()) return false;
  char* end = nullptr;
  errno = 0;
  long value = std::strtol(text.c_str(), &end, 10);
  if (errno != 0 || end == text.c_str() || *end != '\0') return false;
  if (value < minValue || value > maxValue) return false;
  *out = value;
  return true;
}

bool ParseU16(const std::string& text, uint16_t* out) {
  long value = 0;
  if (!ParseInt(text, 1, 65535, &value)) return false;
  *out = static_cast<uint16_t>(value);
  return true;
}

}  // namespace

namespace cli {

void PrintHelp() {
  std::printf("gh_proxy %s - GitHub 本地代理 (Windows)\n", gh::kVersion);
  std::puts("");
  std::puts("用法:");
  std::puts("  gh_proxy.exe [run] [选项]            启动代理（默认子命令）");
  std::puts("  gh_proxy.exe install-hosts [选项]    仅写入 hosts（github.com 及可选资产域名 -> 127.0.0.1）");
  std::puts("  gh_proxy.exe install-cert [选项]     仅安装本地根 CA 与 CN=github.com 叶证书（含资产域名 SAN）");
  std::puts("  gh_proxy.exe uninstall-hosts [选项]  仅移除 hosts 受管块");
  std::puts("  gh_proxy.exe uninstall-cert [选项]   仅删除本地证书（含 Root 信任）");
  std::puts("  gh_proxy.exe install [选项]          写入 hosts + 安装证书（两步合并）");
  std::puts("  gh_proxy.exe uninstall [选项]        移除 hosts + 删除证书（两步合并）");
  std::puts("  gh_proxy.exe status [选项]           查看当前状态");
  std::puts("  gh_proxy.exe check [选项]            诊断镜像、证书与 SSH 转发");
  std::puts("");
  std::puts("通用选项:");
  std::puts("  --http-port N          本机 HTTP 端口 (默认 80)");
  std::puts("  --https-port N         本机 HTTPS 端口 (默认 443)");
  std::puts("  --ssh-port N           本机 SSH 端口 (默认 22)");
  std::puts("  --bind ADDR            监听地址 (默认 127.0.0.1)");
  if (gh::kDefaultMirror[0] != '\0') {
    std::printf("  --mirror-host H        上游镜像 (默认 %s)\n", gh::kDefaultMirror);
  } else {
    std::puts("  --mirror-host H        上游镜像（构建时未配置默认值，必须指定）");
  }
  std::puts("  --mirror-http-port N   镜像 HTTP 端口 (默认 80)");
  std::puts("  --mirror-https-port N  镜像 HTTPS 端口 (默认 443)");
  if (gh::kDefaultAssetsMirror[0] != '\0') {
    std::printf("  --assets-mirror H      github.githubassets.com 镜像 (默认 %s)\n", gh::kDefaultAssetsMirror);
  } else {
    std::puts("  --assets-mirror H      github.githubassets.com 镜像 (可选)");
  }
  if (gh::kDefaultAvatarsMirror[0] != '\0') {
    std::printf("  --avatars-mirror H     avatars.githubusercontent.com 镜像 (默认 %s)\n", gh::kDefaultAvatarsMirror);
  } else {
    std::puts("  --avatars-mirror H     avatars.githubusercontent.com 镜像 (可选)");
  }
  if (gh::kDefaultCamoMirror[0] != '\0') {
    std::printf("  --camo-mirror H        camo.githubusercontent.com 镜像 (默认 %s)\n", gh::kDefaultCamoMirror);
  } else {
    std::puts("  --camo-mirror H        camo.githubusercontent.com 镜像 (可选)");
  }
  std::puts("  --no-assets            禁用上述三个可选资产域名路由");
  std::puts("  --sni NAME             上游 TLS SNI (默认 mirror-host)");
  std::puts("  --host-header NAME     改写后的 Host (默认 mirror-host)");
  std::puts("  --ssh-upstream H:P     22 端口转发目标 (默认 github.com:22)");
  std::puts("  --ssh-ip IP            手动指定 github.com 真实 IP");
  std::puts("  --transparent          443 仅做 TCP 透传（不装证书，HTTPS 会报证书错误）");
  std::puts("  --no-hosts             不修改 hosts");
  std::puts("  --keep-hosts           退出时不恢复 hosts");
  std::puts("  --hosts-file PATH      覆盖 hosts 文件路径（测试用）");
  std::puts("  --state-dir PATH       状态/证书导出目录 (默认 %ProgramData%\\gh_proxy)");
  std::puts("  --cert-store MODE      machine 或 user (默认 machine)");
  std::puts("  --insecure-upstream    跳过镜像证书校验（仅调试）");
  std::puts("  --max-conns N          最大并发连接 (默认 256)");
  std::puts("  --idle-timeout SEC     HTTP 会话空闲超时 (默认 120)");
  std::puts("  --ssh-idle-timeout SEC SSH 会话空闲超时 (默认 3600)");
  std::puts("  --connect-timeout SEC  连接/握手超时 (默认 10)");
  std::puts("  --yes                  非交互确认");
  std::puts("  --no-elevate           不自动请求管理员权限");
  std::puts("  --verbose              详细日志");
  std::puts("  --log-file PATH        同时写日志文件");
  std::puts("  -h, --help             显示帮助");
  std::puts("  -V, --version          显示版本");
  std::puts("");
  std::puts("示例:");
  std::puts("  gh_proxy.exe install-hosts   (需要 UAC：只改 hosts)");
  std::puts("  gh_proxy.exe install-cert    (需要 UAC：只装证书)");
  std::puts("  gh_proxy.exe install         (需要 UAC：hosts + 证书)");
  std::puts("  gh_proxy.exe run             (需要 UAC：修改 hosts、读取证书)");
  std::puts("  gh_proxy.exe status");
  std::puts("  gh_proxy.exe check");
  std::puts("");
  std::puts("退出码: 0 成功 / 2 用法 / 3 权限 / 4 端口 / 5 证书 / 6 hosts / 7 已在运行");
}

bool Parse(int argc, char** argv, Config* cfg, std::string* err) {
  bool subcommandSet = false;
  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    if (arg.empty()) continue;
    if (arg == "--help" || arg == "-h") {
      cfg->subcommand = "help";
      return true;
    }
    if (arg == "--version" || arg == "-V") {
      cfg->subcommand = "version";
      return true;
    }
    if (arg[0] != '-') {
      if (subcommandSet) {
        *err = "多余的参数: " + arg;
        return false;
      }
      cfg->subcommand = gh::ToLower(arg);
      subcommandSet = true;
      continue;
    }

    std::string name = arg;
    std::string inlineValue;
    size_t eq = arg.find('=');
    if (eq != std::string::npos) {
      name = arg.substr(0, eq);
      inlineValue = arg.substr(eq + 1);
    }
    auto value = [&](std::string* out) -> bool {
      if (!inlineValue.empty()) {
        *out = inlineValue;
        return true;
      }
      if (i + 1 >= argc) {
        *err = "参数 " + name + " 缺少取值";
        return false;
      }
      *out = argv[++i];
      return true;
    };
    auto flag = [&]() -> bool {
      if (!inlineValue.empty()) {
        *err = "参数 " + name + " 不接受取值";
        return false;
      }
      return true;
    };

    if (name == "--http-port") {
      if (!value(&arg) || !ParseU16(arg, &cfg->httpPort)) { *err = "无效的 --http-port"; return false; }
    } else if (name == "--https-port") {
      if (!value(&arg) || !ParseU16(arg, &cfg->httpsPort)) { *err = "无效的 --https-port"; return false; }
    } else if (name == "--ssh-port") {
      if (!value(&arg) || !ParseU16(arg, &cfg->sshPort)) { *err = "无效的 --ssh-port"; return false; }
    } else if (name == "--bind") {
      if (!value(&cfg->bindAddr)) return false;
    } else if (name == "--mirror-host") {
      if (!value(&cfg->mirrorHost)) return false;
    } else if (name == "--mirror-http-port") {
      if (!value(&arg) || !ParseU16(arg, &cfg->mirrorHttpPort)) { *err = "无效的 --mirror-http-port"; return false; }
    } else if (name == "--mirror-https-port") {
      if (!value(&arg) || !ParseU16(arg, &cfg->mirrorHttpsPort)) { *err = "无效的 --mirror-https-port"; return false; }
    } else if (name == "--assets-mirror") {
      if (!value(&cfg->assetsMirror)) return false;
    } else if (name == "--avatars-mirror") {
      if (!value(&cfg->avatarsMirror)) return false;
    } else if (name == "--camo-mirror") {
      if (!value(&cfg->camoMirror)) return false;
    } else if (name == "--no-assets") {
      if (!flag()) return false;
      cfg->assetsMirror.clear();
      cfg->avatarsMirror.clear();
      cfg->camoMirror.clear();
    } else if (name == "--sni") {
      if (!value(&cfg->sni)) return false;
    } else if (name == "--host-header") {
      if (!value(&cfg->hostHeader)) return false;
    } else if (name == "--ssh-upstream") {
      if (!value(&cfg->sshUpstream)) return false;
    } else if (name == "--ssh-ip") {
      if (!value(&cfg->sshIp)) return false;
    } else if (name == "--hosts-file") {
      if (!value(&cfg->hostsFile)) return false;
    } else if (name == "--state-dir") {
      if (!value(&cfg->stateDir)) return false;
    } else if (name == "--log-file") {
      if (!value(&cfg->logFile)) return false;
    } else if (name == "--cert-store") {
      if (!value(&arg)) return false;
      arg = gh::ToLower(arg);
      if (arg != "machine" && arg != "user") { *err = "--cert-store 只能是 machine 或 user"; return false; }
      cfg->certStore = arg;
    } else if (name == "--max-conns") {
      long v = 0;
      if (!value(&arg) || !ParseInt(arg, 1, 10000, &v)) { *err = "无效的 --max-conns"; return false; }
      cfg->maxConns = static_cast<int>(v);
    } else if (name == "--idle-timeout") {
      long v = 0;
      if (!value(&arg) || !ParseInt(arg, 1, 86400, &v)) { *err = "无效的 --idle-timeout"; return false; }
      cfg->idleTimeoutSec = static_cast<int>(v);
    } else if (name == "--ssh-idle-timeout") {
      long v = 0;
      if (!value(&arg) || !ParseInt(arg, 1, 86400, &v)) { *err = "无效的 --ssh-idle-timeout"; return false; }
      cfg->sshIdleTimeoutSec = static_cast<int>(v);
    } else if (name == "--connect-timeout") {
      long v = 0;
      if (!value(&arg) || !ParseInt(arg, 1, 300, &v)) { *err = "无效的 --connect-timeout"; return false; }
      cfg->connectTimeoutSec = static_cast<int>(v);
    } else if (name == "--transparent") {
      if (!flag()) return false;
      cfg->transparent = true;
    } else if (name == "--no-hosts") {
      if (!flag()) return false;
      cfg->noHosts = true;
    } else if (name == "--keep-hosts") {
      if (!flag()) return false;
      cfg->keepHosts = true;
    } else if (name == "--insecure-upstream") {
      if (!flag()) return false;
      cfg->insecureUpstream = true;
    } else if (name == "--yes") {
      if (!flag()) return false;
      cfg->yes = true;
    } else if (name == "--no-elevate") {
      if (!flag()) return false;
      cfg->noElevate = true;
    } else if (name == "--verbose") {
      if (!flag()) return false;
      cfg->verbose = true;
    } else if (name == "--elevated") {
      if (!flag()) return false;
      cfg->elevated = true;
    } else {
      *err = "未知参数: " + name;
      return false;
    }
  }

  const std::string& sub = cfg->subcommand;
  const bool known = sub == "run" || sub == "install" || sub == "uninstall" || sub == "status" ||
                     sub == "check" || sub == "install-hosts" || sub == "install-cert" ||
                     sub == "uninstall-hosts" || sub == "uninstall-cert";
  if (!known) {
    *err = "未知子命令: " + sub;
    return false;
  }
  if (cfg->mirrorHost.empty() && (sub == "run" || sub == "check")) {
    *err = "未配置默认镜像：请在构建时设置 GH_PROXY_MIRROR（或 .env），或使用 --mirror-host 指定";
    return false;
  }
  if (cfg->sni.empty()) cfg->sni = cfg->mirrorHost;
  if (cfg->hostHeader.empty()) cfg->hostHeader = cfg->mirrorHost;
  if (cfg->sshUpstream.find(':') == std::string::npos) cfg->sshUpstream += ":22";
  return true;
}

}  // namespace cli
