#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>

#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#if __has_include("build_config.h")
#include "build_config.h"
#endif
#ifndef GH_PROXY_MIRROR
#define GH_PROXY_MIRROR ""
#endif
#ifndef GH_PROXY_TOKEN
#define GH_PROXY_TOKEN ""
#endif

namespace gh {

inline constexpr const char* kVersion = "1.0.0";
inline constexpr const char* kDefaultMirror = GH_PROXY_MIRROR;
inline constexpr const char* kDefaultMirrorToken = GH_PROXY_TOKEN;
inline constexpr const wchar_t* kSingletonName = L"Local\\gh_proxy_singleton_v1";

enum ExitCode : int {
  kExitOk = 0,
  kExitError = 1,
  kExitUsage = 2,
  kExitPermission = 3,
  kExitBind = 4,
  kExitCert = 5,
  kExitHosts = 6,
  kExitAlreadyRunning = 7,
};

struct Config {
  std::string subcommand = "run";
  std::string bindAddr = "127.0.0.1";
  uint16_t httpPort = 80;
  uint16_t httpsPort = 443;
  uint16_t sshPort = 22;
  std::string mirrorHost = kDefaultMirror;
  uint16_t mirrorHttpPort = 80;
  uint16_t mirrorHttpsPort = 443;
  std::string sni;
  std::string hostHeader;
  std::string sshUpstream = "github.com:22";
  std::string sshIp;
  bool transparent = false;
  bool noHosts = false;
  bool keepHosts = false;
  bool noElevate = false;
  bool insecureUpstream = false;
  bool verbose = false;
  bool yes = false;
  bool elevated = false;
  int maxConns = 256;
  int idleTimeoutSec = 120;
  int sshIdleTimeoutSec = 3600;
  int connectTimeoutSec = 10;
  std::string hostsFile;
  std::string stateDir;
  std::string certStore = "machine";
  std::string logFile;
};

inline std::string ToLower(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

inline bool IEquals(const std::string& a, const std::string& b) {
  return a.size() == b.size() && ToLower(a) == ToLower(b);
}

inline std::string Trim(const std::string& s) {
  size_t b = 0;
  while (b < s.size() && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
  size_t e = s.size();
  while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
  return s.substr(b, e - b);
}

inline std::string JoinHostPort(const std::string& host, uint16_t port) {
  return host + ":" + std::to_string(static_cast<unsigned>(port));
}

// Accepts "host:port", "[v6]:port" or "host" (port = defaultPort).
inline bool SplitHostPort(const std::string& text, std::string* host, uint16_t* port) {
  std::string s = Trim(text);
  if (s.empty()) return false;
  size_t colon = std::string::npos;
  if (s.front() == '[') {
    size_t close = s.find(']');
    if (close == std::string::npos) return false;
    *host = s.substr(1, close - 1);
    if (close + 1 < s.size() && s[close + 1] == ':') colon = close + 1;
  } else {
    colon = s.rfind(':');
    if (colon != std::string::npos && s.find(':') != colon) {
      // Bare IPv6 literal: keep as host, no port.
      colon = std::string::npos;
    }
    *host = (colon == std::string::npos) ? s : s.substr(0, colon);
  }
  if (colon == std::string::npos) return true;
  std::string p = s.substr(colon + 1);
  if (p.empty()) return false;
  int value = 0;
  for (char c : p) {
    if (!std::isdigit(static_cast<unsigned char>(c))) return false;
    value = value * 10 + (c - '0');
    if (value > 65535) return false;
  }
  if (value <= 0) return false;
  *port = static_cast<uint16_t>(value);
  return true;
}

class Log {
 public:
  Log(bool verbose, const std::string& filePath);
  ~Log();
  Log(const Log&) = delete;
  Log& operator=(const Log&) = delete;

  void Debug(const std::string& msg);
  void Info(const std::string& msg);
  void Warn(const std::string& msg);
  void Error(const std::string& msg);
  bool verbose() const { return verbose_; }

 private:
  void Write(const char* level, const std::string& msg);

  std::mutex mu_;
  bool verbose_ = false;
  FILE* file_ = nullptr;
};

// Byte stream: TCP or TLS. Read returns >0 bytes, 0 on clean EOF, -1 on
// error/timeout (human readable message in *err).
class Stream {
 public:
  virtual ~Stream() = default;
  virtual int Read(void* buf, int len, std::string* err) = 0;
  virtual bool WriteAll(const void* buf, int len, std::string* err) = 0;
  virtual SOCKET Raw() const = 0;
  virtual bool TimedOut() const = 0;
  virtual void Close() = 0;
};

}  // namespace gh
