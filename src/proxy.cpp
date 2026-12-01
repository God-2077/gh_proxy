#include "proxy.h"

#include <condition_variable>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "dns.h"
#include "http.h"
#include "net.h"
#include "tls.h"
#include "win_util.h"

namespace proxy {

using gh::ExtraRoute;
using gh::JoinHostPort;
using gh::SplitHostPort;
using gh::Stream;

namespace http = gh::http;

namespace {

constexpr int kHeaderTimeoutSec = 30;
constexpr int kTlsHandshakeTimeoutSec = 20;
constexpr int kAcceptErrorSleepMs = 50;

std::string WsaText(int code) {
  std::string text = "wsa=" + std::to_string(code);
  const std::string detail = win::LastErrorText(static_cast<DWORD>(code));
  if (!detail.empty()) text += " (" + detail + ")";
  return text;
}

std::string DurationText(ULONGLONG startMs) {
  return std::to_string(::GetTickCount64() - startMs) + " ms";
}

struct Listener {
  SOCKET sock = INVALID_SOCKET;
  std::string name;
  uint16_t port = 0;
};

// Shared between the owning Impl and every detached session thread, so that a
// session can never outlive the state it uses.
struct Ctx {
  Config cfg;
  Log* log = nullptr;
  PCCERT_CONTEXT leaf = nullptr;
  std::atomic<bool> stopping{false};
  std::atomic<bool> listenersClosed{false};
  std::vector<Listener> listeners;
  std::vector<ExtraRoute> extraRoutes;
  std::mutex slotMu;
  std::condition_variable slotCv;
  int activeConns = 0;
  std::atomic<unsigned long long> totalConns{0};
};

void CloseSocketQuietly(SOCKET sock) {
  if (sock != INVALID_SOCKET) ::closesocket(sock);
}

void CloseListeners(Ctx& ctx) {
  if (ctx.listenersClosed.exchange(true)) return;
  for (Listener& listener : ctx.listeners) {
    if (listener.sock != INVALID_SOCKET) {
      ::shutdown(listener.sock, SD_BOTH);
      ::closesocket(listener.sock);
      listener.sock = INVALID_SOCKET;
    }
  }
}

struct ForwardRoute {
  std::string domain;
  std::string mirror;
  std::string hostHeader;
  std::string sni;
  std::string token;
  bool extra = false;
};

std::string EffectiveHostHeader(const Ctx& ctx) {
  if (!ctx.cfg.hostHeader.empty()) return ctx.cfg.hostHeader;
  if (!ctx.cfg.sni.empty()) return ctx.cfg.sni;
  return ctx.cfg.mirrorHost;
}

std::string EffectiveSni(const Ctx& ctx) {
  return ctx.cfg.sni.empty() ? ctx.cfg.mirrorHost : ctx.cfg.sni;
}

std::string EffectiveMainToken(const Ctx& ctx) {
  const bool hasDefaultMirror = gh::kDefaultMirror[0] != '\0';
  const bool hasDefaultToken = gh::kDefaultMirrorToken[0] != '\0';
  if (hasDefaultMirror && hasDefaultToken &&
      gh::IEquals(ctx.cfg.mirrorHost, gh::kDefaultMirror)) {
    return gh::kDefaultMirrorToken;
  }
  return std::string();
}

ForwardRoute MainRoute(const Ctx& ctx) {
  ForwardRoute route;
  route.domain = "github.com";
  route.mirror = ctx.cfg.mirrorHost;
  route.hostHeader = EffectiveHostHeader(ctx);
  route.sni = EffectiveSni(ctx);
  route.token = EffectiveMainToken(ctx);
  return route;
}

bool IsExtraDomain(const std::string& host) {
  return gh::IEquals(host, gh::kGithubAssetsDomain) ||
         gh::IEquals(host, gh::kAvatarsDomain) || gh::IEquals(host, gh::kCamoDomain);
}

// Selects the upstream route from the client's Host header. Unknown hosts keep
// the historical behavior of forwarding to the main mirror. A known asset host
// without a configured mirror is an explicit error instead.
ForwardRoute RouteForHost(const Ctx& ctx, const std::string& requestHost, bool* ok,
                          std::string* err) {
  if (ok != nullptr) *ok = true;
  if (requestHost.empty() || !IsExtraDomain(requestHost)) return MainRoute(ctx);

  for (const ExtraRoute& extra : ctx.extraRoutes) {
    if (gh::IEquals(extra.domain, requestHost)) {
      ForwardRoute route;
      route.domain = extra.domain;
      route.mirror = extra.mirror;
      route.hostHeader = extra.mirror;
      route.sni = extra.mirror;
      route.token = extra.token;
      route.extra = true;
      return route;
    }
  }

  if (ok != nullptr) *ok = false;
  if (err != nullptr) {
    *err = "asset route for " + requestHost +
           " is not configured (set the matching --assets/--avatars/--camo-mirror option "
           "or GH_PROXY_ASSETS_MIRROR / GH_PROXY_AVATARS_MIRROR / GH_PROXY_CAMO_MIRROR)";
  }
  return ForwardRoute();
}

std::string MirrorLabel(const ForwardRoute& route, bool tlsUpstream, const Config& cfg) {
  return JoinHostPort(route.mirror,
                      tlsUpstream ? cfg.mirrorHttpsPort : cfg.mirrorHttpPort);
}

// Headers injected into a request forwarded to a compiled default mirror.
std::vector<std::string> ExtraUpstreamHeaders(const ForwardRoute& route) {
  std::vector<std::string> headers;
  if (!route.token.empty()) headers.push_back(std::string("gh-token: ") + route.token);
  return headers;
}

void SendGatewayError(Stream& client, const std::string& detail) {
  http::SendSimpleResponse(client, 502, "Bad Gateway", detail + "\n", true);
}

// Shared forward path for plain HTTP and the HTTPS MITM listener.
void ServeForwarded(Ctx& ctx, Stream& client, bool tlsUpstream) {
  const ULONGLONG startMs = ::GetTickCount64();
  const std::string proto = tlsUpstream ? "https" : "http";
  const std::string direction = proto + "(client->mirror)";

  http::RequestHead req;
  std::string head;
  std::string extra;
  std::string err;
  if (!http::ReadRequestHead(client, &head, &extra, &req, kHeaderTimeoutSec, &err)) {
    ctx.log->Warn(direction + " connection rejected: " + err);
    http::SendSimpleResponse(client, 400, "Bad Request", err + "\n", true);
    return;
  }
  if (req.method == "CONNECT") {
    ctx.log->Warn(direction + " " + req.method + " " + req.target +
                  " rejected: CONNECT is not supported");
    http::SendSimpleResponse(client, 405, "Method Not Allowed",
                             "CONNECT is not supported by this proxy\n", true);
    return;
  }

  const std::string requestHost = http::HostFromHead(head);
  bool routeOk = true;
  std::string routeErr;
  const ForwardRoute route = RouteForHost(ctx, requestHost, &routeOk, &routeErr);
  if (!routeOk) {
    ctx.log->Warn(direction + " " + req.method + " " + req.target + " rejected: " + routeErr);
    SendGatewayError(client, routeErr);
    return;
  }
  const std::string mirror = MirrorLabel(route, tlsUpstream, ctx.cfg);

  bool isUpgrade = false;
  const std::string rewritten = http::RewriteRequestHead(
      head, route.hostHeader, &isUpgrade, &err, ExtraUpstreamHeaders(route));
  if (rewritten.empty()) {
    ctx.log->Warn(direction + " " + req.method + " " + req.target + " rejected: " + err);
    http::SendSimpleResponse(client, 400, "Bad Request", err + "\n", true);
    return;
  }

  std::string dialErr;
  const SOCKET upstreamSocket = net::Dial(
      route.mirror, tlsUpstream ? ctx.cfg.mirrorHttpsPort : ctx.cfg.mirrorHttpPort,
      ctx.cfg.connectTimeoutSec, ctx.cfg.idleTimeoutSec, &dialErr);
  if (upstreamSocket == INVALID_SOCKET) {
    const std::string detail = "upstream " + mirror + " unreachable: " + dialErr;
    ctx.log->Error(direction + " " + req.method + " " + req.target + " -> " + mirror +
                   " failed: " + detail);
    SendGatewayError(client, detail);
    return;
  }

  bool wrote = false;
  std::string writeErr;
  int relayResult = -1;
  std::string relayErr;
  if (!tlsUpstream) {
    net::PlainStream upstream(upstreamSocket, ctx.cfg.idleTimeoutSec);
    wrote = upstream.WriteAll(rewritten.data(), static_cast<int>(rewritten.size()), &writeErr);
    if (wrote && !extra.empty()) {
      wrote = upstream.WriteAll(extra.data(), static_cast<int>(extra.size()), &writeErr);
    }
    if (wrote) {
      relayResult = http::RelayStreams(client, upstream, ctx.cfg.idleTimeoutSec, true, &relayErr);
    }
    upstream.Close();
  } else {
    tls::ClientStream upstream(upstreamSocket, route.sni, ctx.cfg.insecureUpstream,
                               ctx.cfg.idleTimeoutSec);
    if (!upstream.Handshake(kTlsHandshakeTimeoutSec, &writeErr)) {
      wrote = false;
      writeErr = "upstream TLS handshake failed: " + writeErr;
    } else {
      wrote = upstream.WriteAll(rewritten.data(), static_cast<int>(rewritten.size()), &writeErr);
      if (wrote && !extra.empty()) {
        wrote = upstream.WriteAll(extra.data(), static_cast<int>(extra.size()), &writeErr);
      }
      if (wrote) {
        relayResult = http::RelayStreams(client, upstream, ctx.cfg.idleTimeoutSec, true, &relayErr);
      }
    }
    upstream.Close();
  }

  std::string line = direction + " " + req.method + " " + req.target + " host=" +
                     (requestHost.empty() ? std::string("<none>") : requestHost) + " -> " +
                     mirror;
  if (route.extra) line += " [asset]";
  if (isUpgrade) line += " [upgrade]";
  if (!wrote) {
    line += " failed: " + writeErr;
    line += " after " + DurationText(startMs);
    ctx.log->Warn(line);
    SendGatewayError(client, "forwarding to " + mirror + " failed: " + writeErr);
    return;
  }
  const bool ok = relayResult == 0;
  line += ok ? " ok" : " failed";
  if (!relayErr.empty()) line += " [" + relayErr + "]";
  line += " after " + DurationText(startMs);
  if (ok) {
    ctx.log->Info(line);
  } else {
    ctx.log->Warn(line);
  }
}

void ServeHttp(Ctx& ctx, SOCKET sock) {
  net::PlainStream client(sock, ctx.cfg.idleTimeoutSec);
  ServeForwarded(ctx, client, false);
  client.Close();
}

void ServeHttpsTransparent(Ctx& ctx, SOCKET sock) {
  const ULONGLONG startMs = ::GetTickCount64();
  const std::string mirror = JoinHostPort(ctx.cfg.mirrorHost, ctx.cfg.mirrorHttpsPort);
  std::string err;
  const SOCKET upstreamSocket =
      net::Dial(ctx.cfg.mirrorHost, ctx.cfg.mirrorHttpsPort, ctx.cfg.connectTimeoutSec,
                ctx.cfg.idleTimeoutSec, &err);
  if (upstreamSocket == INVALID_SOCKET) {
    ctx.log->Error("https(transparent) -> " + mirror + " failed: " + err);
    CloseSocketQuietly(sock);
    return;
  }
  std::string relayErr;
  const int result = net::RelayRaw(sock, upstreamSocket, ctx.cfg.idleTimeoutSec, &relayErr);
  std::string line = "https(transparent) client->" + mirror;
  line += result == 0 ? " ok" : " failed";
  if (!relayErr.empty()) line += " [" + relayErr + "]";
  line += " after " + DurationText(startMs);
  if (result == 0) {
    ctx.log->Info(line);
  } else {
    ctx.log->Warn(line);
  }
  CloseSocketQuietly(upstreamSocket);
  CloseSocketQuietly(sock);
}

void ServeHttpsMitm(Ctx& ctx, SOCKET sock) {
  const ULONGLONG startMs = ::GetTickCount64();
  if (ctx.leaf == nullptr) {
    ctx.log->Error("https: no server certificate loaded; closing connection "
                   "(install the CN=github.com leaf certificate first)");
    CloseSocketQuietly(sock);
    return;
  }
  tls::ServerStream client(sock, ctx.leaf, ctx.cfg.idleTimeoutSec);
  std::string err;
  if (!client.Handshake(kTlsHandshakeTimeoutSec, &err)) {
    ctx.log->Warn("https: TLS handshake with client failed: " + err + " after " +
                  DurationText(startMs));
    client.Close();
    return;
  }
  ServeForwarded(ctx, client, true);
  client.Close();
}

void ServeHttps(Ctx& ctx, SOCKET sock) {
  if (ctx.cfg.transparent) {
    ServeHttpsTransparent(ctx, sock);
  } else {
    ServeHttpsMitm(ctx, sock);
  }
}

bool IsIpv4Literal(const std::string& host) {
  in_addr address;
  std::memset(&address, 0, sizeof(address));
  return InetPtonA(AF_INET, host.c_str(), &address) == 1;
}

void ServeSsh(Ctx& ctx, SOCKET clientSocket) {
  const ULONGLONG startMs = ::GetTickCount64();
  std::string host;
  uint16_t port = 22;
  if (!SplitHostPort(ctx.cfg.sshUpstream, &host, &port)) {
    ctx.log->Error("ssh: invalid upstream '" + ctx.cfg.sshUpstream +
                   "' (expected host:port); closing connection");
    CloseSocketQuietly(clientSocket);
    return;
  }

  std::vector<std::string> candidates;
  if (!ctx.cfg.sshIp.empty()) {
    candidates.push_back(ctx.cfg.sshIp);
  } else if (IsIpv4Literal(host)) {
    candidates.push_back(host);
  } else {
    std::string dnsErr;
    candidates = dns::ResolveBypassHosts(host, &dnsErr);
    if (candidates.empty()) {
      ctx.log->Error("ssh: DNS resolution failed for " + host + ": " + dnsErr);
      CloseSocketQuietly(clientSocket);
      return;
    }
  }

  SOCKET upstreamSocket = INVALID_SOCKET;
  std::string lastErr;
  std::string usedIp;
  for (size_t i = 0; i < candidates.size(); ++i) {
    upstreamSocket = net::Dial(candidates[i], port, ctx.cfg.connectTimeoutSec,
                               ctx.cfg.sshIdleTimeoutSec, &lastErr);
    if (upstreamSocket != INVALID_SOCKET) {
      usedIp = candidates[i];
      break;
    }
    ctx.log->Debug("ssh: dial " + JoinHostPort(candidates[i], port) + " failed: " + lastErr);
  }
  if (upstreamSocket == INVALID_SOCKET) {
    ctx.log->Error("ssh: could not connect to " + ctx.cfg.sshUpstream + " (tried " +
                   std::to_string(candidates.size()) + " address(es)): " + lastErr);
    CloseSocketQuietly(clientSocket);
    return;
  }

  std::string relayErr;
  const int result = net::RelayRaw(clientSocket, upstreamSocket, ctx.cfg.sshIdleTimeoutSec, &relayErr);
  std::string line = "ssh(client->" + JoinHostPort(usedIp, port) + ")";
  line += result == 0 ? " ok" : " failed";
  if (!relayErr.empty()) line += " [" + relayErr + "]";
  line += " after " + DurationText(startMs);
  if (result == 0) {
    ctx.log->Info(line);
  } else {
    ctx.log->Warn(line);
  }
  CloseSocketQuietly(upstreamSocket);
  CloseSocketQuietly(clientSocket);
}

void ServeConnection(Ctx& ctx, size_t listenerIndex, SOCKET sock) {
  const std::string kind = ctx.listeners[listenerIndex].name;
  if (kind == "http") {
    ServeHttp(ctx, sock);
  } else if (kind == "https") {
    ServeHttps(ctx, sock);
  } else {
    ServeSsh(ctx, sock);
  }
}

void AcceptLoop(std::shared_ptr<Ctx> ctx, size_t listenerIndex) {
  const SOCKET listener = ctx->listeners[listenerIndex].sock;
  const std::string name = ctx->listeners[listenerIndex].name;
  while (!ctx->stopping.load()) {
    const SOCKET sock = ::accept(listener, nullptr, nullptr);
    if (sock == INVALID_SOCKET) {
      if (ctx->stopping.load()) break;
      const int code = ::WSAGetLastError();
      if (code == WSAEINTR || code == WSAECONNRESET) continue;
      if (code == WSAENOTSOCK || code == WSAEINVAL || code == WSAEOPNOTSUPP) break;
      ctx->log->Warn(name + ": accept failed: " + WsaText(code));
      ::Sleep(kAcceptErrorSleepMs);
      continue;
    }

    bool admitted = false;
    {
      std::lock_guard<std::mutex> lock(ctx->slotMu);
      if (ctx->activeConns < ctx->cfg.maxConns) {
        ++ctx->activeConns;
        admitted = true;
      }
    }
    if (!admitted) {
      ctx->log->Warn(name + ": connection limit (" + std::to_string(ctx->cfg.maxConns) +
                     ") reached; rejecting connection");
      CloseSocketQuietly(sock);
      continue;
    }
    ctx->totalConns.fetch_add(1);

    try {
      std::thread([ctx, listenerIndex, sock]() {
        try {
          ServeConnection(*ctx, listenerIndex, sock);
        } catch (const std::exception& e) {
          ctx->log->Error("session handler threw: " + std::string(e.what()));
        } catch (...) {
          ctx->log->Error("session handler threw an unknown exception");
        }
        {
          std::lock_guard<std::mutex> lock(ctx->slotMu);
          --ctx->activeConns;
        }
        ctx->slotCv.notify_all();
      }).detach();
    } catch (const std::exception& e) {
      ctx->log->Error("could not spawn session thread: " + std::string(e.what()));
      CloseSocketQuietly(sock);
      {
        std::lock_guard<std::mutex> lock(ctx->slotMu);
        --ctx->activeConns;
      }
      ctx->slotCv.notify_all();
    }
  }
  ctx->log->Debug(name + ": accept loop stopped");
}

}  // namespace

struct Server::Impl {
  std::shared_ptr<Ctx> ctx;
  std::atomic<bool> started{false};
  std::mutex threadMu;
  std::vector<std::thread> acceptThreads;
  bool joined = false;

  Impl(const Config& config, Log& log, PCCERT_CONTEXT leaf) {
    ctx = std::make_shared<Ctx>();
    ctx->cfg = config;
    ctx->log = &log;
    ctx->leaf = leaf;
    ctx->extraRoutes = gh::ExtraRoutes(ctx->cfg);
    if (ctx->cfg.maxConns <= 0) ctx->cfg.maxConns = 256;
  }

  ~Impl() {
    Stop();
    JoinAccepts();
  }

  bool Start(std::string* err) {
    std::string localErr;
    if (err == nullptr) err = &localErr;
    err->clear();
    if (started.exchange(true)) {
      *err = "proxy server is already started";
      return false;
    }

    const Config& cfg = ctx->cfg;
    struct BindPlan {
      uint16_t port;
      const char* name;
    };
    const BindPlan plan[] = {
        {cfg.httpPort, "http"},
        {cfg.httpsPort, "https"},
        {cfg.sshPort, "ssh"},
    };
    for (size_t i = 0; i < sizeof(plan) / sizeof(plan[0]); ++i) {
      std::string bindErr;
      const SOCKET sock = net::ListenOn(cfg.bindAddr, plan[i].port, &bindErr);
      if (sock == INVALID_SOCKET) {
        for (size_t j = 0; j < ctx->listeners.size(); ++j) {
          CloseSocketQuietly(ctx->listeners[j].sock);
          ctx->listeners[j].sock = INVALID_SOCKET;
        }
        ctx->listeners.clear();
        *err = "failed to listen on " + cfg.bindAddr + ":" + std::to_string(plan[i].port) + " (" +
               plan[i].name + "): " + bindErr +
               ". The port may be in use; check it first with: netstat -ano | findstr :" +
               std::to_string(plan[i].port);
        ctx->log->Error("bind failed on " + cfg.bindAddr + ":" + std::to_string(plan[i].port) +
                        " (" + plan[i].name + "): " + bindErr);
        started.store(false);
        return false;
      }
      Listener listener;
      listener.sock = sock;
      listener.name = plan[i].name;
      listener.port = plan[i].port;
      ctx->listeners.push_back(std::move(listener));
    }

    try {
      std::lock_guard<std::mutex> lock(threadMu);
      joined = false;
      for (size_t i = 0; i < ctx->listeners.size(); ++i) {
        std::shared_ptr<Ctx> shared = ctx;
        acceptThreads.emplace_back([shared, i]() { AcceptLoop(shared, i); });
      }
    } catch (const std::exception& e) {
      CloseListeners(*ctx);
      *err = "failed to start accept threads: " + std::string(e.what());
      started.store(false);
      return false;
    }

    const std::string hostHeader = EffectiveHostHeader(*ctx);
    const std::string sni = EffectiveSni(*ctx);
    ctx->log->Info("gh_proxy " + std::string(gh::kVersion) + " listeners on " + cfg.bindAddr +
                   " (max-conns=" + std::to_string(cfg.maxConns) + ")");
    ctx->log->Info("  http   " + cfg.bindAddr + ":" + std::to_string(cfg.httpPort) + " -> " +
                   JoinHostPort(cfg.mirrorHost, cfg.mirrorHttpPort) + " (Host: " + hostHeader + ")");
    std::string httpsMode;
    if (cfg.transparent) {
      httpsMode = "transparent passthrough (no TLS termination)";
    } else if (ctx->leaf == nullptr) {
      httpsMode = "TLS MITM [WARNING: no leaf certificate, HTTPS sessions will be dropped]";
    } else {
      httpsMode = "TLS MITM (SNI " + sni + (cfg.insecureUpstream ? ", insecure upstream"
                                                                 : ", verified upstream") + ")";
    }
    ctx->log->Info("  https  " + cfg.bindAddr + ":" + std::to_string(cfg.httpsPort) + " -> " +
                   JoinHostPort(cfg.mirrorHost, cfg.mirrorHttpsPort) + " " + httpsMode);
    for (const ExtraRoute& route : ctx->extraRoutes) {
      if (cfg.transparent) {
        ctx->log->Warn("  route  " + route.domain + " -> " + route.mirror +
                       " ignored over HTTPS in transparent mode");
      } else {
        ctx->log->Info("  route  " + route.domain + " -> " +
                       JoinHostPort(route.mirror, cfg.mirrorHttpsPort) +
                       " (Host/SNI: " + route.mirror + ")");
      }
    }
    ctx->log->Info("  ssh    " + cfg.bindAddr + ":" + std::to_string(cfg.sshPort) + " -> " +
                   cfg.sshUpstream + (cfg.sshIp.empty() ? "" : " (ip " + cfg.sshIp + ")"));
    return true;
  }

  void Stop() {
    if (!ctx) return;
    const bool wasStopping = ctx->stopping.exchange(true);
    if (!wasStopping && !ctx->listeners.empty()) {
      ctx->log->Info("stopping listeners");
    }
    CloseListeners(*ctx);
    if (!wasStopping) {
      int active = 0;
      {
        std::lock_guard<std::mutex> lock(ctx->slotMu);
        active = ctx->activeConns;
      }
      ctx->log->Info("listeners closed; " + std::to_string(active) +
                     " session(s) still active (they exit on EOF/timeout)");
    }
  }

  void JoinAccepts() {
    std::vector<std::thread> threads;
    {
      std::lock_guard<std::mutex> lock(threadMu);
      if (joined) return;
      joined = true;
      threads.swap(acceptThreads);
    }
    for (size_t i = 0; i < threads.size(); ++i) {
      if (threads[i].joinable()) threads[i].join();
    }
  }

  void Wait() {
    while (!win::g_stop.load() && !ctx->stopping.load()) {
      ::Sleep(100);
    }
    Stop();
    JoinAccepts();
    int active = 0;
    {
      std::lock_guard<std::mutex> lock(ctx->slotMu);
      active = ctx->activeConns;
    }
    ctx->log->Info("proxy server stopped (" + std::to_string(active) +
                   " session(s) still winding down)");
  }
};

Server::Server(const Config& cfg, Log& log, PCCERT_CONTEXT leaf)
    : impl_(new Impl(cfg, log, leaf)) {}

Server::~Server() = default;

bool Server::Start(std::string* err) { return impl_->Start(err); }

void Server::Stop() { impl_->Stop(); }

void Server::Wait() { impl_->Wait(); }

}  // namespace proxy
