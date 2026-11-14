// Standalone smoke test for the Schannel TLS layer and the certificate store.
// Not part of build.bat; build it manually, see the task report.
//   g++ -std=c++17 -O2 -I. src/tls.cpp src/cert_store.cpp src/log.cpp
//       src/win_util.cpp src/net.cpp src/dns.cpp tests/tls_smoke.cpp
//       -o build/tls_smoke.exe -lws2_32 -lsecur32 -lcrypt32 -ldnsapi
//       -liphlpapi -ladvapi32 -lshell32 -lole32 -static
#include "src/cert_store.h"
#include "src/common.h"
#include "src/net.h"
#include "src/tls.h"
#include "src/win_util.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <thread>

namespace {

int g_failures = 0;

void Check(bool ok, const char* what, const std::string& detail = std::string()) {
  std::printf("[%s] %s", ok ? "PASS" : "FAIL", what);
  if (!detail.empty()) std::printf(" :: %s", detail.c_str());
  std::printf("\n");
  std::fflush(stdout);
  if (!ok) ++g_failures;
}

struct LocalServer {
  SOCKET listener = INVALID_SOCKET;
  PCCERT_CONTEXT leaf = nullptr;
  std::string error;
};

// Accepts one connection, runs the server-side handshake, echoes a fixed HTTP
// 200 response after reading the request head.
void ServeOnce(LocalServer* server) {
  fd_set readSet;
  FD_ZERO(&readSet);
  FD_SET(server->listener, &readSet);
  timeval timeout;
  timeout.tv_sec = 10;
  timeout.tv_usec = 0;
  const int ready = ::select(0, &readSet, nullptr, nullptr, &timeout);
  if (ready <= 0) {
    server->error = "accept 超时";
    return;
  }
  SOCKET client = ::accept(server->listener, nullptr, nullptr);
  if (client == INVALID_SOCKET) {
    server->error = "accept 失败";
    return;
  }
  tls::ServerStream stream(client, server->leaf, 5);
  std::string err;
  if (!stream.Handshake(5, &err)) {
    server->error = "服务端握手失败: " + err;
    stream.Close();
    return;
  }
  std::string request;
  char buffer[4096];
  for (int i = 0; i < 16; ++i) {
    const int got = stream.Read(buffer, sizeof(buffer), &err);
    if (got <= 0) break;
    request.append(buffer, static_cast<size_t>(got));
    if (request.find("\r\n\r\n") != std::string::npos) break;
  }
  if (request.find("GET /smoke") == std::string::npos) {
    server->error = "服务端未收到预期请求: " + request;
    stream.Close();
    return;
  }
  const char* response =
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
  if (!stream.WriteAll(response, static_cast<int>(std::strlen(response)), &err)) {
    server->error = "服务端写失败: " + err;
    stream.Close();
    return;
  }
  stream.Close();
}

// Local TLS: insecure client must complete the handshake and exchange bytes.
void RunLocalTlsTest(PCCERT_CONTEXT leaf, SOCKET* outListener) {
  std::string err;
  SOCKET listener = net::ListenOn("127.0.0.1", 18444, &err);
  if (listener == INVALID_SOCKET) {
    Check(false, "net::ListenOn 127.0.0.1:18444", err);
    return;
  }
  LocalServer server;
  server.listener = listener;
  server.leaf = leaf;
  std::thread thread(ServeOnce, &server);

  SOCKET socket = net::Dial("127.0.0.1", 18444, 5, 5, &err);
  if (socket == INVALID_SOCKET) {
    Check(false, "net::Dial 127.0.0.1:18444", err);
    thread.join();
    ::closesocket(listener);
    return;
  }
  Check(true, "net::Dial 127.0.0.1:18444");

  tls::ClientStream client(socket, "github.com", true, 5);
  if (!client.Handshake(5, &err)) {
    Check(false, "本机 TLS 客户端握手 (insecure)", err);
    client.Close();
  } else {
    Check(true, "本机 TLS 客户端握手 (insecure)");
    const std::string request = "GET /smoke HTTP/1.1\r\nHost: github.com\r\n\r\n";
    if (!client.WriteAll(request.data(), static_cast<int>(request.size()), &err)) {
      Check(false, "本机 TLS 客户端写入", err);
    } else {
      std::string response;
      char buffer[4096];
      for (int i = 0; i < 16; ++i) {
        const int got = client.Read(buffer, sizeof(buffer), &err);
        if (got <= 0) break;
        response.append(buffer, static_cast<size_t>(got));
        if (response.find("\r\n\r\n") != std::string::npos) break;
      }
      Check(response.find("200 OK") != std::string::npos, "本机 TLS 请求/响应",
            response.empty() ? err : response.substr(0, 60));
    }
    client.Close();
  }
  thread.join();
  Check(server.error.empty(), "服务端 Schannel 握手/读写", server.error);
  if (outListener != nullptr) *outListener = listener;
}

// A secure client must reject the untrusted test CA (SkipTrust install).
void RunLocalTlsRejectTest(PCCERT_CONTEXT leaf) {
  std::string err;
  SOCKET listener = net::ListenOn("127.0.0.1", 18445, &err);
  if (listener == INVALID_SOCKET) {
    Check(false, "net::ListenOn 127.0.0.1:18445", err);
    return;
  }
  LocalServer server;
  server.listener = listener;
  server.leaf = leaf;
  std::thread thread(ServeOnce, &server);

  SOCKET socket = net::Dial("127.0.0.1", 18445, 5, 5, &err);
  if (socket == INVALID_SOCKET) {
    Check(false, "net::Dial 127.0.0.1:18445", err);
    thread.join();
    ::closesocket(listener);
    return;
  }
  tls::ClientStream client(socket, "github.com", false, 5);
  const bool handshake = client.Handshake(5, &err);
  Check(!handshake, "严格校验拒绝未受信任的测试 CA",
        handshake ? "握手意外成功" : err.substr(0, 120));
  client.Close();
  thread.join();
  ::closesocket(listener);
}

// Real upstream: strict validation against the public GitHub mirror.
void RunUpstreamTlsTest() {
  std::string err;
  SOCKET socket = net::Dial("gh.example.com", 443, 10, 10, &err);
  if (socket == INVALID_SOCKET) {
    Check(false, "net::Dial gh.example.com:443", err);
    return;
  }
  Check(true, "net::Dial gh.example.com:443");
  tls::ClientStream client(socket, "gh.example.com", false, 10);
  if (!client.Handshake(10, &err)) {
    Check(false, "上游 TLS 握手 (严格证书校验)", err);
    client.Close();
    return;
  }
  Check(true, "上游 TLS 握手 (严格证书校验)");
  const std::string request = "HEAD / HTTP/1.1\r\nHost: gh.example.com\r\nConnection: close\r\n\r\n";
  if (!client.WriteAll(request.data(), static_cast<int>(request.size()), &err)) {
    Check(false, "上游 HTTPS 写入", err);
    client.Close();
    return;
  }
  std::string response;
  char buffer[4096];
  for (int i = 0; i < 32; ++i) {
    const int got = client.Read(buffer, sizeof(buffer), &err);
    if (got <= 0) break;
    response.append(buffer, static_cast<size_t>(got));
    if (response.find("\r\n\r\n") != std::string::npos) break;
  }
  Check(response.find("HTTP/1.") != std::string::npos, "上游 HTTPS 响应",
        response.empty() ? err : response.substr(0, 60));
  client.Close();
}

void RunCertStoreTests(gh::Log& log, const gh::Config& baseConfig) {
  gh::Config cfg = baseConfig;
  cfg.certStore = "user";
  cfg.stateDir = "tests/tmp/certs";
  std::string err;

  cert::LeafCert leaf;
  const bool haveLeaf = cert::AcquireLeaf(cfg, &leaf, &err);
  Check(haveLeaf, "cert::AcquireLeaf(user 存储)", haveLeaf ? "" : err);
  if (!haveLeaf) return;
  Check(leaf.ctx->pCertInfo->NotAfter.dwHighDateTime != 0, "叶证书有效");
  cert::FreeLeaf(&leaf);

  std::string caThumb;
  std::string leafThumb;
  std::string notAfter;
  std::string pem;
  std::string cer;
  const bool haveState = cert::ReadState(cfg, &caThumb, &leafThumb, &notAfter, &pem, &cer, &err);
  Check(haveState, "cert::ReadState", haveState ? "" : err);
  Check(caThumb.size() == 40, "状态文件 CA_THUMBPRINT 为 40 位十六进制", caThumb);
  Check(leafThumb.size() == 40, "状态文件 LEAF_THUMBPRINT 为 40 位十六进制", leafThumb);
  Check(win::FileExists(cer), "CA .cer 文件存在", cer);
  Check(win::FileExists(pem), "CA .pem 文件存在", pem);

  bool trusted = false;
  const bool trustKnown = cert::CaTrusted(cfg, &trusted, &err);
  Check(trustKnown, "cert::CaTrusted 可查询", trustKnown ? "" : err);
  Check(trustKnown && !trusted, "SkipTrust 模式下 CA 不在 Root（预期未受信任）");

  // User scope with a valid leaf must succeed without touching the CA trust.
  const bool ensured = cert::EnsureInstalled(cfg, ".", log, &err);
  Check(ensured, "cert::EnsureInstalled(user 模式已有叶证书) 快速成功", ensured ? "" : err);

  std::printf("状态文件: %s\n", (win::JoinPath(cfg.stateDir, "cert_state.txt")).c_str());
  std::printf("叶证书到期: %s\n", notAfter.c_str());
}

}  // namespace

int main() {
  std::string err;
  if (!net::Init(&err)) {
    std::printf("[FAIL] net::Init :: %s\n", err.c_str());
    return 1;
  }
  gh::Log log(false, "");

  gh::Config cfg;
  RunCertStoreTests(log, cfg);

  cert::LeafCert leaf;
  cfg.certStore = "user";
  cfg.stateDir = "tests/tmp/certs";
  if (!cert::AcquireLeaf(cfg, &leaf, &err)) {
    std::printf("[FAIL] 无法读取用户叶证书，跳过 TLS 测试: %s\n", err.c_str());
    ++g_failures;
  } else {
    SOCKET listener = INVALID_SOCKET;
    RunLocalTlsTest(leaf.ctx, &listener);
    RunLocalTlsRejectTest(leaf.ctx);
    if (listener != INVALID_SOCKET) ::closesocket(listener);
    cert::FreeLeaf(&leaf);
  }

  RunUpstreamTlsTest();

  net::Cleanup();
  if (g_failures == 0) {
    std::printf("TLS_SMOKE_OK\n");
    return 0;
  }
  std::printf("TLS_SMOKE_FAILED (%d)\n", g_failures);
  return 1;
}
