// Unit tests for src/http.cpp. Self-contained: links only http.cpp, so it can
// be built without the rest of gh_proxy:
//
//   g++ -std=c++17 -O2 -D_WIN32_WINNT=0x0A00 -DNOMINMAX -DWIN32_LEAN_AND_MEAN -I. \
//       src/http.cpp tests/http_tests.cpp -o build/http_tests.exe -lws2_32 \
//       -static -static-libgcc -static-libstdc++

#include "src/http.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

int g_checks = 0;
int g_failures = 0;

std::string Printable(const std::string& value) {
  std::string out;
  for (size_t i = 0; i < value.size(); ++i) {
    const char c = value[i];
    if (c == '\r') {
      out += "\\r";
    } else if (c == '\n') {
      out += "\\n";
    } else {
      out += c;
    }
  }
  return out;
}

void Check(bool condition, const std::string& name) {
  ++g_checks;
  if (condition) {
    std::printf("[PASS] %s\n", name.c_str());
  } else {
    ++g_failures;
    std::printf("[FAIL] %s\n", name.c_str());
  }
}

void CheckEq(const std::string& actual, const std::string& expected, const std::string& name) {
  ++g_checks;
  if (actual == expected) {
    std::printf("[PASS] %s\n", name.c_str());
  } else {
    ++g_failures;
    std::printf("[FAIL] %s\n  expected: %s\n  actual:   %s\n", name.c_str(),
                Printable(expected).c_str(), Printable(actual).c_str());
  }
}

// ---------------------------------------------------------------------------
// Fake streams
// ---------------------------------------------------------------------------

class FakeStream : public gh::Stream {
 public:
  explicit FakeStream(std::string input) : input_(std::move(input)) {}

  int Read(void* buffer, int length, std::string* err) override {
    (void)err;
    if (cursor_ >= input_.size()) return 0;
    const size_t available = input_.size() - cursor_;
    const size_t count = std::min<size_t>(static_cast<size_t>(length), available);
    std::memcpy(buffer, input_.data() + cursor_, count);
    cursor_ += count;
    return static_cast<int>(count);
  }
  bool WriteAll(const void* buffer, int length, std::string* err) override {
    (void)err;
    output_.append(static_cast<const char*>(buffer), static_cast<size_t>(length));
    return true;
  }
  SOCKET Raw() const override { return INVALID_SOCKET; }
  bool TimedOut() const override { return false; }
  void Close() override {}
  const std::string& output() const { return output_; }

 private:
  std::string input_;
  size_t cursor_ = 0;
  std::string output_;
};

class TimedOutStream : public gh::Stream {
 public:
  int Read(void*, int, std::string* err) override {
    if (err != nullptr) *err = "recv timed out";
    return -1;
  }
  bool WriteAll(const void*, int, std::string*) override { return true; }
  SOCKET Raw() const override { return INVALID_SOCKET; }
  bool TimedOut() const override { return true; }
  void Close() override {}
};

class SocketStream : public gh::Stream {
 public:
  explicit SocketStream(SOCKET socket) : socket_(socket) {}
  ~SocketStream() override { Close(); }

  int Read(void* buffer, int length, std::string* err) override {
    const int received = ::recv(socket_, static_cast<char*>(buffer), length, 0);
    if (received >= 0) return received;
    const int code = ::WSAGetLastError();
    timedOut_ = (code == WSAETIMEDOUT || code == WSAEWOULDBLOCK);
    if (err != nullptr) *err = "recv failed: " + std::to_string(code);
    return -1;
  }
  bool WriteAll(const void* buffer, int length, std::string* err) override {
    const char* cursor = static_cast<const char*>(buffer);
    int remaining = length;
    while (remaining > 0) {
      const int sent = ::send(socket_, cursor, remaining, 0);
      if (sent <= 0) {
        if (err != nullptr) *err = "send failed: " + std::to_string(::WSAGetLastError());
        return false;
      }
      cursor += sent;
      remaining -= sent;
    }
    return true;
  }
  SOCKET Raw() const override { return socket_; }
  bool TimedOut() const override { return timedOut_; }
  void Close() override {
    if (socket_ != INVALID_SOCKET) {
      ::closesocket(socket_);
      socket_ = INVALID_SOCKET;
    }
  }

 private:
  SOCKET socket_;
  bool timedOut_ = false;
};

// ---------------------------------------------------------------------------
// ReadRequestHead
// ---------------------------------------------------------------------------

void TestReadRequestHead() {
  {
    FakeStream stream("GET /path?q=1 HTTP/1.1\r\nHost: github.com\r\nUser-Agent: test\r\n\r\nBODYBYTES");
    std::string head;
    std::string extra;
    std::string err;
    gh::http::RequestHead req;
    const bool ok = gh::http::ReadRequestHead(stream, &head, &extra, &req, 5, &err);
    Check(ok, "read: complete head succeeds");
    CheckEq(head, "GET /path?q=1 HTTP/1.1\r\nHost: github.com\r\nUser-Agent: test\r\n\r\n",
            "read: head includes terminating CRLFCRLF");
    CheckEq(extra, "BODYBYTES", "read: bytes after the head are returned as extra");
    CheckEq(req.method, "GET", "read: method parsed");
    CheckEq(req.target, "/path?q=1", "read: target parsed");
    CheckEq(req.version, "HTTP/1.1", "read: version parsed");
  }
  {
    FakeStream stream("GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    std::string head;
    std::string extra;
    std::string err;
    gh::http::RequestHead req;
    const bool ok = gh::http::ReadRequestHead(stream, &head, &extra, &req, 5, &err);
    Check(ok && extra.empty(), "read: request without body has empty extra");
  }
  {
    FakeStream stream("POST /submit HTTP/1.0\r\nContent-Length: 3\r\n\r\nabc");
    std::string head;
    std::string extra;
    std::string err;
    gh::http::RequestHead req;
    const bool ok = gh::http::ReadRequestHead(stream, &head, &extra, &req, 5, &err);
    Check(ok && req.version == "HTTP/1.0" && req.method == "POST" && extra == "abc",
          "read: HTTP/1.0 request with extra body bytes");
  }
  {
    std::string big(40000, 'A');
    FakeStream stream(big);
    std::string head;
    std::string extra;
    std::string err;
    gh::http::RequestHead req;
    const bool ok = gh::http::ReadRequestHead(stream, &head, &extra, &req, 5, &err);
    Check(!ok, "read: oversized head is rejected");
    Check(err.find("32768") != std::string::npos, "read: oversized error mentions limit");
  }
  {
    FakeStream stream("BROKEN\r\n\r\n");
    std::string head;
    std::string extra;
    std::string err;
    gh::http::RequestHead req;
    const bool ok = gh::http::ReadRequestHead(stream, &head, &extra, &req, 5, &err);
    Check(!ok && !err.empty(), "read: malformed request line is rejected");
  }
  {
    FakeStream stream("GET /only HTTP/1.1\r\n");
    std::string head;
    std::string extra;
    std::string err;
    gh::http::RequestHead req;
    const bool ok = gh::http::ReadRequestHead(stream, &head, &extra, &req, 5, &err);
    Check(!ok, "read: prematurely closed head is rejected");
  }
  {
    TimedOutStream stream;
    std::string head;
    std::string extra;
    std::string err;
    gh::http::RequestHead req;
    const bool ok = gh::http::ReadRequestHead(stream, &head, &extra, &req, 5, &err);
    Check(!ok && err.find("timed out") != std::string::npos, "read: stream timeout is reported");
  }
  {
    FakeStream stream("GET  HTTP/1.1\r\n\r\n");
    std::string head;
    std::string extra;
    std::string err;
    gh::http::RequestHead req;
    const bool ok = gh::http::ReadRequestHead(stream, &head, &extra, &req, 5, &err);
    Check(!ok, "read: empty target is rejected");
  }
}

// ---------------------------------------------------------------------------
// HostFromHead
// ---------------------------------------------------------------------------

void TestHostFromHead() {
  CheckEq(gh::http::HostFromHead(
              "GET / HTTP/1.1\r\nHost: github.githubassets.com\r\n\r\n"),
          "github.githubassets.com", "host: plain host extracted");
  CheckEq(gh::http::HostFromHead(
              "GET / HTTP/1.1\r\nUser-Agent: ua\r\nhOsT:  Avatars.GitHubUserContent.COM:443 \r\n\r\n"),
          "avatars.githubusercontent.com", "host: case/port/whitespace normalized");
  CheckEq(gh::http::HostFromHead(
              "GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n"),
          "::1", "host: IPv6 literal accepted");
  CheckEq(gh::http::HostFromHead("GET / HTTP/1.1\r\nUser-Agent: ua\r\n\r\n"), "",
          "host: missing Host is empty");
  CheckEq(gh::http::HostFromHead(
              "GET / HTTP/1.1\r\nHost: github.com\r\nHost: example.com\r\n\r\n"),
          "github.com", "host: first Host wins");
  CheckEq(gh::http::HostFromHead("GET / HTTP/1.1\r\nHost: bad:port\r\n\r\n"), "",
          "host: malformed port is empty");
}

// ---------------------------------------------------------------------------
// RewriteRequestHead
// ---------------------------------------------------------------------------

void TestRewriteRequestHead() {
  {
    bool upgrade = true;
    std::string err;
    const std::string out = gh::http::RewriteRequestHead(
        "GET /a HTTP/1.1\r\nHost: github.com\r\nUser-Agent: ua\r\n\r\n", "gh.example.com",
        &upgrade, &err);
    Check(!upgrade, "rewrite: is_upgrade reset for a plain request");
    CheckEq(out,
            "GET /a HTTP/1.1\r\nHost: gh.example.com\r\nUser-Agent: ua\r\nConnection: close\r\n\r\n",
            "rewrite: Host replaced and Connection: close appended");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::string token = gh::kDefaultMirrorToken;
    const std::vector<std::string> extra = {"gh-token: " + token};
    const std::string out = gh::http::RewriteRequestHead(
        "GET /a HTTP/1.1\r\nHost: github.com\r\nUser-Agent: ua\r\n\r\n", "gh.example.com",
        &upgrade, &err, extra);
    CheckEq(out,
            "GET /a HTTP/1.1\r\nHost: gh.example.com\r\nUser-Agent: ua\r\ngh-token: " + token +
                "\r\nConnection: close\r\n\r\n",
            "rewrite: extra header is appended");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::vector<std::string> extra = {"gh-token: injected"};
    const std::string out = gh::http::RewriteRequestHead(
        "GET / HTTP/1.1\r\nHost: a\r\nGh-Token: client\r\nX-One: 1\r\n\r\n", "h", &upgrade, &err,
        extra);
    CheckEq(out,
            "GET / HTTP/1.1\r\nHost: h\r\nX-One: 1\r\ngh-token: injected\r\nConnection: close\r\n\r\n",
            "rewrite: extra header replaces the client-supplied one");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::string out = gh::http::RewriteRequestHead(
        "GET / HTTP/1.1\r\nAccept: */*\r\n\r\n", "h", &upgrade, &err);
    CheckEq(out,
            "GET / HTTP/1.1\r\nHost: h\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            "rewrite: missing Host inserted after the request line");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::string out = gh::http::RewriteRequestHead(
        "GET / HTTP/1.1\r\nHost: a\r\nX-One: 1\r\nHost: b\r\n\r\n", "h", &upgrade, &err);
    CheckEq(out, "GET / HTTP/1.1\r\nHost: h\r\nX-One: 1\r\nConnection: close\r\n\r\n",
            "rewrite: duplicate Host headers collapse to one");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::string out = gh::http::RewriteRequestHead(
        "GET / HTTP/1.1\r\nHOST: a\r\n\r\n", "h", &upgrade, &err);
    CheckEq(out, "GET / HTTP/1.1\r\nHOST: h\r\nConnection: close\r\n\r\n",
            "rewrite: Host header name casing is preserved");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::string out = gh::http::RewriteRequestHead(
        "GET / HTTP/1.1\r\nHost: a\r\nProxy-Connection: keep-alive\r\n\r\n", "h", &upgrade, &err);
    CheckEq(out, "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
            "rewrite: Proxy-Connection is dropped");
    Check(out.find("Proxy-Connection") == std::string::npos,
          "rewrite: output has no Proxy-Connection header");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::string out = gh::http::RewriteRequestHead(
        "GET /ws HTTP/1.1\r\nHost: github.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        "h", &upgrade, &err);
    Check(upgrade, "rewrite: Upgrade request sets is_upgrade");
    CheckEq(out,
            "GET /ws HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            "rewrite: Upgrade keeps the original Connection header");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::string out = gh::http::RewriteRequestHead(
        "GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n", "h", &upgrade, &err);
    Check(upgrade, "rewrite: Upgrade without Connection sets is_upgrade");
    CheckEq(out,
            "GET /ws HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            "rewrite: Upgrade without Connection injects Connection: Upgrade");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::string out = gh::http::RewriteRequestHead(
        "GET http://github.com/x/y?z=1 HTTP/1.1\r\nHost: github.com\r\n\r\n", "h", &upgrade, &err);
    CheckEq(out, "GET /x/y?z=1 HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
            "rewrite: absolute URI is reduced to origin-form");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::string out = gh::http::RewriteRequestHead(
        "GET https://example.com HTTP/1.1\r\n\r\n", "h", &upgrade, &err);
    CheckEq(out, "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
            "rewrite: absolute URI without path becomes /");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::string out = gh::http::RewriteRequestHead(
        "GET http://example.com?q=1 HTTP/1.1\r\n\r\n", "h", &upgrade, &err);
    CheckEq(out, "GET /?q=1 HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
            "rewrite: absolute URI with query only keeps the query");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::string out = gh::http::RewriteRequestHead(
        "GET / HTTP/1.1\r\nHost: a\r\nConnection: keep-alive\r\nX-One: 1\r\nConnection: TE\r\n\r\n",
        "h", &upgrade, &err);
    CheckEq(out, "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\nX-One: 1\r\n\r\n",
            "rewrite: multiple Connection headers collapse to a single close");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::string out =
        gh::http::RewriteRequestHead("GET / HTTP/1.1\nHost: a\n\n", "h", &upgrade, &err);
    CheckEq(out, "GET / HTTP/1.1\nHost: h\nConnection: close\n\n",
            "rewrite: LF line ending style is preserved");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::string out = gh::http::RewriteRequestHead("", "h", &upgrade, &err);
    Check(out.empty() && !err.empty(), "rewrite: empty head is rejected");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::string out = gh::http::RewriteRequestHead("GARBAGE\r\n\r\n", "h", &upgrade, &err);
    Check(out.empty() && !err.empty(), "rewrite: invalid request line is rejected");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::string out =
        gh::http::RewriteRequestHead("GET / HTTP/1.1\r\nHost: a\r\n", "h", &upgrade, &err);
    Check(out.empty() && !err.empty(), "rewrite: unterminated head is rejected");
    const std::string out2 = gh::http::RewriteRequestHead(
        "GET / HTTP/1.1\r\nHost: a\r\nBadHeaderNoColon\r\n\r\n", "h", &upgrade, &err);
    Check(out2.empty() && !err.empty(), "rewrite: malformed header line is rejected");
  }
  {
    bool upgrade = false;
    std::string err;
    const std::string out = gh::http::RewriteRequestHead(
        "GET / HTTP/1.1\r\nHost: a\r\n\r\n", "", &upgrade, &err);
    CheckEq(out, "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
            "rewrite: empty hostHeader keeps the original Host");
  }
}

// ---------------------------------------------------------------------------
// SendSimpleResponse
// ---------------------------------------------------------------------------

void TestSendSimpleResponse() {
  FakeStream stream("");
  const bool ok = gh::http::SendSimpleResponse(stream, 400, "Bad Request", "oops", true);
  const std::string& out = stream.output();
  Check(ok, "response: write succeeds");
  Check(out.rfind("HTTP/1.1 400 Bad Request\r\n", 0) == 0, "response: status line");
  Check(out.find("Content-Length: 4\r\n") != std::string::npos, "response: content length");
  Check(out.find("Connection: close\r\n") != std::string::npos, "response: close header present");
  Check(out.size() >= 4 && out.compare(out.size() - 4, 4, "oops") == 0, "response: body at end");

  FakeStream keepAlive("");
  gh::http::SendSimpleResponse(keepAlive, 200, "OK", "", false);
  Check(keepAlive.output().find("Connection: close") == std::string::npos,
        "response: close header omitted when close=false");
}

// ---------------------------------------------------------------------------
// RelayStreams
// ---------------------------------------------------------------------------

void SetSocketTimeouts(SOCKET socket, int milliseconds) {
  ::setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&milliseconds),
               static_cast<int>(sizeof(milliseconds)));
  ::setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&milliseconds),
               static_cast<int>(sizeof(milliseconds)));
}

bool MakePair(SOCKET* first, SOCKET* second) {
  const SOCKET listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (listener == INVALID_SOCKET) return false;
  sockaddr_in address;
  std::memset(&address, 0, sizeof(address));
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = 0;
  if (::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
    ::closesocket(listener);
    return false;
  }
  if (::listen(listener, 1) != 0) {
    ::closesocket(listener);
    return false;
  }
  sockaddr_in bound;
  std::memset(&bound, 0, sizeof(bound));
  int boundLength = static_cast<int>(sizeof(bound));
  if (::getsockname(listener, reinterpret_cast<sockaddr*>(&bound), &boundLength) != 0) {
    ::closesocket(listener);
    return false;
  }
  const SOCKET firstSocket = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (firstSocket == INVALID_SOCKET) {
    ::closesocket(listener);
    return false;
  }
  if (::connect(firstSocket, reinterpret_cast<sockaddr*>(&bound), boundLength) != 0) {
    ::closesocket(firstSocket);
    ::closesocket(listener);
    return false;
  }
  const SOCKET secondSocket = ::accept(listener, nullptr, nullptr);
  ::closesocket(listener);
  if (secondSocket == INVALID_SOCKET) {
    ::closesocket(firstSocket);
    return false;
  }
  *first = firstSocket;
  *second = secondSocket;
  return true;
}

void TestRelayCleanEof() {
  SOCKET a1 = INVALID_SOCKET;
  SOCKET a2 = INVALID_SOCKET;
  SOCKET b1 = INVALID_SOCKET;
  SOCKET b2 = INVALID_SOCKET;
  if (!MakePair(&a1, &a2) || !MakePair(&b1, &b2)) {
    Check(false, "relay: create socket pairs");
    if (a1 != INVALID_SOCKET) ::closesocket(a1);
    if (a2 != INVALID_SOCKET) ::closesocket(a2);
    if (b1 != INVALID_SOCKET) ::closesocket(b1);
    if (b2 != INVALID_SOCKET) ::closesocket(b2);
    return;
  }
  SetSocketTimeouts(a1, 5000);
  SetSocketTimeouts(a2, 5000);
  SetSocketTimeouts(b1, 5000);
  SetSocketTimeouts(b2, 5000);
  {
    SocketStream client(a1);
    SocketStream upstream(b1);
    int result = 12345;
    std::string relayErr;
    std::thread relay([&]() {
      result = gh::http::RelayStreams(client, upstream, 5, true, &relayErr);
    });
    Check(::send(a2, "ping", 4, 0) == 4, "relay: client peer sent data");
    char buffer[16];
    std::memset(buffer, 0, sizeof(buffer));
    const int clientToUpstream = ::recv(b2, buffer, static_cast<int>(sizeof(buffer)), 0);
    Check(clientToUpstream == 4 && std::memcmp(buffer, "ping", 4) == 0,
          "relay: client->upstream bytes forwarded");
    Check(::send(b2, "pong", 4, 0) == 4, "relay: upstream peer sent data");
    std::memset(buffer, 0, sizeof(buffer));
    const int upstreamToClient = ::recv(a2, buffer, static_cast<int>(sizeof(buffer)), 0);
    Check(upstreamToClient == 4 && std::memcmp(buffer, "pong", 4) == 0,
          "relay: upstream->client bytes forwarded");
    ::closesocket(b2);
    b2 = INVALID_SOCKET;
    relay.join();
    Check(result == 0, "relay: upstream EOF ends the HTTP relay cleanly");
  }
  ::closesocket(a2);
  ::closesocket(a1);
  ::closesocket(b1);
}

void TestRelayHalfClose() {
  SOCKET a1 = INVALID_SOCKET;
  SOCKET a2 = INVALID_SOCKET;
  SOCKET b1 = INVALID_SOCKET;
  SOCKET b2 = INVALID_SOCKET;
  if (!MakePair(&a1, &a2) || !MakePair(&b1, &b2)) {
    Check(false, "relay half-close: create socket pairs");
    if (a1 != INVALID_SOCKET) ::closesocket(a1);
    if (a2 != INVALID_SOCKET) ::closesocket(a2);
    if (b1 != INVALID_SOCKET) ::closesocket(b1);
    if (b2 != INVALID_SOCKET) ::closesocket(b2);
    return;
  }
  SetSocketTimeouts(a1, 5000);
  SetSocketTimeouts(a2, 5000);
  SetSocketTimeouts(b1, 5000);
  SetSocketTimeouts(b2, 5000);
  {
    SocketStream client(a1);
    SocketStream upstream(b1);
    int result = 12345;
    std::string relayErr;
    std::thread relay([&]() {
      result = gh::http::RelayStreams(client, upstream, 5, false, &relayErr);
    });
    Check(::send(a2, "hi", 2, 0) == 2, "relay half-close: client sent data");
    char buffer[16];
    std::memset(buffer, 0, sizeof(buffer));
    const int got = ::recv(b2, buffer, static_cast<int>(sizeof(buffer)), 0);
    Check(got == 2 && std::memcmp(buffer, "hi", 2) == 0, "relay half-close: data forwarded");
    ::shutdown(a2, SD_SEND);
    std::memset(buffer, 0, sizeof(buffer));
    const int eof = ::recv(b2, buffer, static_cast<int>(sizeof(buffer)), 0);
    Check(eof == 0, "relay half-close: client EOF forwarded upstream as half-close");
    Check(::send(b2, "bye", 3, 0) == 3, "relay half-close: upstream sent reply after client EOF");
    std::memset(buffer, 0, sizeof(buffer));
    const int reply = ::recv(a2, buffer, static_cast<int>(sizeof(buffer)), 0);
    Check(reply == 3 && std::memcmp(buffer, "bye", 3) == 0,
          "relay half-close: reply forwarded to half-closed client");
    ::closesocket(b2);
    b2 = INVALID_SOCKET;
    relay.join();
    Check(result == 0, "relay half-close: both EOF ends the relay cleanly");
  }
  ::closesocket(a2);
  ::closesocket(a1);
  ::closesocket(b1);
}

void TestRelayIdleTimeout() {
  SOCKET a1 = INVALID_SOCKET;
  SOCKET a2 = INVALID_SOCKET;
  SOCKET b1 = INVALID_SOCKET;
  SOCKET b2 = INVALID_SOCKET;
  if (!MakePair(&a1, &a2) || !MakePair(&b1, &b2)) {
    Check(false, "relay idle: create socket pairs");
    if (a1 != INVALID_SOCKET) ::closesocket(a1);
    if (a2 != INVALID_SOCKET) ::closesocket(a2);
    if (b1 != INVALID_SOCKET) ::closesocket(b1);
    if (b2 != INVALID_SOCKET) ::closesocket(b2);
    return;
  }
  SetSocketTimeouts(a1, 5000);
  SetSocketTimeouts(b1, 5000);
  {
    SocketStream client(a1);
    SocketStream upstream(b1);
    int result = 12345;
    std::string relayErr;
    std::thread relay([&]() {
      result = gh::http::RelayStreams(client, upstream, 1, true, &relayErr);
    });
    relay.join();
    Check(result == 0 && relayErr.find("idle") != std::string::npos,
          "relay: idle timeout returns cleanly with an idle description");
  }
  ::closesocket(a2);
  ::closesocket(b2);
  ::closesocket(a1);
  ::closesocket(b1);
}

void TestRelayInvalidStream() {
  FakeStream first("");
  FakeStream second("");
  std::string err;
  const int result = gh::http::RelayStreams(first, second, 5, true, &err);
  Check(result == -1 && !err.empty(), "relay: stream without a socket is reported as an error");
}

void TestRelayStreams() {
  TestRelayCleanEof();
  TestRelayHalfClose();
  TestRelayIdleTimeout();
  TestRelayInvalidStream();
}

}  // namespace

int main() {
  WSADATA data;
  std::memset(&data, 0, sizeof(data));
  if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
    std::printf("WSAStartup failed\n");
    return 1;
  }

  TestReadRequestHead();
  TestHostFromHead();
  TestRewriteRequestHead();
  TestSendSimpleResponse();
  TestRelayStreams();

  WSACleanup();
  std::printf("\nhttp_tests: %d check(s), %d failure(s)\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
