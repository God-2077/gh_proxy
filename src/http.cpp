#include "http.h"

#include <algorithm>
#include <cstring>

namespace gh::http {
namespace {

constexpr size_t kMaxRequestHead = 32768;
constexpr size_t kReadChunk = 8192;
constexpr int kDefaultIdleSec = 30;

bool IsTokenChar(unsigned char c) {
  if (c <= 0x20 || c >= 0x7f) return false;
  static const char kSeparators[] = "()<>@,;:\\\"/[]?={}";
  return std::strchr(kSeparators, static_cast<char>(c)) == nullptr;
}

bool IsToken(const std::string& text) {
  if (text.empty()) return false;
  for (size_t i = 0; i < text.size(); ++i) {
    if (!IsTokenChar(static_cast<unsigned char>(text[i]))) return false;
  }
  return true;
}

bool ParseRequestLine(const std::string& line, RequestHead* req, std::string* err) {
  const size_t firstSpace = line.find(' ');
  if (firstSpace == std::string::npos || firstSpace == 0) {
    *err = "malformed request line (missing method)";
    return false;
  }
  const size_t secondSpace = line.find(' ', firstSpace + 1);
  if (secondSpace == std::string::npos) {
    *err = "malformed request line (missing HTTP version)";
    return false;
  }
  req->method = line.substr(0, firstSpace);
  req->target = line.substr(firstSpace + 1, secondSpace - firstSpace - 1);
  req->version = line.substr(secondSpace + 1);
  if (!IsToken(req->method)) {
    *err = "malformed request line (invalid method token)";
    return false;
  }
  if (req->target.empty()) {
    *err = "malformed request line (empty request target)";
    return false;
  }
  if (req->version.size() < 8 || req->version.compare(0, 5, "HTTP/") != 0) {
    *err = "unsupported HTTP version: " + req->version;
    return false;
  }
  for (size_t i = 5; i < req->version.size(); ++i) {
    const char c = req->version[i];
    if (!((c >= '0' && c <= '9') || c == '.')) {
      *err = "malformed HTTP version: " + req->version;
      return false;
    }
  }
  return true;
}

// Temporarily applies SO_RCVTIMEO so the overall head read honours |timeoutSec|
// even when a single Read blocks longer than the remaining budget. The previous
// value is restored on destruction.
class ScopedRecvTimeout {
 public:
  explicit ScopedRecvTimeout(SOCKET socket) : socket_(socket) {
    int length = static_cast<int>(sizeof(original_));
    if (socket_ != INVALID_SOCKET &&
        getsockopt(socket_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&original_), &length) == 0) {
      haveOriginal_ = true;
    }
  }
  ~ScopedRecvTimeout() {
    if (haveOriginal_) {
      setsockopt(socket_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&original_),
                 static_cast<int>(sizeof(original_)));
    }
  }
  void Set(DWORD milliseconds) {
    if (socket_ == INVALID_SOCKET) return;
    setsockopt(socket_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&milliseconds),
               static_cast<int>(sizeof(milliseconds)));
  }

 private:
  SOCKET socket_;
  DWORD original_ = 0;
  bool haveOriginal_ = false;
};

bool SplitHeaderLine(const std::string& line, std::string* name, std::string* value) {
  const size_t colon = line.find(':');
  if (colon == std::string::npos || colon == 0) return false;
  *name = Trim(line.substr(0, colon));
  if (!IsToken(*name)) return false;
  *value = Trim(line.substr(colon + 1));
  return true;
}

// True when |name| is overridden by one of the extra header lines, so the
// client-supplied header must be dropped in favour of the injected one.
bool IsExtraHeaderName(const std::string& name, const std::vector<std::string>& extraHeaders) {
  for (size_t i = 0; i < extraHeaders.size(); ++i) {
    std::string extraName;
    std::string extraValue;
    if (SplitHeaderLine(extraHeaders[i], &extraName, &extraValue) &&
        IEquals(extraName, name)) {
      return true;
    }
  }
  return false;
}

// Rewrites an absolute-form target ("http://host/path?q=1") to origin-form
// ("/path?q=1"). Other targets are returned unchanged.
std::string NormalizeTarget(const std::string& target) {
  const size_t schemeEnd = target.find("://");
  if (schemeEnd == std::string::npos || schemeEnd == 0) return target;
  bool schemeValid = true;
  for (size_t i = 0; i < schemeEnd; ++i) {
    const char c = target[i];
    const bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    const bool digit = c >= '0' && c <= '9';
    const bool symbol = c == '+' || c == '-' || c == '.';
    if (!alpha && !(i > 0 && (digit || symbol))) {
      schemeValid = false;
      break;
    }
  }
  if (!schemeValid) return target;
  const size_t authorityStart = schemeEnd + 3;
  const size_t pathStart = target.find_first_of("/?", authorityStart);
  if (pathStart == std::string::npos) return "/";
  if (target[pathStart] == '?') return "/" + target.substr(pathStart);
  return target.substr(pathStart);
}

// Splits |head| into lines, detects the line ending style and verifies that a
// terminating empty line is present.
bool SplitHeadLines(const std::string& head, std::vector<std::string>* lines, std::string* eol,
                    std::string* err) {
  lines->clear();
  *eol = head.find('\r') != std::string::npos ? "\r\n" : "\n";
  std::string current;
  for (size_t i = 0; i < head.size(); ++i) {
    const char c = head[i];
    if (c == '\n') {
      if (!current.empty() && current.back() == '\r') current.pop_back();
      lines->push_back(current);
      current.clear();
    } else {
      current.push_back(c);
    }
  }
  if (!current.empty()) {
    *err = "request head does not end with a line break";
    return false;
  }
  if (lines->size() < 2 || !lines->back().empty()) {
    *err = "request head is not terminated by an empty line";
    return false;
  }
  return true;
}

}  // namespace

bool ReadRequestHead(Stream& client, std::string* head, std::string* extra,
                     RequestHead* req, int timeoutSec, std::string* err) {
  std::string localErr;
  if (err == nullptr) err = &localErr;
  err->clear();
  if (head == nullptr || extra == nullptr || req == nullptr) {
    if (err != &localErr) *err = "ReadRequestHead: null output argument";
    return false;
  }
  head->clear();
  extra->clear();
  *req = RequestHead();

  const ULONGLONG startMs = GetTickCount64();
  const ULONGLONG budgetMs =
      timeoutSec > 0 ? static_cast<ULONGLONG>(timeoutSec) * 1000ULL : 0ULL;
  ScopedRecvTimeout recvTimeout(client.Raw());

  std::string buffer;
  buffer.reserve(4096);
  for (;;) {
    const size_t terminator = buffer.find("\r\n\r\n");
    if (terminator != std::string::npos) {
      const size_t headLength = terminator + 4;
      const size_t lineEnd = buffer.find('\n');
      std::string requestLine = buffer.substr(0, lineEnd == std::string::npos ? headLength : lineEnd);
      while (!requestLine.empty() && (requestLine.back() == '\r' || requestLine.back() == '\n')) {
        requestLine.pop_back();
      }
      if (!ParseRequestLine(requestLine, req, err)) return false;
      *head = buffer.substr(0, headLength);
      *extra = buffer.substr(headLength);
      return true;
    }
    if (buffer.size() >= kMaxRequestHead) {
      *err = "request head exceeds " + std::to_string(kMaxRequestHead) + " bytes";
      return false;
    }
    if (budgetMs > 0) {
      const ULONGLONG elapsed = GetTickCount64() - startMs;
      if (elapsed >= budgetMs) {
        *err = "timed out reading request head after " + std::to_string(timeoutSec) + "s";
        return false;
      }
      const ULONGLONG remaining = budgetMs - elapsed;
      recvTimeout.Set(static_cast<DWORD>(remaining > 0xffffffffULL ? 0xffffffffULL : remaining));
    }
    const size_t want = std::min(kReadChunk, kMaxRequestHead - buffer.size());
    char chunk[kReadChunk];
    const int received = client.Read(chunk, static_cast<int>(want), err);
    if (received > 0) {
      buffer.append(chunk, static_cast<size_t>(received));
      continue;
    }
    if (received == 0) {
      *err = "connection closed before the request head was complete";
      return false;
    }
    if (client.TimedOut()) {
      *err = "timed out waiting for the request head";
      return false;
    }
    if (err->empty()) *err = "error while reading the request head";
    return false;
  }
}

std::string HostFromHead(const std::string& head) {
  std::vector<std::string> lines;
  std::string eol;
  std::string splitErr;
  if (!SplitHeadLines(head, &lines, &eol, &splitErr)) return std::string();
  for (size_t i = 1; i + 1 < lines.size(); ++i) {
    std::string name;
    std::string value;
    if (!SplitHeaderLine(lines[i], &name, &value)) continue;
    if (!IEquals(name, "Host")) continue;
    std::string host;
    uint16_t port = 0;
    if (!SplitHostPort(value, &host, &port)) return std::string();
    return ToLower(host);
  }
  return std::string();
}

std::string RewriteRequestHead(const std::string& head, const std::string& hostHeader,
                               bool* is_upgrade, std::string* err,
                               const std::vector<std::string>& extraHeaders) {
  std::string localErr;
  if (err == nullptr) err = &localErr;
  err->clear();
  bool localUpgrade = false;
  if (is_upgrade == nullptr) is_upgrade = &localUpgrade;
  *is_upgrade = false;

  std::vector<std::string> lines;
  std::string eol;
  if (!SplitHeadLines(head, &lines, &eol, err)) return std::string();

  RequestHead req;
  if (!ParseRequestLine(lines[0], &req, err)) return std::string();

  // Detect Upgrade first: the Upgrade header usually follows the Connection
  // header, and we must not turn the Connection header into "close" before we
  // know about it.
  bool upgrade = false;
  for (size_t i = 1; i + 1 < lines.size(); ++i) {
    std::string name;
    std::string value;
    if (!SplitHeaderLine(lines[i], &name, &value)) continue;
    if (IEquals(name, "Upgrade") && !value.empty()) {
      upgrade = true;
      break;
    }
  }

  std::vector<std::string> headers;
  bool hostSeen = false;
  bool connectionSeen = false;
  bool closeConnectionWritten = false;
  for (size_t i = 1; i + 1 < lines.size(); ++i) {
    const std::string& line = lines[i];
    std::string name;
    std::string value;
    if (!SplitHeaderLine(line, &name, &value)) {
      *err = "malformed header line: " + line;
      return std::string();
    }
    if (IEquals(name, "Host")) {
      if (!hostSeen) {
        hostSeen = true;
        if (hostHeader.empty()) {
          headers.push_back(line);
        } else {
          headers.push_back(line.substr(0, line.find(':')) + ": " + hostHeader);
        }
      }
      continue;
    }
    if (IEquals(name, "Proxy-Connection")) continue;
    if (IsExtraHeaderName(name, extraHeaders)) continue;
    if (IEquals(name, "Connection")) {
      connectionSeen = true;
      if (upgrade) {
        headers.push_back(line);
      } else if (!closeConnectionWritten) {
        closeConnectionWritten = true;
        headers.push_back("Connection: close");
      }
      continue;
    }
    headers.push_back(line);
  }

  if (!hostSeen && !hostHeader.empty()) {
    headers.insert(headers.begin(), "Host: " + hostHeader);
  }
  for (size_t i = 0; i < extraHeaders.size(); ++i) {
    if (!extraHeaders[i].empty()) headers.push_back(extraHeaders[i]);
  }
  if (upgrade) {
    if (!connectionSeen) headers.push_back("Connection: Upgrade");
  } else if (!closeConnectionWritten) {
    headers.push_back("Connection: close");
  }

  std::string result;
  result += req.method;
  result += ' ';
  result += NormalizeTarget(req.target);
  result += ' ';
  result += req.version;
  result += eol;
  for (size_t i = 0; i < headers.size(); ++i) {
    result += headers[i];
    result += eol;
  }
  result += eol;
  *is_upgrade = upgrade;
  return result;
}

int RelayStreams(Stream& client, Stream& upstream, int idleSec, bool close_on_upstream_eof,
                 std::string* err) {
  std::string localErr;
  if (err == nullptr) err = &localErr;
  err->clear();
  const int seconds = idleSec > 0 ? idleSec : kDefaultIdleSec;
  std::vector<char> buffer(32768);
  bool clientEof = false;
  bool upstreamEof = false;
  for (;;) {
    if (clientEof && upstreamEof) return 0;

    fd_set readfds;
    FD_ZERO(&readfds);
    if (!clientEof) {
      const SOCKET raw = client.Raw();
      if (raw == INVALID_SOCKET) {
        *err = "relay: client stream has no socket";
        return -1;
      }
      FD_SET(raw, &readfds);
    }
    if (!upstreamEof) {
      const SOCKET raw = upstream.Raw();
      if (raw == INVALID_SOCKET) {
        *err = "relay: upstream stream has no socket";
        return -1;
      }
      FD_SET(raw, &readfds);
    }

    timeval timeout;
    timeout.tv_sec = seconds;
    timeout.tv_usec = 0;
    const int ready = select(0, &readfds, nullptr, nullptr, &timeout);
    if (ready == SOCKET_ERROR) {
      const int code = WSAGetLastError();
      if (code == WSAEINTR) continue;
      *err = "relay: select failed (wsa=" + std::to_string(code) + ")";
      return -1;
    }
    if (ready == 0) {
      *err = "relay idle timeout after " + std::to_string(seconds) + "s";
      return 0;
    }

    if (!clientEof && FD_ISSET(client.Raw(), &readfds)) {
      std::string readErr;
      const int received = client.Read(buffer.data(), static_cast<int>(buffer.size()), &readErr);
      if (received > 0) {
        std::string writeErr;
        if (!upstream.WriteAll(buffer.data(), received, &writeErr)) {
          *err = "relay: write to upstream failed: " + writeErr;
          return -1;
        }
      } else if (received == 0) {
        clientEof = true;
        shutdown(upstream.Raw(), SD_SEND);
      } else {
        if (client.TimedOut()) {
          *err = "relay idle timeout waiting for client";
          return 0;
        }
        *err = "relay: read from client failed: " + readErr;
        return -1;
      }
    }

    if (!upstreamEof && FD_ISSET(upstream.Raw(), &readfds)) {
      std::string readErr;
      const int received = upstream.Read(buffer.data(), static_cast<int>(buffer.size()), &readErr);
      if (received > 0) {
        std::string writeErr;
        if (!client.WriteAll(buffer.data(), received, &writeErr)) {
          *err = "relay: write to client failed: " + writeErr;
          return -1;
        }
      } else if (received == 0) {
        upstreamEof = true;
        if (close_on_upstream_eof) return 0;
        shutdown(client.Raw(), SD_SEND);
      } else {
        if (upstream.TimedOut()) {
          *err = "relay idle timeout waiting for upstream";
          return 0;
        }
        *err = "relay: read from upstream failed: " + readErr;
        return -1;
      }
    }
  }
}

bool SendSimpleResponse(Stream& client, int code, const char* reason, const std::string& body,
                        bool close) {
  std::string response = "HTTP/1.1 " + std::to_string(code) + " ";
  response += (reason != nullptr && *reason != 0) ? std::string(reason) : std::string("Error");
  response += "\r\nContent-Type: text/plain; charset=utf-8\r\n";
  response += "Content-Length: " + std::to_string(body.size()) + "\r\n";
  if (close) response += "Connection: close\r\n";
  response += "\r\n";
  response += body;
  std::string writeErr;
  return client.WriteAll(response.data(), static_cast<int>(response.size()), &writeErr);
}

}  // namespace gh::http
