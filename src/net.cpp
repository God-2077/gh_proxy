#include "net.h"

#include "win_util.h"

#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>

namespace net {
namespace {

std::string WsaErrorText(DWORD code) {
  std::string text = "WSA ";
  text += std::to_string(static_cast<unsigned long>(code));
  text += ": ";
  text += win::LastErrorText(code);
  return text;
}

std::string WsaLastErrorText() { return WsaErrorText(static_cast<DWORD>(::WSAGetLastError())); }

std::string GaiErrorText(int code) {
  const char* text = ::gai_strerrorA(code);
  if (text != nullptr && text[0] != '\0') return std::string(text);
  return "错误代码 " + std::to_string(code);
}

bool SendAll(SOCKET socket, const char* data, int length, std::string* err) {
  int offset = 0;
  while (offset < length) {
    int sent = ::send(socket, data + offset, length - offset, 0);
    if (sent == SOCKET_ERROR) {
      if (err != nullptr) *err = "send 失败: " + WsaLastErrorText();
      return false;
    }
    if (sent == 0) {
      if (err != nullptr) *err = "send 返回 0";
      return false;
    }
    offset += sent;
  }
  return true;
}

void SetIoTimeout(SOCKET socket, int ioTimeoutSec) {
  DWORD milliseconds = 0;
  if (ioTimeoutSec > 0) {
    milliseconds = static_cast<DWORD>(ioTimeoutSec) * 1000u;
  }
  ::setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&milliseconds),
               sizeof(milliseconds));
  ::setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&milliseconds),
               sizeof(milliseconds));
}

}  // namespace

bool Init(std::string* err) {
  WSADATA data{};
  int result = ::WSAStartup(MAKEWORD(2, 2), &data);
  if (result != 0) {
    if (err != nullptr) {
      *err = "WSAStartup 失败: " + WsaErrorText(static_cast<DWORD>(result));
    }
    return false;
  }
  return true;
}

void Cleanup() { ::WSACleanup(); }

SOCKET Dial(const std::string& host, uint16_t port, int connectTimeoutSec, int ioTimeoutSec,
            std::string* err) {
  std::string portText = std::to_string(static_cast<unsigned>(port));
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;

  addrinfo* result = nullptr;
  int lookup = ::getaddrinfo(host.c_str(), portText.c_str(), &hints, &result);
  if (lookup != 0) {
    if (err != nullptr) *err = "解析 " + host + " 失败: " + GaiErrorText(lookup);
    return INVALID_SOCKET;
  }

  int connectTimeout = connectTimeoutSec > 0 ? connectTimeoutSec : 1;
  std::string lastError;
  SOCKET connected = INVALID_SOCKET;
  for (addrinfo* entry = result; entry != nullptr; entry = entry->ai_next) {
    SOCKET socket = ::socket(entry->ai_family, entry->ai_socktype, entry->ai_protocol);
    if (socket == INVALID_SOCKET) {
      lastError = "创建套接字失败: " + WsaLastErrorText();
      continue;
    }

    u_long nonBlocking = 1;
    if (::ioctlsocket(socket, FIONBIO, &nonBlocking) != 0) {
      lastError = "设置非阻塞模式失败: " + WsaLastErrorText();
      ::closesocket(socket);
      continue;
    }

    bool ok = false;
    int connectResult = ::connect(socket, entry->ai_addr, static_cast<int>(entry->ai_addrlen));
    if (connectResult == 0) {
      ok = true;
    } else {
      int code = ::WSAGetLastError();
      if (code == WSAEWOULDBLOCK || code == WSAEINPROGRESS) {
        fd_set writeSet;
        FD_ZERO(&writeSet);
        FD_SET(socket, &writeSet);
        timeval timeout{};
        timeout.tv_sec = connectTimeout;
        timeout.tv_usec = 0;
        int selected = ::select(0, nullptr, &writeSet, nullptr, &timeout);
        if (selected > 0) {
          int socketError = 0;
          int length = static_cast<int>(sizeof(socketError));
          if (::getsockopt(socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&socketError),
                           &length) == 0) {
            if (socketError == 0) {
              ok = true;
            } else {
              lastError = "连接 " + host + ":" + portText + " 失败: " +
                          WsaErrorText(static_cast<DWORD>(socketError));
            }
          } else {
            lastError = "读取连接状态失败: " + WsaLastErrorText();
          }
        } else if (selected == 0) {
          lastError = "连接 " + host + ":" + portText + " 超时 (" +
                      std::to_string(connectTimeout) + " 秒)";
        } else {
          lastError = "select 失败: " + WsaLastErrorText();
        }
      } else {
        lastError = "连接 " + host + ":" + portText + " 失败: " +
                    WsaErrorText(static_cast<DWORD>(code));
      }
    }
    if (!ok) {
      ::closesocket(socket);
      continue;
    }

    nonBlocking = 0;
    ::ioctlsocket(socket, FIONBIO, &nonBlocking);
    SetIoTimeout(socket, ioTimeoutSec);
    BOOL noDelay = TRUE;
    ::setsockopt(socket, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&noDelay),
                 sizeof(noDelay));
    connected = socket;
    break;
  }

  ::freeaddrinfo(result);
  if (connected == INVALID_SOCKET) {
    if (err != nullptr) {
      *err = "无法连接 " + host + ":" + portText;
      if (!lastError.empty()) *err += ": " + lastError;
    }
  }
  return connected;
}

SOCKET ListenOn(const std::string& bindAddr, uint16_t port, std::string* err) {
  std::string portText = std::to_string(static_cast<unsigned>(port));
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  hints.ai_flags = AI_PASSIVE;

  addrinfo* result = nullptr;
  int lookup = ::getaddrinfo(bindAddr.empty() ? nullptr : bindAddr.c_str(), portText.c_str(),
                             &hints, &result);
  if (lookup != 0) {
    if (err != nullptr) {
      *err = "解析监听地址 " + (bindAddr.empty() ? std::string("0.0.0.0") : bindAddr) + ":" +
             portText + " 失败: " + GaiErrorText(lookup);
    }
    return INVALID_SOCKET;
  }

  std::string lastError;
  SOCKET listener = INVALID_SOCKET;
  for (addrinfo* entry = result; entry != nullptr; entry = entry->ai_next) {
    SOCKET socket = ::socket(entry->ai_family, entry->ai_socktype, entry->ai_protocol);
    if (socket == INVALID_SOCKET) {
      lastError = "创建套接字失败: " + WsaLastErrorText();
      continue;
    }
    BOOL exclusive = TRUE;
    ::setsockopt(socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                 reinterpret_cast<const char*>(&exclusive), sizeof(exclusive));
    if (::bind(socket, entry->ai_addr, static_cast<int>(entry->ai_addrlen)) != 0) {
      lastError = "bind 失败: " + WsaLastErrorText();
      ::closesocket(socket);
      continue;
    }
    if (::listen(socket, SOMAXCONN) != 0) {
      lastError = "listen 失败: " + WsaLastErrorText();
      ::closesocket(socket);
      continue;
    }
    listener = socket;
    break;
  }

  ::freeaddrinfo(result);
  if (listener == INVALID_SOCKET) {
    if (err != nullptr) {
      *err = "无法监听 " + (bindAddr.empty() ? std::string("0.0.0.0") : bindAddr) + ":" +
             portText;
      if (!lastError.empty()) *err += ": " + lastError;
    }
  }
  return listener;
}

int RelayRaw(SOCKET a, SOCKET b, int idleTimeoutSec, std::string* err) {
  const size_t kBufferSize = 32 * 1024;
  std::vector<char> buffer(kBufferSize);

  bool aReadOpen = true;
  bool bReadOpen = true;
  const ULONGLONG idleMilliseconds =
      idleTimeoutSec > 0 ? static_cast<ULONGLONG>(idleTimeoutSec) * 1000u : 0;
  ULONGLONG lastActivity = ::GetTickCount64();

  struct Direction {
    SOCKET source;
    SOCKET destination;
    bool* open;
  };

  while (aReadOpen || bReadOpen) {
    fd_set readSet;
    FD_ZERO(&readSet);
    if (aReadOpen) FD_SET(a, &readSet);
    if (bReadOpen) FD_SET(b, &readSet);

    timeval timeout{};
    timeval* timeoutPtr = nullptr;
    if (idleMilliseconds != 0) {
      ULONGLONG elapsed = ::GetTickCount64() - lastActivity;
      if (elapsed >= idleMilliseconds) {
        if (err != nullptr) {
          *err = "中继空闲超时 (" + std::to_string(idleTimeoutSec) + " 秒)";
        }
        return -1;
      }
      ULONGLONG remaining = idleMilliseconds - elapsed;
      timeout.tv_sec = static_cast<long>(remaining / 1000);
      timeout.tv_usec = static_cast<long>((remaining % 1000) * 1000);
      timeoutPtr = &timeout;
    }

    int selected = ::select(0, &readSet, nullptr, nullptr, timeoutPtr);
    if (selected == SOCKET_ERROR) {
      if (err != nullptr) *err = "select 失败: " + WsaLastErrorText();
      return -1;
    }
    if (selected == 0) continue;  // Re-check the idle deadline.

    Direction directions[2] = {{a, b, &aReadOpen}, {b, a, &bReadOpen}};
    bool progressed = false;
    for (const Direction& direction : directions) {
      if (!*direction.open) continue;
      if (!FD_ISSET(direction.source, &readSet)) continue;
      int received = ::recv(direction.source, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (received > 0) {
        if (!SendAll(direction.destination, buffer.data(), received, err)) return -1;
        progressed = true;
      } else if (received == 0) {
        *direction.open = false;
        ::shutdown(direction.destination, SD_SEND);
        progressed = true;
      } else {
        int code = ::WSAGetLastError();
        if (code == WSAEINTR) continue;
        if (err != nullptr) *err = "recv 失败: " + WsaErrorText(static_cast<DWORD>(code));
        return -1;
      }
    }
    if (progressed) lastActivity = ::GetTickCount64();
  }
  return 0;
}

PlainStream::PlainStream(SOCKET socket, int ioTimeoutSec) : socket_(socket) {
  if (socket_ != INVALID_SOCKET) SetIoTimeout(socket_, ioTimeoutSec);
}

PlainStream::~PlainStream() { Close(); }

int PlainStream::Read(void* buf, int len, std::string* err) {
  timedOut_ = false;
  if (socket_ == INVALID_SOCKET) {
    if (err != nullptr) *err = "套接字已关闭";
    return -1;
  }
  if (len <= 0) return 0;
  int received = ::recv(socket_, static_cast<char*>(buf), len, 0);
  if (received > 0) return received;
  if (received == 0) return 0;
  int code = ::WSAGetLastError();
  if (code == WSAETIMEDOUT || code == WSAEWOULDBLOCK) {
    timedOut_ = true;
    if (err != nullptr) *err = "timeout";
    return -1;
  }
  if (err != nullptr) *err = "recv 失败: " + WsaErrorText(static_cast<DWORD>(code));
  return -1;
}

bool PlainStream::WriteAll(const void* buf, int len, std::string* err) {
  if (socket_ == INVALID_SOCKET) {
    if (err != nullptr) *err = "套接字已关闭";
    return false;
  }
  if (len <= 0) return true;
  return SendAll(socket_, static_cast<const char*>(buf), len, err);
}

void PlainStream::Close() {
  if (socket_ == INVALID_SOCKET) return;
  ::closesocket(socket_);
  socket_ = INVALID_SOCKET;
}

}  // namespace net
