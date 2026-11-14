#include "dns.h"

#include "win_util.h"

#include <iphlpapi.h>
#include <windns.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <map>
#include <mutex>
#include <vector>

namespace dns {
namespace {

constexpr DWORD kDnsReceiveTimeoutMs = 1500;
constexpr int kQueryAttempts = 3;  // Initial query plus two retries.
constexpr ULONGLONG kCacheTtlMs = 5ull * 60ull * 1000ull;
constexpr size_t kMaxResponseBytes = 4096;
constexpr uint16_t kTypeA = 1;
constexpr uint16_t kClassIn = 1;

struct CacheEntry {
  ULONGLONG expiresAt = 0;
  std::vector<std::string> addresses;
};

std::mutex g_cacheMutex;
std::map<std::string, CacheEntry> g_cache;

struct DnsServer {
  sockaddr_storage address{};
  int length = 0;
  int family = AF_UNSPEC;
};

// WSAStartup is reference counted, so a nested pair is safe even when net::Init
// already ran (and WSACleanup must then not tear down the process-wide state).
class WinsockScope {
 public:
  WinsockScope() {
    WSADATA data{};
    ok_ = ::WSAStartup(MAKEWORD(2, 2), &data) == 0;
  }
  ~WinsockScope() {
    if (ok_) ::WSACleanup();
  }
  bool ok() const { return ok_; }

 private:
  bool ok_ = false;
};

std::string NormalizeHost(const std::string& host) {
  std::string value = gh::Trim(host);
  while (!value.empty() && value.back() == '.') value.pop_back();
  return gh::ToLower(value);
}

bool ValidHostName(const std::string& host) {
  if (host.empty() || host.size() > 253) return false;
  size_t labelLength = 0;
  for (char c : host) {
    if (c == '.') {
      if (labelLength == 0) return false;
      labelLength = 0;
    } else {
      ++labelLength;
      if (labelLength > 63) return false;
    }
  }
  return labelLength != 0;
}

uint16_t NextQueryId() {
  static std::atomic<uint32_t> counter{0};
  uint32_t value = static_cast<uint32_t>(::GetTickCount64());
  value ^= counter.fetch_add(0x9E3779B9u);
  value ^= static_cast<uint32_t>(::GetCurrentThreadId()) << 8;
  value ^= value >> 16;
  value *= 0x7FEB352Du;
  value ^= value >> 15;
  return static_cast<uint16_t>(value & 0xFFFFu);
}

bool BuildQuery(const std::string& host, uint16_t id, std::vector<uint8_t>* packet) {
  std::vector<uint8_t> data;
  data.reserve(host.size() + 18);
  data.push_back(static_cast<uint8_t>((id >> 8) & 0xFF));
  data.push_back(static_cast<uint8_t>(id & 0xFF));
  data.push_back(0x01);  // RD
  data.push_back(0x00);  // TC|AA|OPCODE|RA|Z|RCODE = 0
  data.push_back(0x00);
  data.push_back(0x01);  // QDCOUNT = 1
  for (int i = 0; i < 6; ++i) data.push_back(0x00);  // AN, NS, AR = 0

  size_t position = 0;
  while (position < host.size()) {
    size_t dot = host.find('.', position);
    size_t labelLength = (dot == std::string::npos ? host.size() : dot) - position;
    if (labelLength == 0 || labelLength > 63) return false;
    data.push_back(static_cast<uint8_t>(labelLength));
    for (size_t i = 0; i < labelLength; ++i) {
      data.push_back(static_cast<uint8_t>(host[position + i]));
    }
    position += labelLength + 1;
  }
  data.push_back(0x00);  // Root label.
  data.push_back(0x00);
  data.push_back(0x01);  // QTYPE = A
  data.push_back(0x00);
  data.push_back(0x01);  // QCLASS = IN
  *packet = std::move(data);
  return true;
}

// Skips a (possibly compressed) DNS name and advances |position| past it.
bool SkipName(const uint8_t* data, size_t size, size_t* position) {
  size_t cursor = *position;
  for (;;) {
    if (cursor >= size) return false;
    uint8_t length = data[cursor];
    if (length == 0) {
      ++cursor;
      break;
    }
    if ((length & 0xC0) == 0xC0) {
      if (cursor + 1 >= size) return false;
      cursor += 2;
      break;
    }
    if ((length & 0xC0) != 0) return false;
    cursor += 1 + static_cast<size_t>(length);
    if (cursor > size) return false;
  }
  *position = cursor;
  return true;
}

void AddUnique(std::vector<std::string>* addresses, const std::string& address) {
  if (std::find(addresses->begin(), addresses->end(), address) == addresses->end()) {
    addresses->push_back(address);
  }
}

bool ParseResponse(const uint8_t* data, size_t size, uint16_t expectedId,
                   std::vector<std::string>* addresses) {
  if (size < 12) return false;
  uint16_t id = static_cast<uint16_t>((data[0] << 8) | data[1]);
  if (id != expectedId) return false;
  uint16_t flags = static_cast<uint16_t>((data[2] << 8) | data[3]);
  if ((flags & 0x8000) == 0) return false;  // Not a response.
  if ((flags & 0x000F) != 0) return false;  // RCODE != NOERROR.

  uint16_t questionCount = static_cast<uint16_t>((data[4] << 8) | data[5]);
  uint16_t answerCount = static_cast<uint16_t>((data[6] << 8) | data[7]);
  size_t position = 12;
  for (uint16_t i = 0; i < questionCount; ++i) {
    if (!SkipName(data, size, &position)) return false;
    if (position + 4 > size) return false;
    position += 4;
  }

  std::vector<std::string> found;
  for (uint16_t i = 0; i < answerCount; ++i) {
    if (!SkipName(data, size, &position)) return false;
    if (position + 10 > size) return false;
    uint16_t type = static_cast<uint16_t>((data[position] << 8) | data[position + 1]);
    uint16_t klass = static_cast<uint16_t>((data[position + 2] << 8) | data[position + 3]);
    uint16_t dataLength =
        static_cast<uint16_t>((data[position + 8] << 8) | data[position + 9]);
    position += 10;
    if (position + dataLength > size) return false;
    if (type == kTypeA && klass == kClassIn && dataLength == 4) {
      in_addr address{};
      std::memcpy(&address, data + position, 4);
      char text[INET_ADDRSTRLEN] = {};
      if (::InetNtopA(AF_INET, &address, text, sizeof(text)) != nullptr) {
        AddUnique(&found, std::string(text));
      }
    }
    position += dataLength;
  }
  if (addresses != nullptr) *addresses = std::move(found);
  return true;
}

bool SameServer(const DnsServer& left, const DnsServer& right) {
  if (left.family != right.family) return false;
  if (left.family == AF_INET) {
    const sockaddr_in* a = reinterpret_cast<const sockaddr_in*>(&left.address);
    const sockaddr_in* b = reinterpret_cast<const sockaddr_in*>(&right.address);
    return std::memcmp(&a->sin_addr, &b->sin_addr, sizeof(a->sin_addr)) == 0;
  }
  if (left.family == AF_INET6) {
    const sockaddr_in6* a = reinterpret_cast<const sockaddr_in6*>(&left.address);
    const sockaddr_in6* b = reinterpret_cast<const sockaddr_in6*>(&right.address);
    return std::memcmp(&a->sin6_addr, &b->sin6_addr, sizeof(a->sin6_addr)) == 0;
  }
  return false;
}

bool CollectDnsServers(std::vector<DnsServer>* servers, std::string* detail) {
  ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
  ULONG size = 16 * 1024;
  std::vector<BYTE> buffer(size);
  ULONG result = ::GetAdaptersAddresses(
      AF_UNSPEC, flags, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
  for (int attempt = 0; result == ERROR_BUFFER_OVERFLOW && attempt < 8; ++attempt) {
    buffer.resize(size);
    result = ::GetAdaptersAddresses(
        AF_UNSPEC, flags, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
  }
  if (result != NO_ERROR) {
    if (detail != nullptr) {
      *detail = "GetAdaptersAddresses 失败: " + win::LastErrorText(result);
    }
    return false;
  }

  std::vector<DnsServer> ipv4;
  std::vector<DnsServer> ipv6;
  for (IP_ADAPTER_ADDRESSES* adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
       adapter != nullptr; adapter = adapter->Next) {
    for (IP_ADAPTER_DNS_SERVER_ADDRESS* server = adapter->FirstDnsServerAddress;
         server != nullptr; server = server->Next) {
      const sockaddr* address = server->Address.lpSockaddr;
      if (address == nullptr) continue;
      DnsServer candidate;
      if (address->sa_family == AF_INET) {
        const sockaddr_in* v4 = reinterpret_cast<const sockaddr_in*>(address);
        if (v4->sin_addr.s_addr == 0) continue;  // 0.0.0.0
        candidate.family = AF_INET;
        candidate.length = static_cast<int>(sizeof(sockaddr_in));
      } else if (address->sa_family == AF_INET6) {
        const sockaddr_in6* v6 = reinterpret_cast<const sockaddr_in6*>(address);
        bool unspecified = true;
        for (int i = 0; i < 16; ++i) {
          if (v6->sin6_addr.s6_addr[i] != 0) {
            unspecified = false;
            break;
          }
        }
        if (unspecified) continue;  // ::
        candidate.family = AF_INET6;
        candidate.length = static_cast<int>(sizeof(sockaddr_in6));
      } else {
        continue;
      }
      std::memcpy(&candidate.address, address, static_cast<size_t>(candidate.length));
      std::vector<DnsServer>* target = candidate.family == AF_INET ? &ipv4 : &ipv6;
      bool duplicate = false;
      for (const DnsServer& existing : *target) {
        if (SameServer(existing, candidate)) {
          duplicate = true;
          break;
        }
      }
      if (!duplicate) target->push_back(candidate);
    }
  }

  servers->clear();
  servers->reserve(ipv4.size() + ipv6.size());
  for (const DnsServer& server : ipv4) servers->push_back(server);
  for (const DnsServer& server : ipv6) servers->push_back(server);
  return true;
}

bool QueryServer(const DnsServer& server, const std::vector<uint8_t>& query, uint16_t id,
                 std::vector<std::string>* addresses) {
  SOCKET socket = ::socket(server.family, SOCK_DGRAM, IPPROTO_UDP);
  if (socket == INVALID_SOCKET) return false;
  DWORD timeout = kDnsReceiveTimeoutMs;
  ::setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout),
               sizeof(timeout));
  ::setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout),
               sizeof(timeout));

  bool succeeded = false;
  for (int attempt = 0; attempt < kQueryAttempts && !succeeded; ++attempt) {
    int sent = ::sendto(socket, reinterpret_cast<const char*>(query.data()),
                        static_cast<int>(query.size()), 0,
                        reinterpret_cast<const sockaddr*>(&server.address), server.length);
    if (sent != static_cast<int>(query.size())) continue;
    for (;;) {
      uint8_t response[kMaxResponseBytes];
      int received = ::recvfrom(socket, reinterpret_cast<char*>(response),
                                static_cast<int>(sizeof(response)), 0, nullptr, nullptr);
      if (received <= 0) break;  // Timeout or error: retry.
      std::vector<std::string> parsed;
      if (ParseResponse(response, static_cast<size_t>(received), id, &parsed)) {
        if (addresses != nullptr) *addresses = std::move(parsed);
        succeeded = true;
        break;
      }
      // A stray or malformed datagram: keep waiting for the real answer.
    }
  }
  ::closesocket(socket);
  return succeeded;
}

// Fallback through the Windows resolver: skips the hosts file and the local
// cache, then walks the resulting DNS_RECORD list for A records.
bool QuerySystemResolver(const std::string& host, std::vector<std::string>* addresses) {
  std::wstring wideHost = win::Widen(host);
  if (wideHost.empty()) return false;

  PDNS_RECORD records = nullptr;
  DNS_STATUS status = ::DnsQuery_W(wideHost.c_str(), DNS_TYPE_A,
                                   DNS_QUERY_STANDARD | DNS_QUERY_NO_HOSTS_FILE |
                                       DNS_QUERY_BYPASS_CACHE,
                                   nullptr, &records, nullptr);
  if (status != 0) {
    if (records != nullptr) ::DnsRecordListFree(records, DnsFreeRecordList);
    return false;
  }

  std::vector<std::string> found;
  for (PDNS_RECORD record = records; record != nullptr; record = record->pNext) {
    if (record->wType != DNS_TYPE_A) continue;
    in_addr address{};
    address.s_addr = record->Data.A.IpAddress;
    char text[INET_ADDRSTRLEN] = {};
    if (::InetNtopA(AF_INET, &address, text, sizeof(text)) != nullptr) {
      AddUnique(&found, std::string(text));
    }
  }
  ::DnsRecordListFree(records, DnsFreeRecordList);
  if (addresses != nullptr) *addresses = std::move(found);
  return true;
}

void StoreCache(const std::string& host, const std::vector<std::string>& addresses) {
  std::lock_guard<std::mutex> lock(g_cacheMutex);
  ULONGLONG now = ::GetTickCount64();
  for (auto it = g_cache.begin(); it != g_cache.end();) {
    if (it->second.expiresAt <= now) {
      it = g_cache.erase(it);
    } else {
      ++it;
    }
  }
  CacheEntry entry;
  entry.expiresAt = now + kCacheTtlMs;
  entry.addresses = addresses;
  g_cache[host] = std::move(entry);
}

}  // namespace

std::vector<std::string> ResolveBypassHosts(const std::string& host, std::string* err) {
  if (err != nullptr) err->clear();
  std::string normalized = NormalizeHost(host);
  if (!ValidHostName(normalized)) {
    if (err != nullptr) *err = "无法解析 " + host + " 真实 IP: 主机名无效";
    return {};
  }

  {
    std::lock_guard<std::mutex> lock(g_cacheMutex);
    ULONGLONG now = ::GetTickCount64();
    for (auto it = g_cache.begin(); it != g_cache.end();) {
      if (it->second.expiresAt <= now) {
        it = g_cache.erase(it);
      } else {
        ++it;
      }
    }
    auto cached = g_cache.find(normalized);
    if (cached != g_cache.end()) return cached->second.addresses;
  }

  std::vector<std::string> addresses;
  std::string detail;

  std::vector<DnsServer> servers;
  WinsockScope winsock;
  if (!winsock.ok()) {
    detail = "WSAStartup 失败";
  } else if (!CollectDnsServers(&servers, &detail)) {
    // |detail| already describes the adapter enumeration failure.
  } else if (servers.empty()) {
    detail = "未找到可用的 DNS 服务器";
  } else {
    uint16_t id = NextQueryId();
    std::vector<uint8_t> query;
    if (!BuildQuery(normalized, id, &query)) {
      detail = "构造 DNS 查询失败";
    } else {
      bool answered = false;
      for (const DnsServer& server : servers) {
        std::vector<std::string> found;
        if (!QueryServer(server, query, id, &found)) continue;
        answered = true;
        if (!found.empty()) {
          addresses = std::move(found);
          break;
        }
      }
      if (addresses.empty()) {
        detail = answered ? "DNS 服务器未返回 A 记录" : "所有 DNS 服务器均未响应";
      }
    }
  }

  if (addresses.empty()) {
    std::vector<std::string> fallback;
    if (QuerySystemResolver(normalized, &fallback) && !fallback.empty()) {
      addresses = std::move(fallback);
    }
  }

  if (!addresses.empty()) {
    StoreCache(normalized, addresses);
    return addresses;
  }

  if (err != nullptr) {
    *err = "无法解析 " + host + " 真实 IP";
    if (!detail.empty()) *err += ": " + detail;
  }
  return {};
}

}  // namespace dns
