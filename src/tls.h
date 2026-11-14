#pragma once
#include "common.h"

namespace tls {

using gh::Stream;

// Server-side TLS (Schannel) over an accepted socket. The leaf certificate
// context must stay alive for the lifetime of the stream.
class ServerStream : public Stream {
 public:
  ServerStream(SOCKET socket, PCCERT_CONTEXT leaf, int ioTimeoutSec);
  ~ServerStream() override;

  bool Handshake(int timeoutSec, std::string* err);

  int Read(void* buf, int len, std::string* err) override;
  bool WriteAll(const void* buf, int len, std::string* err) override;
  SOCKET Raw() const override;
  bool TimedOut() const override;
  void Close() override;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Client-side TLS (Schannel) used for the mirror. Validates the peer chain and
// hostname against the Windows store unless |insecure| is true.
class ClientStream : public Stream {
 public:
  ClientStream(SOCKET socket, std::string targetHost, bool insecure, int ioTimeoutSec);
  ~ClientStream() override;

  bool Handshake(int timeoutSec, std::string* err);

  int Read(void* buf, int len, std::string* err) override;
  bool WriteAll(const void* buf, int len, std::string* err) override;
  SOCKET Raw() const override;
  bool TimedOut() const override;
  void Close() override;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace tls
