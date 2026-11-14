#pragma once
#include "common.h"

namespace net {

using gh::Stream;

bool Init(std::string* err);
void Cleanup();

// Blocking TCP dial with connect timeout. The returned socket has
// SO_RCVTIMEO/SO_SNDTIMEO set to ioTimeoutSec.
SOCKET Dial(const std::string& host, uint16_t port, int connectTimeoutSec, int ioTimeoutSec, std::string* err);

// Binds <bindAddr>:<port> with SO_EXCLUSIVEADDRUSE and listen().
SOCKET ListenOn(const std::string& bindAddr, uint16_t port, std::string* err);

// Raw byte relay with half-close forwarding. Returns 0 on clean EOF.
int RelayRaw(SOCKET a, SOCKET b, int idleTimeoutSec, std::string* err);

class PlainStream : public Stream {
 public:
  PlainStream(SOCKET socket, int ioTimeoutSec);
  ~PlainStream() override;
  int Read(void* buf, int len, std::string* err) override;
  bool WriteAll(const void* buf, int len, std::string* err) override;
  SOCKET Raw() const override { return socket_; }
  bool TimedOut() const override { return timedOut_; }
  void Close() override;

 private:
  SOCKET socket_;
  bool timedOut_ = false;
};

}  // namespace net
