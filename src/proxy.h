#pragma once
#include "common.h"

namespace proxy {

using gh::Config;
using gh::Log;

// Owns the three listeners (SSH relay, plain HTTP, TLS MITM) and all sessions.
class Server {
 public:
  // |leaf| may be null in --transparent mode.
  Server(const Config& cfg, Log& log, PCCERT_CONTEXT leaf);
  ~Server();

  bool Start(std::string* err);
  void Stop();
  void Wait();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace proxy
