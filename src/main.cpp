#include "app.h"
#include "cli.h"
#include "common.h"
#include "net.h"

#include <cstdio>
#include <exception>

int main(int argc, char** argv) {
  SetConsoleOutputCP(CP_UTF8);
  SetConsoleCP(CP_UTF8);

  gh::Config cfg;
  std::string err;
  if (!cli::Parse(argc, argv, &cfg, &err)) {
    std::fprintf(stderr, "gh_proxy: %s\n\n", err.c_str());
    cli::PrintHelp();
    return gh::kExitUsage;
  }
  if (cfg.subcommand == "help") {
    cli::PrintHelp();
    return gh::kExitOk;
  }
  if (cfg.subcommand == "version") {
    std::printf("gh_proxy %s\n", gh::kVersion);
    return gh::kExitOk;
  }
  if (!net::Init(&err)) {
    std::fprintf(stderr, "gh_proxy: Winsock 初始化失败: %s\n", err.c_str());
    return gh::kExitError;
  }
  int rc = gh::kExitError;
  try {
    rc = app::Run(cfg, argc, argv);
  } catch (const std::exception& e) {
    std::fprintf(stderr, "gh_proxy: 未捕获异常: %s\n", e.what());
    rc = gh::kExitError;
  }
  net::Cleanup();
  return rc;
}
