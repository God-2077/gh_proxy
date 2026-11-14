#include "common.h"

#include <ctime>

namespace gh {
namespace {

std::string NowString() {
  SYSTEMTIME st{};
  GetLocalTime(&st);
  char buf[40];
  std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u",
                static_cast<unsigned>(st.wYear), static_cast<unsigned>(st.wMonth),
                static_cast<unsigned>(st.wDay), static_cast<unsigned>(st.wHour),
                static_cast<unsigned>(st.wMinute), static_cast<unsigned>(st.wSecond));
  return std::string(buf);
}

}  // namespace

Log::Log(bool verbose, const std::string& filePath) : verbose_(verbose) {
  if (!filePath.empty()) {
    file_ = std::fopen(filePath.c_str(), "a");
    if (file_ == nullptr) {
      std::fprintf(stderr, "gh_proxy: 无法打开日志文件 '%s'，仅输出到控制台\n", filePath.c_str());
      std::fflush(stderr);
    }
  }
}

Log::~Log() {
  std::lock_guard<std::mutex> lock(mu_);
  if (file_ != nullptr) {
    std::fclose(file_);
    file_ = nullptr;
  }
}

void Log::Debug(const std::string& msg) {
  if (!verbose_) return;
  Write("DEBUG", msg);
}

void Log::Info(const std::string& msg) { Write("INFO", msg); }
void Log::Warn(const std::string& msg) { Write("WARN", msg); }
void Log::Error(const std::string& msg) { Write("ERROR", msg); }

void Log::Write(const char* level, const std::string& msg) {
  std::lock_guard<std::mutex> lock(mu_);

  std::string line;
  line.reserve(msg.size() + 32);
  line += NowString();
  line += " [";
  line += level;
  line += "] ";
  line += msg;
  line += '\n';

  std::fwrite(line.data(), 1, line.size(), stdout);
  std::fflush(stdout);

  if (file_ == nullptr) return;

  size_t written = std::fwrite(line.data(), 1, line.size(), file_);
  if (written != line.size()) {
    std::fprintf(stderr, "gh_proxy: 写日志文件失败，回退为仅控制台输出\n");
    std::fflush(stderr);
    std::fclose(file_);
    file_ = nullptr;
    return;
  }
  std::fflush(file_);
}

}  // namespace gh
