// Minimal unit tests for the foundation layer (log/win_util/hosts/dns/net).
//
// Only local temp files under build/tmp are touched: no network access and no
// system hosts modification.

#include "src/common.h"
#include "src/dns.h"
#include "src/hosts.h"
#include "src/net.h"
#include "src/win_util.h"

#include <cstdio>
#include <sstream>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void Fail(const char* file, int line, const std::string& message) {
  std::fprintf(stderr, "FAIL %s:%d: %s\n", file, line, message.c_str());
  ++g_failures;
}

std::string Show(const std::string& value) { return value; }

template <typename T>
std::string Show(const T& value) {
  std::ostringstream stream;
  stream << value;
  return stream.str();
}

#define CHECK_TRUE(condition) \
  do { \
    if (!(condition)) { \
      ::Fail(__FILE__, __LINE__, "CHECK_TRUE(" #condition ") failed"); \
    } \
  } while (0)

#define CHECK_EQ(expected, actual) \
  do { \
    const auto& check_expected = (expected); \
    const auto& check_actual = (actual); \
    if (!(check_expected == check_actual)) { \
      ::Fail(__FILE__, __LINE__, \
             std::string("CHECK_EQ(" #expected ", " #actual ") failed: ") + \
                 Show(check_expected) + " != " + Show(check_actual)); \
    } \
  } while (0)

const char* kBeginMarker = "# >>> gh_proxy managed block BEGIN (github.com -> 127.0.0.1) >>>";
const char* kEndMarker = "# <<< gh_proxy managed block END <<<";
const char* kMappingLine = "127.0.0.1 github.com";

bool HasLoneLf(const std::string& text) {
  for (size_t i = 0; i < text.size(); ++i) {
    if (text[i] == '\n' && (i == 0 || text[i - 1] != '\r')) return true;
  }
  return false;
}

bool HasCrLf(const std::string& text) { return text.find("\r\n") != std::string::npos; }

void TestSplitHostPort() {
  std::string host;
  uint16_t port = 0;

  host.clear();
  port = 1234;
  CHECK_TRUE(gh::SplitHostPort("github.com", &host, &port));
  CHECK_EQ(std::string("github.com"), host);
  CHECK_EQ(1234, static_cast<int>(port));

  port = 0;
  CHECK_TRUE(gh::SplitHostPort("  github.com:443  ", &host, &port));
  CHECK_EQ(std::string("github.com"), host);
  CHECK_EQ(443, static_cast<int>(port));

  port = 0;
  CHECK_TRUE(gh::SplitHostPort("127.0.0.1:8080", &host, &port));
  CHECK_EQ(std::string("127.0.0.1"), host);
  CHECK_EQ(8080, static_cast<int>(port));

  port = 0;
  CHECK_TRUE(gh::SplitHostPort("[::1]:8080", &host, &port));
  CHECK_EQ(std::string("::1"), host);
  CHECK_EQ(8080, static_cast<int>(port));

  port = 99;
  CHECK_TRUE(gh::SplitHostPort("::1", &host, &port));
  CHECK_EQ(std::string("::1"), host);
  CHECK_EQ(99, static_cast<int>(port));

  port = 99;
  CHECK_TRUE(gh::SplitHostPort("[2001:db8::1]", &host, &port));
  CHECK_EQ(std::string("2001:db8::1"), host);
  CHECK_EQ(99, static_cast<int>(port));

  port = 7;
  CHECK_TRUE(gh::SplitHostPort("github.com:65535", &host, &port));
  CHECK_EQ(65535, static_cast<int>(port));

  CHECK_TRUE(!gh::SplitHostPort("", &host, &port));
  CHECK_TRUE(!gh::SplitHostPort("github.com:0", &host, &port));
  CHECK_TRUE(!gh::SplitHostPort("github.com:65536", &host, &port));
  CHECK_TRUE(!gh::SplitHostPort("github.com:", &host, &port));
  CHECK_TRUE(!gh::SplitHostPort("github.com:abc", &host, &port));
  CHECK_TRUE(!gh::SplitHostPort("[::1", &host, &port));

  CHECK_EQ(std::string("example.com:9"), gh::JoinHostPort("example.com", 9));
}

void TestWidenNarrow() {
  CHECK_EQ(std::string("github"), win::Narrow(win::Widen("github")));
  CHECK_TRUE(win::Widen("").empty());
  CHECK_TRUE(win::Narrow(L"").empty());

  const std::string ascii = "https://github.com/octocat";
  CHECK_EQ(ascii, win::Narrow(win::Widen(ascii)));

  // UTF-8 round trip (includes multi-byte text).
  const std::string unicode = "github 代理 测试 ✓";
  CHECK_EQ(unicode, win::Narrow(win::Widen(unicode)));
  // Two CJK characters become two UTF-16 code units.
  CHECK_EQ(static_cast<size_t>(2), win::Widen("代理").size());

  // Wide strings come back byte-identical as UTF-8.
  std::wstring wide = win::Widen(unicode);
  CHECK_EQ(unicode, win::Narrow(wide));
}

void TestJoinPath() {
  CHECK_EQ(std::string("C:\\ProgramData\\gh_proxy"),
           win::JoinPath("C:\\ProgramData", "gh_proxy"));
  CHECK_EQ(std::string("C:\\ProgramData\\gh_proxy"),
           win::JoinPath("C:\\ProgramData\\", "gh_proxy"));
  CHECK_EQ(std::string("C:\\ProgramData\\gh_proxy"),
           win::JoinPath("C:\\ProgramData/", "gh_proxy"));
  CHECK_EQ(std::string("gh_proxy"), win::JoinPath("", "gh_proxy"));
  CHECK_EQ(std::string("C:\\a"), win::JoinPath("C:\\a", ""));
  CHECK_EQ(std::string("C:\\a\\b\\c"), win::JoinPath("C:\\a", "b\\c"));

  CHECK_TRUE(!win::ProgramDataDir().empty());
  CHECK_TRUE(win::DefaultStateDir().find("gh_proxy") != std::string::npos);

  std::string exeDir = win::ExeDir();
  CHECK_TRUE(!exeDir.empty());
  if (!exeDir.empty()) {
    CHECK_TRUE(exeDir.back() != '\\' && exeDir.back() != '/');
  }
}

void TestLog() {
  std::string err;
  // Console-only logging must not crash, and DEBUG is hidden unless verbose.
  {
    gh::Log quiet(false, "");
    CHECK_TRUE(!quiet.verbose());
    quiet.Debug("debug must not be printed");
    quiet.Info("unit-test info");
    quiet.Warn("unit-test warn");
    quiet.Error("unit-test error");
  }

  const std::string verbosePath = "build/tmp/unit_tests_verbose.log";
  win::DeleteFileIfExists(verbosePath);
  {
    gh::Log verbose(true, verbosePath);
    CHECK_TRUE(verbose.verbose());
    verbose.Debug("debug marker 12345");
    verbose.Info("info marker");
  }
  std::string content;
  CHECK_TRUE(win::ReadFileBytes(verbosePath, &content, &err));
  CHECK_TRUE(content.find("[DEBUG]") != std::string::npos);
  CHECK_TRUE(content.find("debug marker 12345") != std::string::npos);
  CHECK_TRUE(content.find("[INFO]") != std::string::npos);
  CHECK_TRUE(content.find("info marker") != std::string::npos);
  // "YYYY-MM-DD HH:MM:SS [LEVEL] msg".
  CHECK_TRUE(content.size() > 20);
  CHECK_EQ(static_cast<char>('['), content[20]);
  win::DeleteFileIfExists(verbosePath);

  const std::string quietPath = "build/tmp/unit_tests_quiet.log";
  win::DeleteFileIfExists(quietPath);
  {
    gh::Log quiet(false, quietPath);
    quiet.Debug("hidden debug line");
    quiet.Info("visible info line");
  }
  content.clear();
  CHECK_TRUE(win::ReadFileBytes(quietPath, &content, &err));
  CHECK_TRUE(content.find("hidden debug line") == std::string::npos);
  CHECK_TRUE(content.find("visible info line") != std::string::npos);
  win::DeleteFileIfExists(quietPath);

  // An unopenable log file must fall back to console-only output, not crash.
  {
    gh::Log fallback(false, "build/tmp/definitely_missing_dir/gh_proxy.log");
    fallback.Info("logging still works");
  }
}

void TestHostsFileMaintenance() {
  std::string err;
  const std::string crlfPath = "build/tmp/hosts_crlf.txt";
  const std::string lfPath = "build/tmp/hosts_lf.txt";
  const std::string noEolPath = "build/tmp/hosts_noeol.txt";
  const std::string emptyPath = "build/tmp/hosts_empty.txt";
  win::DeleteFileIfExists(crlfPath);
  win::DeleteFileIfExists(lfPath);
  win::DeleteFileIfExists(noEolPath);
  win::DeleteFileIfExists(emptyPath);

  // --- CRLF file: add, duplicate add, detect, find-other, remove. ---
  const std::string crlfOriginal = "# user header\r\n127.0.0.1 localhost\r\n";
  CHECK_TRUE(win::WriteFileAtomic(crlfPath, crlfOriginal, &err));

  bool present = true;
  CHECK_TRUE(hosts::ContainsBlock(crlfPath, &present, &err));
  CHECK_TRUE(!present);

  CHECK_TRUE(hosts::AddBlock(crlfPath, &err));
  std::string content;
  CHECK_TRUE(win::ReadFileBytes(crlfPath, &content, &err));
  CHECK_TRUE(content.size() > crlfOriginal.size());
  CHECK_EQ(0, content.compare(0, crlfOriginal.size(), crlfOriginal));
  CHECK_TRUE(content.find(kBeginMarker) != std::string::npos);
  CHECK_TRUE(content.find(kMappingLine) != std::string::npos);
  CHECK_TRUE(content.find(kEndMarker) != std::string::npos);
  CHECK_TRUE(HasCrLf(content));
  CHECK_TRUE(!HasLoneLf(content));

  CHECK_TRUE(hosts::ContainsBlock(crlfPath, &present, &err));
  CHECK_TRUE(present);

  // Re-adding must leave the bytes untouched.
  const std::string afterFirstAdd = content;
  CHECK_TRUE(hosts::AddBlock(crlfPath, &err));
  content.clear();
  CHECK_TRUE(win::ReadFileBytes(crlfPath, &content, &err));
  CHECK_EQ(afterFirstAdd, content);

  // The managed block itself must never count as "other mapping".
  bool found = true;
  std::string detail = "sentinel";
  CHECK_TRUE(hosts::FindOtherGithubMapping(crlfPath, &found, &detail, &err));
  CHECK_TRUE(!found);
  CHECK_TRUE(detail.empty());

  // Removing restores the original bytes exactly.
  CHECK_TRUE(hosts::RemoveBlock(crlfPath, &err));
  content.clear();
  CHECK_TRUE(win::ReadFileBytes(crlfPath, &content, &err));
  CHECK_EQ(crlfOriginal, content);

  // Removing again is a no-op success.
  CHECK_TRUE(hosts::RemoveBlock(crlfPath, &err));
  content.clear();
  CHECK_TRUE(win::ReadFileBytes(crlfPath, &content, &err));
  CHECK_EQ(crlfOriginal, content);
  CHECK_TRUE(hosts::ContainsBlock(crlfPath, &present, &err));
  CHECK_TRUE(!present);
  win::DeleteFileIfExists(crlfPath);

  // --- LF-only file keeps LF line endings. ---
  const std::string lfOriginal = "# lf header\n127.0.0.1 localhost\n";
  CHECK_TRUE(win::WriteFileAtomic(lfPath, lfOriginal, &err));
  CHECK_TRUE(hosts::AddBlock(lfPath, &err));
  content.clear();
  CHECK_TRUE(win::ReadFileBytes(lfPath, &content, &err));
  CHECK_EQ(0, content.compare(0, lfOriginal.size(), lfOriginal));
  CHECK_TRUE(content.find(kBeginMarker) != std::string::npos);
  CHECK_TRUE(content.find('\r') == std::string::npos);
  CHECK_TRUE(content.find('\n') != std::string::npos);
  CHECK_TRUE(hosts::RemoveBlock(lfPath, &err));
  content.clear();
  CHECK_TRUE(win::ReadFileBytes(lfPath, &content, &err));
  CHECK_EQ(lfOriginal, content);
  win::DeleteFileIfExists(lfPath);

  // --- File without trailing newline gets one before the block. ---
  const std::string noEolOriginal = "127.0.0.1 localhost";
  CHECK_TRUE(win::WriteFileAtomic(noEolPath, noEolOriginal, &err));
  CHECK_TRUE(hosts::AddBlock(noEolPath, &err));
  content.clear();
  CHECK_TRUE(win::ReadFileBytes(noEolPath, &content, &err));
  CHECK_EQ(0, content.compare(0, noEolOriginal.size(), noEolOriginal));
  CHECK_EQ(noEolOriginal + "\r\n", content.substr(0, noEolOriginal.size() + 2));
  CHECK_TRUE(content.find(kBeginMarker) != std::string::npos);
  CHECK_TRUE(hosts::RemoveBlock(noEolPath, &err));
  content.clear();
  CHECK_TRUE(win::ReadFileBytes(noEolPath, &content, &err));
  CHECK_EQ(noEolOriginal + "\r\n", content);
  win::DeleteFileIfExists(noEolPath);

  // --- Empty file. ---
  CHECK_TRUE(win::WriteFileAtomic(emptyPath, "", &err));
  CHECK_TRUE(hosts::AddBlock(emptyPath, &err));
  content.clear();
  CHECK_TRUE(win::ReadFileBytes(emptyPath, &content, &err));
  CHECK_TRUE(content.find(kBeginMarker) != std::string::npos);
  CHECK_TRUE(hosts::ContainsBlock(emptyPath, &present, &err));
  CHECK_TRUE(present);
  CHECK_TRUE(hosts::RemoveBlock(emptyPath, &err));
  content.clear();
  CHECK_TRUE(win::ReadFileBytes(emptyPath, &content, &err));
  CHECK_TRUE(content.empty());
  win::DeleteFileIfExists(emptyPath);

  // --- Missing file errors are reported, removal of a missing file succeeds. ---
  const std::string missingPath = "build/tmp/hosts_missing.txt";
  win::DeleteFileIfExists(missingPath);
  err.clear();
  CHECK_TRUE(!hosts::ContainsBlock(missingPath, &present, &err));
  CHECK_TRUE(!err.empty());
  CHECK_TRUE(hosts::RemoveBlock(missingPath, &err));
}

void TestHostsExtraDomains() {
  std::string err;
  const std::string path = "build/tmp/hosts_extra.txt";
  win::DeleteFileIfExists(path);

  const std::string original = "# header\r\n127.0.0.1 localhost\r\n";
  CHECK_TRUE(win::WriteFileAtomic(path, original, &err));

  const std::vector<std::string> extras = {
      "github.githubassets.com", "avatars.githubusercontent.com",
      "camo.githubusercontent.com"};
  CHECK_TRUE(hosts::AddBlock(path, &err, extras));
  std::string content;
  CHECK_TRUE(win::ReadFileBytes(path, &content, &err));
  CHECK_TRUE(content.find("127.0.0.1 github.githubassets.com\r\n") != std::string::npos);
  CHECK_TRUE(content.find("127.0.0.1 avatars.githubusercontent.com\r\n") != std::string::npos);
  CHECK_TRUE(content.find("127.0.0.1 camo.githubusercontent.com\r\n") != std::string::npos);

  // Re-adding the same list must not change the file.
  const std::string firstAdd = content;
  CHECK_TRUE(hosts::AddBlock(path, &err, extras));
  content.clear();
  CHECK_TRUE(win::ReadFileBytes(path, &content, &err));
  CHECK_EQ(firstAdd, content);

  // Shrinking the list rewrites the managed block.
  CHECK_TRUE(hosts::AddBlock(path, &err, {"github.githubassets.com"}));
  content.clear();
  CHECK_TRUE(win::ReadFileBytes(path, &content, &err));
  CHECK_TRUE(content.find("127.0.0.1 github.githubassets.com\r\n") != std::string::npos);
  CHECK_TRUE(content.find("avatars.githubusercontent.com") == std::string::npos);
  CHECK_TRUE(content.find("camo.githubusercontent.com") == std::string::npos);

  // Duplicate and primary entries are normalized away.
  CHECK_TRUE(hosts::AddBlock(path, &err,
                             {"github.com", "github.githubassets.com",
                              "GitHub.GitHubAssets.com", "github.githubassets.com"}));
  content.clear();
  CHECK_TRUE(win::ReadFileBytes(path, &content, &err));
  const size_t mapping = content.find("127.0.0.1 github.githubassets.com");
  CHECK_TRUE(mapping != std::string::npos);
  CHECK_TRUE(content.find("127.0.0.1 github.githubassets.com", mapping + 1) ==
             std::string::npos);
  CHECK_TRUE(content.find("GitHub.GitHubAssets.com") == std::string::npos);

  CHECK_TRUE(hosts::RemoveBlock(path, &err));
  content.clear();
  CHECK_TRUE(win::ReadFileBytes(path, &content, &err));
  CHECK_EQ(original, content);
  win::DeleteFileIfExists(path);
}

void TestFindOtherGithubMapping() {
  std::string err;
  const std::string path = "build/tmp/hosts_other.txt";
  win::DeleteFileIfExists(path);

  // Positive: a plain mapping outside the managed block.
  CHECK_TRUE(win::WriteFileAtomic(path, "# comment\r\n10.1.2.3 github.com # stale\r\n", &err));
  bool found = false;
  std::string detail;
  CHECK_TRUE(hosts::FindOtherGithubMapping(path, &found, &detail, &err));
  CHECK_TRUE(found);
  CHECK_TRUE(detail.find("10.1.2.3") != std::string::npos);
  CHECK_TRUE(detail.find("github.com") != std::string::npos);

  // Host comparison is case-insensitive.
  CHECK_TRUE(win::WriteFileAtomic(path, "10.1.2.3 GitHub.COM\r\n", &err));
  found = false;
  detail.clear();
  CHECK_TRUE(hosts::FindOtherGithubMapping(path, &found, &detail, &err));
  CHECK_TRUE(found);

  // Mapping may be one of several host names on the line.
  CHECK_TRUE(win::WriteFileAtomic(path, "10.1.2.3 example.com github.com\n", &err));
  found = false;
  CHECK_TRUE(hosts::FindOtherGithubMapping(path, &found, &detail, &err));
  CHECK_TRUE(found);

  // Negative: unrelated mappings only.
  CHECK_TRUE(win::WriteFileAtomic(path, "127.0.0.1 localhost\r\n::1 localhost\r\n", &err));
  found = true;
  detail = "sentinel";
  CHECK_TRUE(hosts::FindOtherGithubMapping(path, &found, &detail, &err));
  CHECK_TRUE(!found);
  CHECK_TRUE(detail.empty());

  // Negative: commented-out mappings are ignored.
  CHECK_TRUE(win::WriteFileAtomic(
      path, "# 10.1.2.3 github.com\r\n   # 10.1.2.3 github.com\r\n", &err));
  found = true;
  CHECK_TRUE(hosts::FindOtherGithubMapping(path, &found, &detail, &err));
  CHECK_TRUE(!found);

  // Negative: our own managed block is ignored, but a user mapping next to it is found.
  CHECK_TRUE(win::WriteFileAtomic(path, "127.0.0.1 localhost\r\n", &err));
  CHECK_TRUE(hosts::AddBlock(path, &err));
  CHECK_TRUE(hosts::FindOtherGithubMapping(path, &found, &detail, &err));
  CHECK_TRUE(!found);

  std::string content;
  CHECK_TRUE(win::ReadFileBytes(path, &content, &err));
  content += "10.9.9.9 github.com\r\n";
  CHECK_TRUE(win::WriteFileAtomic(path, content, &err));
  found = false;
  detail.clear();
  CHECK_TRUE(hosts::FindOtherGithubMapping(path, &found, &detail, &err));
  CHECK_TRUE(found);
  CHECK_TRUE(detail.find("10.9.9.9") != std::string::npos);
  win::DeleteFileIfExists(path);

  // Missing file: the error is reported and |found| stays false.
  found = true;
  err.clear();
  CHECK_TRUE(!hosts::FindOtherGithubMapping(path, &found, &detail, &err));
  CHECK_TRUE(!found);
  CHECK_TRUE(!err.empty());
}

void TestFileHelpers() {
  std::string err;
  const std::string nested = "build/tmp/nested/deeper";
  CHECK_TRUE(win::EnsureDir(nested, &err));
  CHECK_TRUE(win::EnsureDir(nested, &err));  // Idempotent.

  const std::string path = win::JoinPath(nested, "bytes.bin");
  std::string payload;
  payload.reserve(100000);
  for (int i = 0; i < 100000; ++i) payload.push_back(static_cast<char>(i * 31 + 7));
  CHECK_TRUE(win::WriteFileAtomic(path, payload, &err));
  CHECK_TRUE(win::FileExists(path));
  std::string readBack;
  CHECK_TRUE(win::ReadFileBytes(path, &readBack, &err));
  CHECK_EQ(payload, readBack);
  CHECK_TRUE(win::DeleteFileIfExists(path));
  CHECK_TRUE(!win::FileExists(path));
  CHECK_TRUE(win::DeleteFileIfExists(path));  // Missing file: still success.

  // Empty payload round trip.
  const std::string emptyPath = win::JoinPath("build/tmp", "empty.bin");
  CHECK_TRUE(win::WriteFileAtomic(emptyPath, "", &err));
  std::string emptyRead = "sentinel";
  CHECK_TRUE(win::ReadFileBytes(emptyPath, &emptyRead, &err));
  CHECK_TRUE(emptyRead.empty());
  win::DeleteFileIfExists(emptyPath);

  // Missing file read reports an error.
  const std::string missing = "build/tmp/does_not_exist.bin";
  win::DeleteFileIfExists(missing);
  err.clear();
  CHECK_TRUE(!win::ReadFileBytes(missing, &readBack, &err));
  CHECK_TRUE(!err.empty());

  // Timestamp/HTTP date shape.
  CHECK_EQ(static_cast<size_t>(19), win::Timestamp().size());
  CHECK_TRUE(win::HttpDate().find("GMT") != std::string::npos);
  CHECK_TRUE(!win::LastErrorText(ERROR_FILE_NOT_FOUND).empty());
}

void TestDnsInvalidInput() {
  // No network access is performed for invalid names.
  std::string err;
  std::vector<std::string> addresses = dns::ResolveBypassHosts("", &err);
  CHECK_TRUE(addresses.empty());
  CHECK_TRUE(!err.empty());
}

void TestNetSmoke() {
  std::string err;
  CHECK_TRUE(net::Init(&err));
  CHECK_TRUE(err.empty());
  net::Cleanup();
}

void CleanupTempFiles() {
  win::DeleteFileIfExists("build/tmp/hosts_crlf.txt");
  win::DeleteFileIfExists("build/tmp/hosts_lf.txt");
  win::DeleteFileIfExists("build/tmp/hosts_noeol.txt");
  win::DeleteFileIfExists("build/tmp/hosts_empty.txt");
  win::DeleteFileIfExists("build/tmp/hosts_extra.txt");
  win::DeleteFileIfExists("build/tmp/hosts_other.txt");
  win::DeleteFileIfExists("build/tmp/hosts_missing.txt");
  win::DeleteFileIfExists("build/tmp/unit_tests_verbose.log");
  win::DeleteFileIfExists("build/tmp/unit_tests_quiet.log");
  win::DeleteFileIfExists("build/tmp/empty.bin");
  win::DeleteFileIfExists("build/tmp/nested/deeper/bytes.bin");
}

}  // namespace

int main() {
  std::string err;
  if (!win::EnsureDir("build/tmp", &err)) {
    std::fprintf(stderr, "FATAL: cannot create build/tmp: %s\n", err.c_str());
    return 1;
  }

  TestSplitHostPort();
  TestWidenNarrow();
  TestJoinPath();
  TestLog();
  TestHostsFileMaintenance();
  TestHostsExtraDomains();
  TestFindOtherGithubMapping();
  TestFileHelpers();
  TestDnsInvalidInput();
  TestNetSmoke();

  CleanupTempFiles();

  if (g_failures == 0) {
    std::printf("unit_tests: all checks passed\n");
  } else {
    std::printf("unit_tests: %d check(s) failed\n", g_failures);
  }
  return g_failures;
}
