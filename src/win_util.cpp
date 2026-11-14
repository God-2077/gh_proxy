#include "win_util.h"

#include <objbase.h>
#include <shellapi.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace win {

std::atomic<bool> g_stop{false};

std::wstring Widen(const std::string& s) {
  if (s.empty()) return std::wstring();
  int need = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
  if (need <= 0) return std::wstring();
  std::wstring out(static_cast<size_t>(need), L'\0');
  int got = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], need);
  if (got <= 0) return std::wstring();
  out.resize(static_cast<size_t>(got));
  return out;
}

std::string Narrow(const std::wstring& s) {
  if (s.empty()) return std::string();
  int need = ::WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0,
                                   nullptr, nullptr);
  if (need <= 0) return std::string();
  std::string out(static_cast<size_t>(need), '\0');
  int got = ::WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], need,
                                  nullptr, nullptr);
  if (got <= 0) return std::string();
  out.resize(static_cast<size_t>(got));
  return out;
}

std::string LastErrorText(DWORD code) {
  LPWSTR buffer = nullptr;
  DWORD len = ::FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                   FORMAT_MESSAGE_IGNORE_INSERTS,
                               nullptr, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                               reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
  std::string text;
  if (len != 0 && buffer != nullptr) {
    text = Narrow(std::wstring(buffer, len));
  }
  if (buffer != nullptr) ::LocalFree(buffer);
  if (text.empty()) {
    std::string fallback = "错误代码 ";
    fallback += std::to_string(static_cast<unsigned long>(code));
    return fallback;
  }
  size_t end = text.size();
  while (end > 0) {
    char c = text[end - 1];
    if (c != '\r' && c != '\n' && c != ' ' && c != '\t') break;
    --end;
  }
  text.resize(end);
  return text;
}

namespace {

// Kept for the whole process lifetime once acquired.
HANDLE g_singleton = nullptr;

std::string JoinPathImpl(const std::string& dir, const std::string& name) {
  if (dir.empty()) return name;
  if (name.empty()) return dir;
  char last = dir.back();
  if (last == '\\' || last == '/') {
    // Windows-only helper: normalise the separator to a backslash.
    return dir.substr(0, dir.size() - 1) + "\\" + name;
  }
  return dir + "\\" + name;
}

bool MakeSingleDir(const std::wstring& dir, std::string* err) {
  if (dir.empty()) return true;
  if (::CreateDirectoryW(dir.c_str(), nullptr)) return true;
  DWORD code = ::GetLastError();
  if (code == ERROR_ALREADY_EXISTS) return true;
  if (err != nullptr) {
    *err = "创建目录失败 '" + Narrow(dir) + "': " + LastErrorText(code);
  }
  return false;
}

}  // namespace

bool IsElevated() {
  HANDLE token = nullptr;
  if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
  TOKEN_ELEVATION elevation{};
  DWORD returned = 0;
  bool elevated = false;
  if (::GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &returned)) {
    elevated = elevation.TokenIsElevated != 0;
  }
  ::CloseHandle(token);
  return elevated;
}

bool AcquireSingleton(std::string* err) {
  if (g_singleton != nullptr) return true;
  HANDLE mutex = ::CreateMutexW(nullptr, FALSE, gh::kSingletonName);
  if (mutex == nullptr) {
    if (err != nullptr) *err = "创建单实例互斥体失败: " + LastErrorText(::GetLastError());
    return false;
  }
  if (::GetLastError() == ERROR_ALREADY_EXISTS) {
    ::CloseHandle(mutex);
    if (err != nullptr) *err = "另一个 gh_proxy 实例正在运行";
    return false;
  }
  g_singleton = mutex;
  return true;
}

bool IsInstanceRunning() {
  if (g_singleton != nullptr) return true;
  HANDLE mutex = ::OpenMutexW(SYNCHRONIZE, FALSE, gh::kSingletonName);
  if (mutex == nullptr) return false;
  ::CloseHandle(mutex);
  return true;
}

void ReleaseSingleton() {
  if (g_singleton == nullptr) return;
  ::CloseHandle(g_singleton);
  g_singleton = nullptr;
}

std::string ExeDir() {
  std::vector<wchar_t> buffer(MAX_PATH);
  for (;;) {
    DWORD copied = ::GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (copied == 0) return std::string();
    if (copied < buffer.size()) {
      buffer.resize(copied);
      break;
    }
    if (buffer.size() >= 32768) {
      buffer.resize(32768);
      break;
    }
    buffer.resize(buffer.size() * 2);
  }
  std::wstring path(buffer.begin(), buffer.end());
  size_t slash = path.find_last_of(L"\\/");
  if (slash == std::wstring::npos) return std::string();
  path.resize(slash);
  return Narrow(path);
}

std::string ProgramDataDir() {
  std::string value;
  DWORD needed = ::GetEnvironmentVariableW(L"ProgramData", nullptr, 0);
  if (needed > 0) {
    std::vector<wchar_t> buffer(needed);
    DWORD got = ::GetEnvironmentVariableW(L"ProgramData", buffer.data(), needed);
    if (got > 0 && got < needed) {
      value = Narrow(std::wstring(buffer.data(), got));
    }
  }
  if (value.empty()) return "C:\\ProgramData";
  return value;
}

std::string JoinPath(const std::string& dir, const std::string& name) {
  return JoinPathImpl(dir, name);
}

std::string DefaultStateDir() {
  return JoinPathImpl(ProgramDataDir(), "gh_proxy");
}

bool EnsureDir(const std::string& path, std::string* err) {
  if (path.empty()) {
    if (err != nullptr) *err = "目录路径为空";
    return false;
  }
  std::wstring wide = Widen(path);
  if (wide.empty()) {
    if (err != nullptr) *err = "目录路径无效: " + path;
    return false;
  }
  for (wchar_t& c : wide) {
    if (c == L'/') c = L'\\';
  }
  while (wide.size() > 1 && wide.back() == L'\\') {
    if (wide.size() == 3 && wide[1] == L':') break;
    wide.pop_back();
  }
  if (wide.empty()) return true;

  // A UNC path must keep "\\server\share" intact (it cannot be created).
  size_t start = 0;
  if (wide.size() >= 2 && wide[0] == L'\\' && wide[1] == L'\\') {
    size_t serverEnd = wide.find(L'\\', 2);
    if (serverEnd == std::wstring::npos) return true;  // "\\server": nothing to create
    size_t shareEnd = wide.find(L'\\', serverEnd + 1);
    start = (shareEnd == std::wstring::npos) ? wide.size() : shareEnd;
  }

  for (size_t i = start; i <= wide.size(); ++i) {
    if (i != wide.size() && wide[i] != L'\\') continue;
    if (i == 0) continue;
    std::wstring dir = wide.substr(0, i);
    if (dir.size() == 2 && dir[1] == L':') continue;  // drive letter, not a directory
    if (!MakeSingleDir(dir, err)) return false;
  }
  return true;
}

bool FileExists(const std::string& path) {
  if (path.empty()) return false;
  DWORD attrs = ::GetFileAttributesW(Widen(path).c_str());
  if (attrs == INVALID_FILE_ATTRIBUTES) return false;
  return (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool ReadFileBytes(const std::string& path, std::string* out, std::string* err) {
  if (out != nullptr) out->clear();
  if (path.empty()) {
    if (err != nullptr) *err = "文件路径为空";
    return false;
  }
  HANDLE file = ::CreateFileW(Widen(path).c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) {
    DWORD code = ::GetLastError();
    if (err != nullptr) *err = "无法打开文件 '" + path + "': " + LastErrorText(code);
    return false;
  }
  std::string data;
  const size_t kChunk = 64 * 1024;
  data.resize(kChunk);
  size_t filled = 0;
  for (;;) {
    if (filled == data.size()) data.resize(data.size() * 2);
    DWORD want = static_cast<DWORD>(data.size() - filled);
    if (want > (64u * 1024u * 1024u)) want = 64u * 1024u * 1024u;
    DWORD got = 0;
    if (!::ReadFile(file, &data[filled], want, &got, nullptr)) {
      DWORD code = ::GetLastError();
      ::CloseHandle(file);
      if (err != nullptr) *err = "读取文件失败 '" + path + "': " + LastErrorText(code);
      return false;
    }
    if (got == 0) break;
    filled += got;
  }
  ::CloseHandle(file);
  data.resize(filled);
  if (out != nullptr) *out = std::move(data);
  return true;
}

bool WriteFileAtomic(const std::string& path, const std::string& data, std::string* err) {
  if (path.empty()) {
    if (err != nullptr) *err = "文件路径为空";
    return false;
  }
  std::string temp = path;
  temp += ".tmp";
  temp += std::to_string(static_cast<unsigned long>(::GetCurrentProcessId()));
  temp += ".";
  temp += std::to_string(static_cast<unsigned long long>(::GetTickCount64()));

  HANDLE file = ::CreateFileW(Widen(temp).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) {
    DWORD code = ::GetLastError();
    if (err != nullptr) *err = "无法创建临时文件 '" + temp + "': " + LastErrorText(code);
    return false;
  }

  size_t written = 0;
  const size_t kChunk = 1024 * 1024;
  bool ok = true;
  while (written < data.size()) {
    size_t remaining = data.size() - written;
    DWORD want = static_cast<DWORD>(std::min(remaining, kChunk));
    DWORD got = 0;
    if (!::WriteFile(file, data.data() + written, want, &got, nullptr) || got == 0) {
      DWORD code = ::GetLastError();
      if (err != nullptr) *err = "写入临时文件失败 '" + temp + "': " + LastErrorText(code);
      ok = false;
      break;
    }
    written += got;
  }
  if (ok && !::FlushFileBuffers(file)) {
    DWORD code = ::GetLastError();
    if (err != nullptr) *err = "刷新临时文件失败 '" + temp + "': " + LastErrorText(code);
    ok = false;
  }
  ::CloseHandle(file);
  if (!ok) {
    ::DeleteFileW(Widen(temp).c_str());
    return false;
  }
  const std::wstring tempW = Widen(temp);
  const std::wstring pathW = Widen(path);
  if (::MoveFileExW(tempW.c_str(), pathW.c_str(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    return true;
  }
  DWORD moveErr = ::GetLastError();

  // Some systems (security software, DNS client) keep the target file open or
  // protect it, which makes MoveFileEx fail with access denied even for
  // administrators. Fall back to the other replace APIs before giving up.
  DWORD attributes = ::GetFileAttributesW(pathW.c_str());
  if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_READONLY) != 0) {
    ::SetFileAttributesW(pathW.c_str(), attributes & ~FILE_ATTRIBUTE_READONLY);
    if (::MoveFileExW(tempW.c_str(), pathW.c_str(),
                      MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
      return true;
    }
    moveErr = ::GetLastError();
  }

  DWORD replaceErr = ERROR_SUCCESS;
  if (::ReplaceFileW(pathW.c_str(), tempW.c_str(), nullptr, REPLACEFILE_WRITE_THROUGH, nullptr,
                     nullptr)) {
    return true;
  }
  replaceErr = ::GetLastError();

  DWORD copyErr = ERROR_SUCCESS;
  if (::CopyFileW(tempW.c_str(), pathW.c_str(), FALSE)) {
    ::DeleteFileW(tempW.c_str());
    return true;
  }
  copyErr = ::GetLastError();

  DWORD directErr = ERROR_SUCCESS;
  HANDLE direct = ::CreateFileW(pathW.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (direct != INVALID_HANDLE_VALUE) {
    bool directOk = true;
    if (::SetFilePointer(direct, 0, nullptr, FILE_BEGIN) == INVALID_SET_FILE_POINTER) {
      directOk = false;
    }
    if (directOk && !::SetEndOfFile(direct)) directOk = false;
    size_t directWritten = 0;
    while (directOk && directWritten < data.size()) {
      DWORD want = static_cast<DWORD>(std::min<size_t>(data.size() - directWritten, 1024 * 1024));
      DWORD got = 0;
      if (!::WriteFile(direct, data.data() + directWritten, want, &got, nullptr) || got == 0) {
        directOk = false;
        break;
      }
      directWritten += got;
    }
    if (directOk && !::FlushFileBuffers(direct)) directOk = false;
    ::CloseHandle(direct);
    if (directOk) {
      ::DeleteFileW(tempW.c_str());
      return true;
    }
    directErr = ::GetLastError();
  } else {
    directErr = ::GetLastError();
  }

  ::DeleteFileW(tempW.c_str());
  if (err != nullptr) {
    *err = "替换文件失败 '" + path + "': move=" + LastErrorText(moveErr) +
           ", ReplaceFile=" + LastErrorText(replaceErr) + ", copy=" + LastErrorText(copyErr) +
           ", direct=" + LastErrorText(directErr);
  }
  return false;
}

bool DeleteFileIfExists(const std::string& path) {
  if (path.empty()) return false;
  if (::DeleteFileW(Widen(path).c_str())) return true;
  DWORD code = ::GetLastError();
  return code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND;
}

bool RunCapture(const std::wstring& commandLine, int timeoutMs, std::string* out,
                std::string* err) {
  if (out != nullptr) out->clear();
  if (err != nullptr) err->clear();
  if (commandLine.empty()) {
    if (err != nullptr) *err = "命令行参数为空";
    return false;
  }

  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;
  sa.lpSecurityDescriptor = nullptr;

  HANDLE readPipe = nullptr;
  HANDLE writePipe = nullptr;
  if (!::CreatePipe(&readPipe, &writePipe, &sa, 0)) {
    if (err != nullptr) *err = "创建管道失败: " + LastErrorText(::GetLastError());
    return false;
  }
  ::SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);
  HANDLE nulInput = ::CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES;
  si.hStdOutput = writePipe;
  si.hStdError = writePipe;
  si.hStdInput = (nulInput != INVALID_HANDLE_VALUE) ? nulInput : nullptr;

  PROCESS_INFORMATION pi{};
  std::vector<wchar_t> command(commandLine.begin(), commandLine.end());
  command.push_back(L'\0');

  BOOL started = ::CreateProcessW(nullptr, command.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                                  nullptr, nullptr, &si, &pi);
  DWORD startError = ::GetLastError();
  ::CloseHandle(writePipe);
  if (nulInput != INVALID_HANDLE_VALUE) ::CloseHandle(nulInput);
  if (!started) {
    ::CloseHandle(readPipe);
    if (err != nullptr) *err = "无法启动进程: " + LastErrorText(startError);
    return false;
  }

  const size_t kMaxCapture = 1024 * 1024;
  const size_t kTailCapture = 2048;
  std::string captured;
  std::string tail;
  bool truncated = false;
  auto append = [&](const char* data, DWORD length) {
    if (length == 0) return;
    tail.append(data, length);
    if (tail.size() > kTailCapture) tail.erase(0, tail.size() - kTailCapture);
    size_t room = captured.size() < kMaxCapture ? kMaxCapture - captured.size() : 0;
    size_t take = std::min<size_t>(length, room);
    if (take != 0) captured.append(data, take);
    if (take != length) truncated = true;
  };
  auto drain = [&]() {
    for (;;) {
      DWORD available = 0;
      if (!::PeekNamedPipe(readPipe, nullptr, 0, nullptr, &available, nullptr)) return;
      if (available == 0) return;
      char chunk[8192];
      DWORD want = std::min<DWORD>(available, static_cast<DWORD>(sizeof(chunk)));
      DWORD got = 0;
      if (!::ReadFile(readPipe, chunk, want, &got, nullptr) || got == 0) return;
      append(chunk, got);
    }
  };

  const ULONGLONG startTick = ::GetTickCount64();
  bool killed = false;
  for (;;) {
    drain();
    ULONGLONG elapsed = ::GetTickCount64() - startTick;
    if (timeoutMs > 0 && elapsed >= static_cast<ULONGLONG>(timeoutMs)) {
      ::TerminateProcess(pi.hProcess, 1);
      ::WaitForSingleObject(pi.hProcess, 3000);
      killed = true;
      drain();
      break;
    }
    DWORD waitMs = 20;
    if (timeoutMs > 0) {
      ULONGLONG remaining = static_cast<ULONGLONG>(timeoutMs) - elapsed;
      if (remaining < waitMs) waitMs = static_cast<DWORD>(remaining == 0 ? 1 : remaining);
    }
    DWORD wait = ::WaitForSingleObject(pi.hProcess, waitMs);
    if (wait == WAIT_OBJECT_0) {
      drain();
      break;
    }
  }

  DWORD exitCode = 1;
  ::GetExitCodeProcess(pi.hProcess, &exitCode);
  ::CloseHandle(pi.hThread);
  ::CloseHandle(pi.hProcess);
  ::CloseHandle(readPipe);

  if (out != nullptr) *out = captured;
  if (truncated) {
    // No marker is appended to |out| so callers can still parse it.
  }

  if (killed) {
    if (err != nullptr) {
      *err = "命令执行超时 (超过 " + std::to_string(timeoutMs) + " ms，已终止，exit code " +
             std::to_string(static_cast<unsigned long>(exitCode)) + ")";
      if (!tail.empty()) {
        *err += "\n";
        *err += tail;
      }
    }
    return false;
  }
  if (exitCode != 0) {
    if (err != nullptr) {
      *err = "命令执行失败 (exit code " + std::to_string(static_cast<unsigned long>(exitCode)) + ")";
      if (!tail.empty()) {
        *err += "\n";
        *err += tail;
      }
    }
    return false;
  }
  return true;
}

void FlushDnsCache() {
  HMODULE module = ::LoadLibraryW(L"dnsapi.dll");
  if (module == nullptr) return;
  using FlushFn = BOOL(WINAPI*)();
  FlushFn flush = reinterpret_cast<FlushFn>(
      reinterpret_cast<void*>(::GetProcAddress(module, "DnsFlushResolverCache")));
  if (flush != nullptr) flush();
  ::FreeLibrary(module);
}

std::string Timestamp() {
  SYSTEMTIME st{};
  ::GetLocalTime(&st);
  char buffer[40];
  std::snprintf(buffer, sizeof(buffer), "%04u-%02u-%02u %02u:%02u:%02u",
                static_cast<unsigned>(st.wYear), static_cast<unsigned>(st.wMonth),
                static_cast<unsigned>(st.wDay), static_cast<unsigned>(st.wHour),
                static_cast<unsigned>(st.wMinute), static_cast<unsigned>(st.wSecond));
  return std::string(buffer);
}

std::string HttpDate() {
  static const char* kDays[7] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
  static const char* kMonths[12] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  SYSTEMTIME st{};
  ::GetSystemTime(&st);
  DWORD day = st.wDayOfWeek;
  if (day > 6) day = 0;
  DWORD month = st.wMonth;
  if (month < 1 || month > 12) month = 1;
  char buffer[64];
  std::snprintf(buffer, sizeof(buffer), "%s, %02u %s %04u %02u:%02u:%02u GMT", kDays[day],
                static_cast<unsigned>(st.wDay), kMonths[month - 1],
                static_cast<unsigned>(st.wYear), static_cast<unsigned>(st.wHour),
                static_cast<unsigned>(st.wMinute), static_cast<unsigned>(st.wSecond));
  return std::string(buffer);
}

bool SelfElevate(const std::string& exePath, const std::wstring& parameters, DWORD* errorCode) {
  if (errorCode != nullptr) *errorCode = 0;
  std::wstring widePath = Widen(exePath);
  if (widePath.empty()) {
    if (errorCode != nullptr) *errorCode = ERROR_FILE_NOT_FOUND;
    return false;
  }

  HRESULT comResult = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
  bool comInitialized = SUCCEEDED(comResult);

  SHELLEXECUTEINFOW info{};
  info.cbSize = sizeof(info);
  info.fMask = SEE_MASK_NOCLOSEPROCESS;
  info.lpVerb = L"runas";
  info.lpFile = widePath.c_str();
  info.lpParameters = parameters.empty() ? nullptr : parameters.c_str();
  info.nShow = SW_SHOWNORMAL;

  BOOL launched = ::ShellExecuteExW(&info);
  DWORD lastError = launched ? 0 : ::GetLastError();
  if (comInitialized) ::CoUninitialize();

  if (!launched) {
    if (errorCode != nullptr) *errorCode = lastError;
    return false;
  }
  if (info.hProcess != nullptr) ::CloseHandle(info.hProcess);
  return true;
}

}  // namespace win
