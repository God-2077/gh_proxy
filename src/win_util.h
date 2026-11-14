#pragma once
#include "common.h"

namespace win {

extern std::atomic<bool> g_stop;

bool IsElevated();

// Named mutex so that only one proxy instance runs per logon session.
// Returns false with message in *err when another instance is running.
bool AcquireSingleton(std::string* err);
bool IsInstanceRunning();
void ReleaseSingleton();

std::string ExeDir();
std::string ProgramDataDir();
std::string JoinPath(const std::string& dir, const std::string& name);
std::string DefaultStateDir();
bool EnsureDir(const std::string& path, std::string* err);
bool FileExists(const std::string& path);
bool ReadFileBytes(const std::string& path, std::string* out, std::string* err);
bool WriteFileAtomic(const std::string& path, const std::string& data, std::string* err);
bool DeleteFileIfExists(const std::string& path);

// Runs a command line (e.g. powershell.exe ...), captures stdout+stderr.
bool RunCapture(const std::wstring& commandLine, int timeoutMs, std::string* out, std::string* err);

std::string LastErrorText(DWORD code);
void FlushDnsCache();
std::wstring Widen(const std::string& s);
std::string Narrow(const std::wstring& s);
std::string Timestamp();
std::string HttpDate();

// Launches the given executable with "runas". Returns true when a new process
// was started; returns false (with GetLastError code) when UAC was cancelled or
// launching failed.
bool SelfElevate(const std::string& exePath, const std::wstring& parameters, DWORD* errorCode);

}  // namespace win
