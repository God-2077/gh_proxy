#include "hosts.h"

#include "win_util.h"

#include <cstring>
#include <vector>

namespace hosts {
namespace {

constexpr const char* kBeginMarker =
    "# >>> gh_proxy managed block BEGIN (github.com -> 127.0.0.1) >>>";
constexpr const char* kEndMarker = "# <<< gh_proxy managed block END <<<";
constexpr const char* kMappingLine = "127.0.0.1 github.com";

struct Line {
  size_t begin = 0;       // First byte of the line.
  size_t contentEnd = 0;  // First byte past the content (EOL stripped).
  size_t end = 0;         // First byte past the line, including its EOL.
};

// Splits |data| into physical lines. A final line without EOL is included.
std::vector<Line> SplitLines(const std::string& data) {
  std::vector<Line> lines;
  size_t position = 0;
  while (position < data.size()) {
    Line line;
    line.begin = position;
    size_t newline = data.find('\n', position);
    if (newline == std::string::npos) {
      line.end = data.size();
      line.contentEnd = data.size();
    } else {
      line.end = newline + 1;
      line.contentEnd = newline;
      if (line.contentEnd > line.begin && data[line.contentEnd - 1] == '\r') {
        --line.contentEnd;
      }
    }
    lines.push_back(line);
    position = line.end;
  }
  return lines;
}

bool LineEquals(const std::string& data, const Line& line, const char* text) {
  size_t length = std::strlen(text);
  return (line.contentEnd - line.begin) == length &&
         std::memcmp(data.data() + line.begin, text, length) == 0;
}

bool ContainsBlockInData(const std::string& data) {
  std::vector<Line> lines = SplitLines(data);
  for (size_t i = 0; i < lines.size(); ++i) {
    if (!LineEquals(data, lines[i], kBeginMarker)) continue;
    for (size_t j = i + 1; j < lines.size(); ++j) {
      if (LineEquals(data, lines[j], kEndMarker)) return true;
    }
    return false;
  }
  return false;
}

// Keeps the hosts file's existing line ending style.
std::string DetectEol(const std::string& data) {
  size_t newline = data.find('\n');
  if (newline == std::string::npos) return "\r\n";
  if (newline > 0 && data[newline - 1] == '\r') return "\r\n";
  return "\n";
}

std::string BuildBlock(const std::string& eol) {
  std::string block;
  block.reserve(160);
  block += kBeginMarker;
  block += eol;
  block += kMappingLine;
  block += eol;
  block += kEndMarker;
  block += eol;
  return block;
}

}  // namespace

std::string SystemHostsPath() {
  std::string systemRoot;
  DWORD needed = ::GetEnvironmentVariableW(L"SystemRoot", nullptr, 0);
  if (needed > 0) {
    std::vector<wchar_t> buffer(needed);
    DWORD got = ::GetEnvironmentVariableW(L"SystemRoot", buffer.data(), needed);
    if (got > 0 && got < needed) {
      systemRoot = win::Narrow(std::wstring(buffer.data(), got));
    }
  }
  if (systemRoot.empty()) {
    systemRoot = "C:\\Windows";
  }
  while (!systemRoot.empty() && (systemRoot.back() == '\\' || systemRoot.back() == '/')) {
    systemRoot.pop_back();
  }
  return systemRoot + "\\System32\\drivers\\etc\\hosts";
}

bool ContainsBlock(const std::string& path, bool* present, std::string* err) {
  if (present != nullptr) *present = false;
  std::string data;
  if (!win::ReadFileBytes(path, &data, err)) return false;
  if (present != nullptr) *present = ContainsBlockInData(data);
  return true;
}

bool AddBlock(const std::string& path, std::string* err) {
  std::string data;
  if (win::FileExists(path)) {
    if (!win::ReadFileBytes(path, &data, err)) return false;
  }
  if (ContainsBlockInData(data)) return true;  // Already present.

  std::string eol = DetectEol(data);
  std::string updated;
  updated.reserve(data.size() + 192);
  updated = data;
  if (!updated.empty() && updated.back() != '\n') {
    updated += eol;  // Terminate the previous last line before appending.
  }
  updated += BuildBlock(eol);
  return win::WriteFileAtomic(path, updated, err);
}

bool RemoveBlock(const std::string& path, std::string* err) {
  if (!win::FileExists(path)) return true;  // Nothing to remove.
  std::string data;
  if (!win::ReadFileBytes(path, &data, err)) return false;

  bool removed = false;
  for (;;) {
    std::vector<Line> lines = SplitLines(data);
    size_t beginIndex = lines.size();
    for (size_t i = 0; i < lines.size(); ++i) {
      if (LineEquals(data, lines[i], kBeginMarker)) {
        beginIndex = i;
        break;
      }
    }
    if (beginIndex == lines.size()) break;
    size_t endIndex = lines.size();
    for (size_t j = beginIndex + 1; j < lines.size(); ++j) {
      if (LineEquals(data, lines[j], kEndMarker)) {
        endIndex = j;
        break;
      }
    }
    size_t eraseBegin = lines[beginIndex].begin;
    size_t eraseEnd = (endIndex == lines.size()) ? data.size() : lines[endIndex].end;
    data.erase(eraseBegin, eraseEnd - eraseBegin);
    removed = true;
  }
  if (!removed) return true;
  return win::WriteFileAtomic(path, data, err);
}

bool FindOtherGithubMapping(const std::string& path, bool* found, std::string* detail,
                            std::string* err) {
  if (found != nullptr) *found = false;
  if (detail != nullptr) detail->clear();

  std::string data;
  if (!win::ReadFileBytes(path, &data, err)) return false;

  bool inBlock = false;
  std::vector<Line> lines = SplitLines(data);
  for (const Line& line : lines) {
    std::string content = data.substr(line.begin, line.contentEnd - line.begin);
    if (inBlock) {
      if (content == kEndMarker) inBlock = false;
      continue;
    }
    if (content == kBeginMarker) {
      inBlock = true;
      continue;
    }

    size_t start = 0;
    while (start < content.size() && (content[start] == ' ' || content[start] == '\t')) ++start;
    if (start >= content.size() || content[start] == '#') continue;  // Blank or comment.

    std::vector<std::string> tokens;
    size_t position = start;
    while (position < content.size()) {
      while (position < content.size() &&
             (content[position] == ' ' || content[position] == '\t')) {
        ++position;
      }
      if (position >= content.size()) break;
      if (content[position] == '#') break;  // Inline comment.
      size_t tokenEnd = position;
      while (tokenEnd < content.size() && content[tokenEnd] != ' ' &&
             content[tokenEnd] != '\t') {
        ++tokenEnd;
      }
      tokens.push_back(content.substr(position, tokenEnd - position));
      position = tokenEnd;
    }
    if (tokens.size() < 2) continue;  // Only an address, no host names.

    bool isGithub = false;
    for (size_t i = 1; i < tokens.size(); ++i) {
      if (gh::IEquals(tokens[i], "github.com")) {
        isGithub = true;
        break;
      }
    }
    if (isGithub) {
      if (found != nullptr) *found = true;
      if (detail != nullptr) *detail = content;
      return true;
    }
  }
  return true;
}

}  // namespace hosts
