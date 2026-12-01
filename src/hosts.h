#pragma once
#include "common.h"

namespace hosts {

std::string SystemHostsPath();

bool ContainsBlock(const std::string& path, bool* present, std::string* err);
// Adds or updates the managed block. |extraHosts| are mapped to 127.0.0.1 in
// addition to github.com.
bool AddBlock(const std::string& path, std::string* err,
              const std::vector<std::string>& extraHosts = {});
bool RemoveBlock(const std::string& path, std::string* err);

// True if the hosts file maps github.com to something outside our managed
// block (may shadow or conflict with our entry). Detail receives the line.
bool FindOtherGithubMapping(const std::string& path, bool* found, std::string* detail, std::string* err);

}  // namespace hosts
