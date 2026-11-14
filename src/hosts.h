#pragma once
#include "common.h"

namespace hosts {

std::string SystemHostsPath();

bool ContainsBlock(const std::string& path, bool* present, std::string* err);
bool AddBlock(const std::string& path, std::string* err);
bool RemoveBlock(const std::string& path, std::string* err);

// True if the hosts file maps github.com to something outside our managed
// block (may shadow or conflict with our entry). Detail receives the line.
bool FindOtherGithubMapping(const std::string& path, bool* found, std::string* detail, std::string* err);

}  // namespace hosts
