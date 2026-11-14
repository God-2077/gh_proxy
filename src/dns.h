#pragma once
#include "common.h"

namespace dns {

// Resolves A records for |host| WITHOUT consulting the hosts file or the
// Windows resolver cache: raw UDP queries to the DNS servers configured on
// the adapters, with a DnsQuery(NO_HOSTS_FILE|BYPASS_CACHE) fallback.
std::vector<std::string> ResolveBypassHosts(const std::string& host, std::string* err);

}  // namespace dns
