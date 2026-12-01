#pragma once
#include "common.h"

namespace cert {

using gh::Config;
using gh::Log;

struct LeafCert {
  PCCERT_CONTEXT ctx = nullptr;
};

// Looks up CN=github.com with a private key in the configured store
// ("machine" or "user"). Does not create certificates.
bool AcquireLeaf(const Config& cfg, LeafCert* leaf, std::string* err);
void FreeLeaf(LeafCert* leaf);

// Ensures a valid leaf exists (creates/renews through scripts/make-certs.ps1
// when needed) and that the local root CA is trusted.
bool EnsureInstalled(Config& cfg, const std::string& exeDir, Log& log, std::string* err);

// Removes our CA (including its root trust) and leaf certificate.
bool Uninstall(Config& cfg, const std::string& exeDir, Log& log, std::string* err);

bool CaTrusted(const Config& cfg, bool* trusted, std::string* err);

// Reads %state_dir%\cert_state.txt written by make-certs.ps1.
bool ReadState(const Config& cfg, std::string* caThumbprint, std::string* leafThumbprint,
               std::string* leafNotAfter, std::string* caPemPath, std::string* caCerPath,
               std::string* err, std::string* leafDnsNames = nullptr);

}  // namespace cert
