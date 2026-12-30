// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Redaction and the opt-in process hardening (docs/token-cache.md).

#include "iya/saml.hpp"

#include <ostream>

#include "token_cache.hpp"

namespace iya::saml {

std::ostream& operator<<(std::ostream& out, const KeyPair& pair) {
  return out << "KeyPair{private_key_pem=" << (pair.private_key_pem.empty() ? "<none>" : "<redacted>")
             << ", fingerprint_sha256=" << pair.fingerprint_sha256 << ", valid_to=" << pair.valid_to << "}";
}

void harden_process(unsigned flags) {
  std::string failed = tokencache::Harden(flags);
  if (!failed.empty()) throw Failure("config", "process hardening failed: " + failed);
}

}  // namespace iya::saml
