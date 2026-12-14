// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Binds tests/sig_vectors.cpp to this library's C API: a Security Event Token is
// verified with iya_saml_verify_jws (the receiver's check), an XML signature
// with iya_saml_signature_verifies (the check a Response or Assertion gets)
// against the vector's certificate.

#pragma once

#include "iya_saml.h"
#include "sigalg.hpp"

#include <cstdlib>
#include <string>
#include <vector>

#define SIG_VECTORS_XML 1
#define SIG_VECTORS_ID_TOKEN 0

struct Outcome {
  bool ok = false;
  std::string payload;
  std::string code;
  std::string message;
};

constexpr const char* kSignatureCode = "signature";

inline Outcome verify_set(const std::string& token, const std::string& jwks_json) {
  Outcome out;
  iya_saml_error err{};
  char* payload = nullptr;
  if (iya_saml_verify_jws(token.c_str(), jwks_json.c_str(), &payload, &err) == 0) {
    out.ok = true;
    if (payload) out.payload = payload;
  } else {
    out.code = err.code;
    out.message = err.message;
  }
  std::free(payload);
  return out;
}

inline Outcome verify_xml(const std::string& xml, const std::string& cert_pem) {
  Outcome out;
  iya_saml_error err{};
  if (iya_saml_signature_verifies(xml.c_str(), cert_pem.c_str(), &err) == 0) {
    out.ok = true;
  } else {
    out.code = err.code;
    out.message = err.message;
  }
  return out;
}

inline const std::vector<std::string>& jws_allow_list() { return iya::saml::sigalg::jws_algorithms(); }
inline const std::vector<std::string>& xml_allow_list() { return iya::saml::sigalg::xml_signature_methods(); }
