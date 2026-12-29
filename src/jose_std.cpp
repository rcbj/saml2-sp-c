// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "jose_std.hpp"

#include <jwt.h>

#include <memory>

namespace iya::saml::jose_std {
namespace {

struct JwksFree {
  void operator()(jwk_set_t* set) const { jwks_free(set); }
};
struct CheckerFree {
  void operator()(jwt_checker_t* checker) const { jwt_checker_free(checker); }
};

// Canonical unpadded base64url (RFC 7515 section 2): the alphabet only, no
// length that leaves one character over, and zero unused trailing bits, so
// each value has exactly one spelling. libjwt is handed only such text.
bool b64url_text(const std::string& text) {
  if (text.size() % 4 == 1) return false;
  int last = 0;
  for (char c : text) {
    if (c >= 'A' && c <= 'Z') last = c - 'A';
    else if (c >= 'a' && c <= 'z') last = c - 'a' + 26;
    else if (c >= '0' && c <= '9') last = c - '0' + 52;
    else if (c == '-') last = 62;
    else if (c == '_') last = 63;
    else return false;
  }
  if (text.size() % 4 == 2) return (last & 0x0F) == 0;
  if (text.size() % 4 == 3) return (last & 0x03) == 0;
  return true;
}

std::string b64url(const unsigned char* data, size_t len) {
  static const char* alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  out.reserve((len * 4 + 2) / 3);
  size_t i = 0;
  for (; i + 2 < len; i += 3) {
    unsigned int v = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
    out.push_back(alphabet[(v >> 18) & 63]);
    out.push_back(alphabet[(v >> 12) & 63]);
    out.push_back(alphabet[(v >> 6) & 63]);
    out.push_back(alphabet[v & 63]);
  }
  if (len - i == 1) {
    unsigned int v = data[i] << 16;
    out.push_back(alphabet[(v >> 18) & 63]);
    out.push_back(alphabet[(v >> 12) & 63]);
  } else if (len - i == 2) {
    unsigned int v = (data[i] << 16) | (data[i + 1] << 8);
    out.push_back(alphabet[(v >> 18) & 63]);
    out.push_back(alphabet[(v >> 12) & 63]);
    out.push_back(alphabet[(v >> 6) & 63]);
  }
  return out;
}

// The public members libjwt needs, and nothing the caller has already decided
// (kid, use, alg): {"keys":[{...}]}. Every value is base64url text or one of
// the fixed kty and crv names, so nothing needs escaping; anything else fails.
bool member(std::string& out, const char* name, const std::string& value, bool b64) {
  if (value.empty()) return true;
  if (b64 && !b64url_text(value)) return false;
  if (!b64) {
    for (char c : value)
      if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
  }
  out += ",\"";
  out += name;
  out += "\":\"";
  out += value;
  out += "\"";
  return true;
}

bool jwk_set_json(const sigalg::Jwk& key, std::string& out) {
  out = "{\"keys\":[{\"kty\":\"";
  if (key.kty != "RSA" && key.kty != "EC" && key.kty != "OKP") return false;
  out += key.kty + "\"";
  if (!member(out, "crv", key.crv, false) || !member(out, "x", key.x, true) || !member(out, "y", key.y, true) ||
      !member(out, "n", key.n, true) || !member(out, "e", key.e, true)) {
    return false;
  }
  out += "}]}";
  return true;
}

}  // namespace

bool verify(const std::string& alg, const sigalg::Jwk& key, const std::string& signing_input, const unsigned char* sig,
            size_t sig_len) {
  if (sig == nullptr || sig_len == 0) return false;
  jwt_alg_t id = jwt_str_alg(alg.c_str());
  // Never JWT_ALG_NONE: the caller refuses "none" before, and an unknown name
  // comes back as JWT_ALG_INVAL.
  if (id == JWT_ALG_NONE || id == JWT_ALG_INVAL) return false;
  std::string json;
  if (!jwk_set_json(key, json)) return false;
  std::unique_ptr<jwk_set_t, JwksFree> set(jwks_create_strn(json.data(), json.size()));
  if (!set || jwks_error_any(set.get()) || jwks_item_count(set.get()) != 1) return false;
  const jwk_item_t* item = jwks_item_get(set.get(), 0);
  if (!item || jwks_item_error(item)) return false;
  std::unique_ptr<jwt_checker_t, CheckerFree> checker(jwt_checker_new());
  if (!checker) return false;
  if (jwt_checker_setalgs(checker.get(), &id, 1) != 0 || jwt_checker_setkey(checker.get(), id, item) != 0) return false;
  // The receiver checks iss, aud, iat and the events itself; a Security Event
  // Token has no exp or nbf to check (RFC 8417 section 2.2).
  jwt_checker_claim_del(checker.get(), JWT_CLAIM_EXP);
  jwt_checker_claim_del(checker.get(), JWT_CLAIM_NBF);
  std::string token = signing_input + "." + b64url(sig, sig_len);
  return jwt_checker_verify(checker.get(), token.c_str()) == 0;
}

}  // namespace iya::saml::jose_std
