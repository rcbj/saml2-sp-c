// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "jose_std.hpp"
#include "crypto_table.hpp"

#include <openssl/core_names.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <jwt.h>

#include <memory>
#include <mutex>
#include <vector>

namespace iya::saml::jose_std {
bool verify_with(jwt_alg_t id, const std::string& set_json, const std::string& signing_input, const unsigned char* sig,
                 size_t sig_len);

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

// OpenSSL 3.5 fills caches on the first use of each kind of key and each
// algorithm (the fetched methods, the encoders and decoders libjwt and this
// library read and write keys with), and looks them up with lock-free,
// RCU-style reads. Those are correct, but ThreadSanitizer cannot see their
// ordering in an uninstrumented libcrypto and reports two threads' first
// uses as a race. init() makes the first use happen once per process, under
// std::call_once, before any verification by either provider
// (sigalg::verify_jws calls it first): it fetches the methods every row
// uses, reads and writes one key of each kind, and runs every Standard JWS
// algorithm through libjwt against one key of each kty and curve with a
// signature that does not verify. tests/tsan.supp covers what it misses.
struct Warm {
  std::string kty;
  std::string json;  // the one-key JWK set
};

void warm_key(std::vector<Warm>& out, const char* kty, EVP_PKEY* key, const char* crv) {
  if (key == nullptr) return;
  std::string json = std::string("{\"keys\":[{\"kty\":\"") + kty + "\"";
  if (std::string(kty) == "EC") {
    unsigned char point[1 + 2 * 66];
    size_t len = 0;
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, point, sizeof point, &len) == 1 &&
        len > 1 && point[0] == 4) {
      size_t half = (len - 1) / 2;
      json += std::string(",\"crv\":\"") + crv + "\",\"x\":\"" + b64url(point + 1, half) + "\",\"y\":\"" +
              b64url(point + 1 + half, half) + "\"";
    }
  } else {
    unsigned char raw[57];
    size_t len = sizeof raw;
    if (EVP_PKEY_get_raw_public_key(key, raw, &len) == 1)
      json += std::string(",\"crv\":\"") + crv + "\",\"x\":\"" + b64url(raw, len) + "\"";
  }
  EVP_PKEY_free(key);
  json += "}]}";
  out.push_back({std::string(kty) + ":" + crv, json});
}

// A 2048-bit odd modulus with e = 65537: an RSA public key needs no primes
// to be encoded, decoded or used.
std::string warm_modulus() {
  std::string n(256, '\0');
  n[0] = static_cast<char>(0xC0);
  n[255] = 1;
  return n;
}

EVP_PKEY* warm_rsa_public() {
  std::string n = warm_modulus();
  BIGNUM* bn = BN_bin2bn(reinterpret_cast<const unsigned char*>(n.data()), static_cast<int>(n.size()), nullptr);
  BIGNUM* be = BN_new();
  OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
  OSSL_PARAM* params = nullptr;
  EVP_PKEY* key = nullptr;
  if (bn && be && bld && BN_set_word(be, 65537) == 1 && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, bn) == 1 &&
      OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, be) == 1)
    params = OSSL_PARAM_BLD_to_param(bld);
  EVP_PKEY_CTX* ctx = params ? EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr) : nullptr;
  if (ctx == nullptr || EVP_PKEY_fromdata_init(ctx) != 1 || EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) != 1)
    key = nullptr;
  EVP_PKEY_CTX_free(ctx);
  OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(bld);
  BN_free(be);
  BN_free(bn);
  return key;
}

std::vector<Warm> warm_keys() {
  std::vector<Warm> out;
  std::string n = warm_modulus();
  out.push_back({"RSA", "{\"keys\":[{\"kty\":\"RSA\",\"n\":\"" +
                            b64url(reinterpret_cast<const unsigned char*>(n.data()), n.size()) +
                            "\",\"e\":\"AQAB\"}]}"});
  for (const char* curve : {"P-256", "P-384", "P-521", "secp256k1"})
    warm_key(out, "EC", EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", curve), curve);
  warm_key(out, "OKP", EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"), "Ed25519");
  warm_key(out, "OKP", EVP_PKEY_Q_keygen(nullptr, nullptr, "ED448"), "Ed448");
  return out;
}

const char* warm_key_for(const std::string& alg) {
  if (alg[0] == 'R' || alg[0] == 'P') return "RSA";
  if (alg == "ES256") return "EC:P-256";
  if (alg == "ES384") return "EC:P-384";
  if (alg == "ES512") return "EC:P-521";
  if (alg == "ES256K") return "EC:secp256k1";
  return nullptr;
}


}  // namespace

// The signature of signing_input under the one key of a one-key JWK set, by
// libjwt, with alg the only algorithm it accepts.
void init() {
  static std::once_flag once;
  std::call_once(once, [] {
    // The methods every row's provider fetches from OpenSSL's default
    // provider, this library's own code included.
    for (const char* name : {"RSA", "EC", "ED25519", "ED448", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s",
                             "SLH-DSA-SHAKE-128s"}) {
      EVP_KEYMGMT_free(EVP_KEYMGMT_fetch(nullptr, name, nullptr));
      EVP_SIGNATURE_free(EVP_SIGNATURE_fetch(nullptr, name, nullptr));
    }
    for (const char* name : {"SHA256", "SHA384", "SHA512", "SHAKE256"}) EVP_MD_free(EVP_MD_fetch(nullptr, name, nullptr));
    // The decoders a certificate's or a PEM file's key is read with, and the
    // encoders it is written with, for each kind of key.
    for (const char* kind : {"RSA", "EC", "ED25519", "ED448"}) {
      // RSA without generating a key: the public key of the warm-up modulus.
      EVP_PKEY* key = std::string(kind) == "RSA" ? warm_rsa_public()
                      : std::string(kind) == "EC" ? EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256")
                                                  : EVP_PKEY_Q_keygen(nullptr, nullptr, kind);
      if (key == nullptr) continue;
      unsigned char* der = nullptr;
      int len = i2d_PUBKEY(key, &der);
      if (len > 0) {
        const unsigned char* in = der;
        EVP_PKEY_free(d2i_PUBKEY(nullptr, &in, len));
      }
      OPENSSL_free(der);
      BIO* bio = BIO_new(BIO_s_mem());
      if (bio && std::string(kind) != "RSA" && PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr) == 1)
        EVP_PKEY_free(PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr));
      BIO_free(bio);
      bio = BIO_new(BIO_s_mem());
      if (bio && PEM_write_bio_PUBKEY(bio, key) == 1) EVP_PKEY_free(PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr));
      BIO_free(bio);
      EVP_PKEY_free(key);
    }
    std::vector<Warm> keys = warm_keys();
    // {"alg":"<alg>"}, then the payload "e30" ({}).
    for (const auto& row : crypto::table()) {
      if (row.family != crypto::Family::JwsVerify || row.provider != crypto::Provider::Standard) continue;
      std::string alg = row.id;
      jwt_alg_t id = jwt_str_alg(alg.c_str());
      std::string header = "{\"alg\":\"" + alg + "\"}";
      std::string input = b64url(reinterpret_cast<const unsigned char*>(header.data()), header.size()) + ".e30";
      std::vector<unsigned char> sig(alg == "EdDSA" ? 64 : alg[0] == 'E' ? 132 : 256, 1);
      const char* want = warm_key_for(alg);
      for (const auto& key : keys) {
        bool fits = want ? key.kty == want : key.kty.rfind("OKP:", 0) == 0;
        if (!fits) continue;
        size_t len = sig.size();
        if (alg == "ES256" || alg == "ES256K") len = 64;
        if (alg == "ES384") len = 96;
        if (alg == "EdDSA" && key.kty == "OKP:Ed448") len = 114;
        std::vector<unsigned char> bad(len, 1);
        verify_with(id, key.json, input, bad.data(), bad.size());
      }
    }
  });
}

bool verify_with(jwt_alg_t id, const std::string& set_json, const std::string& signing_input, const unsigned char* sig,
                 size_t sig_len) {
  if (sig == nullptr || sig_len == 0) return false;
  // Never JWT_ALG_NONE: the caller refuses "none" before, and an unknown name
  // comes back as JWT_ALG_INVAL.
  if (id == JWT_ALG_NONE || id == JWT_ALG_INVAL) return false;
  std::unique_ptr<jwk_set_t, JwksFree> set(jwks_create_strn(set_json.data(), set_json.size()));
  if (!set || jwks_error_any(set.get()) || jwks_item_count(set.get()) != 1) return false;
  const jwk_item_t* item = jwks_item_get(set.get(), 0);
  if (!item || jwks_item_error(item)) return false;
  std::unique_ptr<jwt_checker_t, CheckerFree> checker(jwt_checker_new());
  if (!checker) return false;
  if (jwt_checker_setalgs(checker.get(), &id, 1) != 0 || jwt_checker_setkey(checker.get(), id, item) != 0) return false;
  // Only the signature: the caller checks every claim itself (iss, aud, iat,
  // exp where its protocol has one) and says which failed, so libjwt's own
  // exp and nbf checks are off.
  if (jwt_checker_time_leeway(checker.get(), JWT_CLAIM_EXP, -1) != 0 ||
      jwt_checker_time_leeway(checker.get(), JWT_CLAIM_NBF, -1) != 0)
    return false;
  // The signing input is BASE64URL(header) "." BASE64URL(payload), each
  // canonical (the caller decoded it strictly; this checks again). libjwt
  // reads the payload as a JSON object, as every caller's protocol has it.
  size_t dot = signing_input.find('.');
  if (dot == std::string::npos || signing_input.find('.', dot + 1) != std::string::npos) return false;
  if (dot == 0 || !b64url_text(signing_input.substr(0, dot)) || !b64url_text(signing_input.substr(dot + 1)))
    return false;
  std::string token = signing_input + "." + b64url(sig, sig_len);
  return jwt_checker_verify(checker.get(), token.c_str()) == 0;
}

bool verify(const std::string& alg, const sigalg::Jwk& key, const std::string& signing_input, const unsigned char* sig,
            size_t sig_len) {
  init();
  std::string json;
  if (!jwk_set_json(key, json)) return false;
  return verify_with(jwt_str_alg(alg.c_str()), json, signing_input, sig, sig_len);
}

}  // namespace iya::saml::jose_std
