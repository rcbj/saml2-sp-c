// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Compact JWS made with OpenSSL alone, for the tests that need a token no
// vector carries: an RSASSA-PSS signature with a chosen salt length, and a
// header or payload with a member named twice. Nothing here is the library's
// code, so a fault in the library cannot make these tokens agree with it.

#pragma once

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include <stdexcept>
#include <string>
#include <vector>

namespace jws_forge {

inline std::string b64u(const unsigned char* data, size_t len) {
  static const char* abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  size_t i = 0;
  for (; i + 2 < len; i += 3) {
    unsigned v = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
    out += abc[(v >> 18) & 63];
    out += abc[(v >> 12) & 63];
    out += abc[(v >> 6) & 63];
    out += abc[v & 63];
  }
  if (len - i == 1) {
    unsigned v = data[i] << 16;
    out += abc[(v >> 18) & 63];
    out += abc[(v >> 12) & 63];
  } else if (len - i == 2) {
    unsigned v = (data[i] << 16) | (data[i + 1] << 8);
    out += abc[(v >> 18) & 63];
    out += abc[(v >> 12) & 63];
    out += abc[(v >> 6) & 63];
  }
  return out;
}

inline std::string b64u(const std::string& s) {
  return b64u(reinterpret_cast<const unsigned char*>(s.data()), s.size());
}

struct Key {
  EVP_PKEY* pkey = nullptr;
  std::string jwks;
  Key() = default;
  Key(const Key&) = delete;
  Key& operator=(const Key&) = delete;
  ~Key() { EVP_PKEY_free(pkey); }
};

inline std::string bn_b64u(EVP_PKEY* pkey, const char* name, size_t pad) {
  BIGNUM* bn = nullptr;
  if (EVP_PKEY_get_bn_param(pkey, name, &bn) != 1) throw std::runtime_error(std::string("no ") + name);
  size_t n = pad ? pad : static_cast<size_t>(BN_num_bytes(bn));
  std::vector<unsigned char> buf(n);
  BN_bn2binpad(bn, buf.data(), static_cast<int>(n));
  BN_free(bn);
  return b64u(buf.data(), buf.size());
}

// A fresh key for alg ("PS256", "ES256" or "ML-DSA-44") and its JWKS, kid "forge".
inline void make_key(const std::string& alg, Key& key) {
  if (alg[0] == 'P') {
    key.pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(2048));
    if (!key.pkey) throw std::runtime_error("RSA keygen");
    key.jwks = "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"forge\",\"use\":\"sig\",\"n\":\"" +
               bn_b64u(key.pkey, OSSL_PKEY_PARAM_RSA_N, 0) + "\",\"e\":\"" +
               bn_b64u(key.pkey, OSSL_PKEY_PARAM_RSA_E, 0) + "\"}]}";
  } else if (alg == "ES256") {
    key.pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
    if (!key.pkey) throw std::runtime_error("EC keygen");
    key.jwks = "{\"keys\":[{\"kty\":\"EC\",\"kid\":\"forge\",\"use\":\"sig\",\"crv\":\"P-256\",\"x\":\"" +
               bn_b64u(key.pkey, OSSL_PKEY_PARAM_EC_PUB_X, 32) + "\",\"y\":\"" +
               bn_b64u(key.pkey, OSSL_PKEY_PARAM_EC_PUB_Y, 32) + "\"}]}";
  } else {
    key.pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, alg.c_str());
    if (!key.pkey) throw std::runtime_error(alg + " keygen");
    unsigned char pub[4096];
    size_t len = 0;
    if (EVP_PKEY_get_octet_string_param(key.pkey, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof pub, &len) != 1)
      throw std::runtime_error(alg + " public key");
    key.jwks = "{\"keys\":[{\"kty\":\"AKP\",\"kid\":\"forge\",\"use\":\"sig\",\"alg\":\"" + alg + "\",\"pub\":\"" +
               b64u(pub, len) + "\"}]}";
  }
}

// header and payload are JSON texts, put in the token as they are. salt is
// the PSS salt length (RSA_PSS_SALTLEN_DIGEST, _MAX or a number of octets).
inline std::string sign(const std::string& alg, const Key& key, const std::string& header, const std::string& payload,
                        int salt = RSA_PSS_SALTLEN_DIGEST) {
  std::string input = b64u(header) + "." + b64u(payload);
  const EVP_MD* md = nullptr;
  if (alg == "PS256" || alg == "ES256") md = EVP_sha256();
  if (alg == "PS384") md = EVP_sha384();
  if (alg == "PS512") md = EVP_sha512();
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  EVP_PKEY_CTX* pctx = nullptr;
  if (!ctx || EVP_DigestSignInit(ctx, &pctx, md, nullptr, key.pkey) != 1) throw std::runtime_error("sign init");
  if (alg[0] == 'P') {
    EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING);
    EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, salt);
    EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md);
  }
  size_t len = 0;
  const auto* data = reinterpret_cast<const unsigned char*>(input.data());
  if (EVP_DigestSign(ctx, nullptr, &len, data, input.size()) != 1) throw std::runtime_error("sign size");
  std::vector<unsigned char> sig(len);
  if (EVP_DigestSign(ctx, sig.data(), &len, data, input.size()) != 1) throw std::runtime_error("sign");
  sig.resize(len);
  EVP_MD_CTX_free(ctx);
  if (alg == "ES256") {
    const unsigned char* p = sig.data();
    ECDSA_SIG* es = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(sig.size()));
    if (!es) throw std::runtime_error("ECDSA DER");
    std::vector<unsigned char> raw(64);
    BN_bn2binpad(ECDSA_SIG_get0_r(es), raw.data(), 32);
    BN_bn2binpad(ECDSA_SIG_get0_s(es), raw.data() + 32, 32);
    ECDSA_SIG_free(es);
    sig = raw;
  }
  return input + "." + b64u(sig.data(), sig.size());
}

}  // namespace jws_forge
