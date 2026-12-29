// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "xmlenc.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/kdf.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#include <memory>

namespace iya::saml::xmlenc {

const char* const kDecryptFailed = "the encrypted data could not be decrypted with this service provider's key";

namespace {

[[noreturn]] void fail() { throw Error(kDecryptFailed); }

const Cipher kCiphers[] = {
    {kAes256Gcm, true, 32}, {kAes128Gcm, true, 16}, {kAes256Cbc, false, 32}, {kAes128Cbc, false, 16},
};

struct CtxFree {
  void operator()(EVP_CIPHER_CTX* c) const { EVP_CIPHER_CTX_free(c); }
  void operator()(EVP_PKEY_CTX* c) const { EVP_PKEY_CTX_free(c); }
  void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); }
  void operator()(EVP_KDF* k) const { EVP_KDF_free(k); }
  void operator()(EVP_KDF_CTX* k) const { EVP_KDF_CTX_free(k); }
  void operator()(EVP_CIPHER* c) const { EVP_CIPHER_free(c); }
};
template <class T>
using Owned = std::unique_ptr<T, CtxFree>;

const char* mlkem_name(const std::string& uri) {
  if (uri == kMlKem512) return "ML-KEM-512";
  if (uri == kMlKem768) return "ML-KEM-768";
  if (uri == kMlKem1024) return "ML-KEM-1024";
  return nullptr;
}

std::string ec_group(EVP_PKEY* key) {
  char name[64] = {0};
  size_t len = 0;
  if (EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME, name, sizeof name, &len) != 1) return "";
  return name;
}

int hex_value(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

// A ConcatKDF bit string: hex, first octet the count of padding bits (only 0 is used).
std::string bit_string(const std::string& hex) {
  if (hex.size() < 2 || hex.size() % 2) throw Error("a ConcatKDF parameter is not a hex bit string");
  std::string out;
  for (size_t i = 0; i < hex.size(); i += 2) {
    int hi = hex_value(hex[i]);
    int lo = hex_value(hex[i + 1]);
    if (hi < 0 || lo < 0) throw Error("a ConcatKDF parameter is not a hex bit string");
    out.push_back(static_cast<char>(hi * 16 + lo));
  }
  if (out[0] != 0) throw Error("a ConcatKDF parameter with padding bits is not supported");
  return out.substr(1);
}

const EVP_MD* digest_by_uri(const std::string& uri) {
  if (uri == "http://www.w3.org/2001/04/xmlenc#sha256") return EVP_sha256();
  if (uri == "http://www.w3.org/2001/04/xmldsig-more#sha384") return EVP_sha384();
  if (uri == "http://www.w3.org/2001/04/xmlenc#sha512") return EVP_sha512();
  return nullptr;
}

}  // namespace

const Cipher* content_cipher(const std::string& uri) {
  for (const auto& c : kCiphers)
    if (uri == c.uri) return &c;
  return nullptr;
}

std::vector<std::string> content_ciphers(bool allow_cbc) {
  std::vector<std::string> out;
  for (const auto& c : kCiphers)
    if (c.gcm || allow_cbc) out.push_back(c.uri);
  return out;
}

std::string key_kind(EVP_PKEY* key) {
  if (!key) return "";
  if (EVP_PKEY_is_a(key, "RSA")) return "RSA";
  if (EVP_PKEY_is_a(key, "EC")) return "EC";
  for (const char* name : {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"})
    if (EVP_PKEY_is_a(key, name)) return name;
  return "";
}

std::vector<std::string> key_management_for(EVP_PKEY* key) {
  std::string kind = key_kind(key);
  if (kind == "RSA") return {kRsaOaep11, kRsaOaepMgf1p};
  if (kind == "EC") return {kEcdhEs, kKwAes256};
  if (kind == "ML-KEM-512") return {kMlKem512};
  if (kind == "ML-KEM-768") return {kMlKem768};
  if (kind == "ML-KEM-1024") return {kMlKem1024};
  return {};
}

void check_decryption_key(EVP_PKEY* key) {
  std::string kind = key_kind(key);
  if (kind.empty()) {
    const char* name = key ? EVP_PKEY_get0_type_name(key) : nullptr;
    throw Error(std::string("a ") + (name ? name : "key of unknown type") +
                " key cannot decrypt; use RSA (2048 bits or more), EC P-256/P-384/P-521 or ML-KEM-512/768/1024");
  }
  if (kind == "RSA" && EVP_PKEY_get_bits(key) < 2048)
    throw Error("the RSA decryption key is " + std::to_string(EVP_PKEY_get_bits(key)) + " bits; 2048 or more is required");
  if (kind == "EC") {
    std::string group = ec_group(key);
    if (group != "prime256v1" && group != "secp384r1" && group != "secp521r1")
      throw Error("the EC decryption key is on " + (group.empty() ? std::string("an unknown curve") : group) +
                  "; P-256, P-384 or P-521 is required");
  }
}

std::string mlkem_content_key(EVP_PKEY* key, const std::string& kem_uri, const std::string& ciphertext, const std::string& info,
                              const std::string& prf_uri, size_t key_len) {
  const char* name = mlkem_name(kem_uri);
  if (!name) throw Error("the key is encapsulated with " + kem_uri + ", which is not ML-KEM-512/768/1024");
  if (!key || !EVP_PKEY_is_a(key, name))
    throw Error(std::string("the key is encapsulated with ") + name + ", and this service provider's decryption key is " +
                (key_kind(key).empty() ? "not ML-KEM" : key_kind(key)));
  const char* md = nullptr;
  if (prf_uri == "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256") md = "SHA256";
  else if (prf_uri == "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384") md = "SHA384";
  else if (prf_uri == "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512") md = "SHA512";
  else throw Error("the HKDF PRF " + (prf_uri.empty() ? std::string("(none)") : prf_uri) + " is not hmac-sha256/384/512");
  Owned<EVP_PKEY_CTX> ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr));
  size_t ss_len = 0;
  const auto* ct = reinterpret_cast<const unsigned char*>(ciphertext.data());
  if (!ctx || EVP_PKEY_decapsulate_init(ctx.get(), nullptr) != 1 ||
      EVP_PKEY_decapsulate(ctx.get(), nullptr, &ss_len, ct, ciphertext.size()) != 1)
    fail();
  std::string ss(ss_len, '\0');
  if (EVP_PKEY_decapsulate(ctx.get(), reinterpret_cast<unsigned char*>(&ss[0]), &ss_len, ct, ciphertext.size()) != 1) fail();
  Owned<EVP_KDF> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
  Owned<EVP_KDF_CTX> kctx(kdf ? EVP_KDF_CTX_new(kdf.get()) : nullptr);
  if (!kctx) fail();
  std::string out(key_len, '\0');
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, const_cast<char*>(md), 0),
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, &ss[0], ss.size()),
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<char*>(info.data()), info.size()),
      OSSL_PARAM_construct_end()};
  int ok = EVP_KDF_derive(kctx.get(), reinterpret_cast<unsigned char*>(&out[0]), out.size(), params);
  OPENSSL_cleanse(&ss[0], ss.size());
  if (ok != 1) fail();
  return out;
}

void check_ecdh_es(EVP_PKEY* key, const std::string& curve_oid, const std::string& point, const std::string& algorithm_id_hex,
                   const std::string& party_u_hex, const std::string& party_v_hex, const std::string& digest_uri) {
  const char* group = nullptr;
  if (curve_oid == "1.2.840.10045.3.1.7") group = "prime256v1";
  else if (curve_oid == "1.3.132.0.34") group = "secp384r1";
  else if (curve_oid == "1.3.132.0.35") group = "secp521r1";
  else throw Error("the originator key's curve " + (curve_oid.empty() ? std::string("(none)") : curve_oid) + " is not P-256, P-384 or P-521");
  if (key_kind(key) != "EC") throw Error("the key is agreed with ECDH-ES, and this service provider's decryption key is not EC");
  if (ec_group(key) != group) throw Error("the originator key is on another curve than this service provider's decryption key");
  if (!digest_by_uri(digest_uri))
    throw Error("the ConcatKDF digest " + (digest_uri.empty() ? std::string("(none)") : digest_uri) + " is not SHA-256/384/512");
  bit_string(algorithm_id_hex);
  bit_string(party_u_hex);
  bit_string(party_v_hex);
  // The originator's point must be on the curve before xmlsec1 agrees a key with it.
  OSSL_PARAM pparams[] = {OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, const_cast<char*>(group), 0),
                          OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, const_cast<char*>(point.data()), point.size()),
                          OSSL_PARAM_construct_end()};
  Owned<EVP_PKEY_CTX> fctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
  EVP_PKEY* peer_raw = nullptr;
  if (!fctx || EVP_PKEY_fromdata_init(fctx.get()) != 1 || EVP_PKEY_fromdata(fctx.get(), &peer_raw, EVP_PKEY_PUBLIC_KEY, pparams) != 1)
    fail();
  Owned<EVP_PKEY> peer(peer_raw);
  Owned<EVP_PKEY_CTX> check(EVP_PKEY_CTX_new_from_pkey(nullptr, peer.get(), nullptr));
  if (!check || EVP_PKEY_public_check(check.get()) != 1) fail();
}

}  // namespace iya::saml::xmlenc
