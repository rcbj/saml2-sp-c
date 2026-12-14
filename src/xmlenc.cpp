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

std::string decrypt_content(const Cipher& cipher, const std::string& key, const std::string& blob) {
  if (key.size() != cipher.key_len) fail();
  Owned<EVP_CIPHER_CTX> ctx(EVP_CIPHER_CTX_new());
  if (!ctx) fail();
  const auto* raw = reinterpret_cast<const unsigned char*>(blob.data());
  const auto* k = reinterpret_cast<const unsigned char*>(key.data());
  std::string out;
  if (cipher.gcm) {
    if (blob.size() < 28) fail();
    const EVP_CIPHER* c = cipher.key_len == 16 ? EVP_aes_128_gcm() : cipher.key_len == 24 ? EVP_aes_192_gcm() : EVP_aes_256_gcm();
    size_t n = blob.size() - 28;
    out.resize(n + 16);
    int len = 0;
    int fin = 0;
    std::string tag = blob.substr(blob.size() - 16);
    if (EVP_DecryptInit_ex(ctx.get(), c, nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, k, raw) != 1 ||
        EVP_DecryptUpdate(ctx.get(), reinterpret_cast<unsigned char*>(&out[0]), &len, raw + 12, static_cast<int>(n)) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, &tag[0]) != 1 ||
        EVP_DecryptFinal_ex(ctx.get(), reinterpret_cast<unsigned char*>(&out[0]) + len, &fin) != 1)
      fail();
    out.resize(static_cast<size_t>(len + fin));
    return out;
  }
  // CBC: XML Encryption padding (section 5.2): the last octet is the padding length.
  if (blob.size() < 32 || blob.size() % 16) fail();
  const EVP_CIPHER* c = cipher.key_len == 16 ? EVP_aes_128_cbc() : cipher.key_len == 24 ? EVP_aes_192_cbc() : EVP_aes_256_cbc();
  size_t n = blob.size() - 16;
  out.resize(n + 16);
  int len = 0;
  int fin = 0;
  if (EVP_DecryptInit_ex(ctx.get(), c, nullptr, k, raw) != 1 || EVP_CIPHER_CTX_set_padding(ctx.get(), 0) != 1 ||
      EVP_DecryptUpdate(ctx.get(), reinterpret_cast<unsigned char*>(&out[0]), &len, raw + 16, static_cast<int>(n)) != 1 ||
      EVP_DecryptFinal_ex(ctx.get(), reinterpret_cast<unsigned char*>(&out[0]) + len, &fin) != 1)
    fail();
  out.resize(static_cast<size_t>(len + fin));
  unsigned pad = static_cast<unsigned char>(out.back());
  if (pad < 1 || pad > 16 || pad > out.size()) fail();
  out.resize(out.size() - pad);
  return out;
}

std::string rsa_oaep_unwrap(EVP_PKEY* key, const std::string& blob, const EVP_MD* md, const EVP_MD* mgf, size_t want_len) {
  std::string fallback(want_len, '\0');
  if (RAND_bytes(reinterpret_cast<unsigned char*>(&fallback[0]), static_cast<int>(want_len)) != 1) fail();
  if (key_kind(key) != "RSA") return fallback;
  Owned<EVP_PKEY_CTX> ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr));
  size_t out_len = 0;
  const auto* in = reinterpret_cast<const unsigned char*>(blob.data());
  if (!ctx || EVP_PKEY_decrypt_init(ctx.get()) != 1 || EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_OAEP_PADDING) != 1 ||
      EVP_PKEY_CTX_set_rsa_oaep_md(ctx.get(), md) != 1 || EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), mgf) != 1 ||
      EVP_PKEY_decrypt(ctx.get(), nullptr, &out_len, in, blob.size()) != 1)
    return fallback;
  std::string out(out_len, '\0');
  if (EVP_PKEY_decrypt(ctx.get(), reinterpret_cast<unsigned char*>(&out[0]), &out_len, in, blob.size()) != 1) return fallback;
  out.resize(out_len);
  if (out.size() != want_len) return fallback;
  return out;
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

std::string ecdh_es_kek(EVP_PKEY* key, const std::string& curve_oid, const std::string& point, const std::string& algorithm_id_hex,
                        const std::string& party_u_hex, const std::string& party_v_hex, const std::string& digest_uri, size_t kek_len) {
  const char* group = nullptr;
  if (curve_oid == "1.2.840.10045.3.1.7") group = "prime256v1";
  else if (curve_oid == "1.3.132.0.34") group = "secp384r1";
  else if (curve_oid == "1.3.132.0.35") group = "secp521r1";
  else throw Error("the originator key's curve " + (curve_oid.empty() ? std::string("(none)") : curve_oid) + " is not P-256, P-384 or P-521");
  if (key_kind(key) != "EC") throw Error("the key is agreed with ECDH-ES, and this service provider's decryption key is not EC");
  if (ec_group(key) != group) throw Error("the originator key is on another curve than this service provider's decryption key");
  const EVP_MD* md = digest_by_uri(digest_uri);
  if (!md) throw Error("the ConcatKDF digest " + (digest_uri.empty() ? std::string("(none)") : digest_uri) + " is not SHA-256/384/512");
  std::string other = bit_string(algorithm_id_hex) + bit_string(party_u_hex) + bit_string(party_v_hex);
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
  Owned<EVP_PKEY_CTX> dctx(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr));
  size_t z_len = 0;
  if (!dctx || EVP_PKEY_derive_init(dctx.get()) != 1 || EVP_PKEY_derive_set_peer(dctx.get(), peer.get()) != 1 ||
      EVP_PKEY_derive(dctx.get(), nullptr, &z_len) != 1)
    fail();
  std::string z(z_len, '\0');
  if (EVP_PKEY_derive(dctx.get(), reinterpret_cast<unsigned char*>(&z[0]), &z_len) != 1) fail();
  std::string out;
  unsigned char sum[EVP_MAX_MD_SIZE];
  for (uint32_t counter = 1; out.size() < kek_len; counter++) {
    unsigned char c[4] = {static_cast<unsigned char>(counter >> 24), static_cast<unsigned char>(counter >> 16),
                          static_cast<unsigned char>(counter >> 8), static_cast<unsigned char>(counter)};
    unsigned int n = 0;
    EVP_MD_CTX* h = EVP_MD_CTX_new();
    bool ok = h && EVP_DigestInit_ex(h, md, nullptr) == 1 && EVP_DigestUpdate(h, c, 4) == 1 &&
              EVP_DigestUpdate(h, z.data(), z.size()) == 1 && EVP_DigestUpdate(h, other.data(), other.size()) == 1 &&
              EVP_DigestFinal_ex(h, sum, &n) == 1;
    EVP_MD_CTX_free(h);
    if (!ok) fail();
    out.append(reinterpret_cast<char*>(sum), n);
  }
  OPENSSL_cleanse(&z[0], z.size());
  out.resize(kek_len);
  return out;
}

std::string aes_kw_unwrap(const std::string& kek, const std::string& wrapped) {
  if (wrapped.size() < 24 || wrapped.size() % 8) fail();
  const EVP_CIPHER* c = kek.size() == 16 ? EVP_aes_128_wrap() : kek.size() == 24 ? EVP_aes_192_wrap() : kek.size() == 32 ? EVP_aes_256_wrap() : nullptr;
  if (!c) fail();
  Owned<EVP_CIPHER_CTX> ctx(EVP_CIPHER_CTX_new());
  if (!ctx) fail();
  EVP_CIPHER_CTX_set_flags(ctx.get(), EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
  std::string out(wrapped.size(), '\0');
  int len = 0;
  int fin = 0;
  if (EVP_DecryptInit_ex(ctx.get(), c, nullptr, reinterpret_cast<const unsigned char*>(kek.data()), nullptr) != 1 ||
      EVP_DecryptUpdate(ctx.get(), reinterpret_cast<unsigned char*>(&out[0]), &len, reinterpret_cast<const unsigned char*>(wrapped.data()),
                        static_cast<int>(wrapped.size())) != 1 ||
      EVP_DecryptFinal_ex(ctx.get(), reinterpret_cast<unsigned char*>(&out[0]) + len, &fin) != 1)
    fail();
  out.resize(static_cast<size_t>(len + fin));
  return out;
}

}  // namespace iya::saml::xmlenc
