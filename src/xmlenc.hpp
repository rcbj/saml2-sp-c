// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The cryptography of XML Encryption 1.1 as iya-sts uses it to an SP, without
// the XML: content ciphers (AES-GCM; AES-CBC only when allowed), and the three
// key-management families: RSA-OAEP key transport, ECDH-ES key agreement with
// ConcatKDF and AES key wrap, and ML-KEM-512/768/1024 with HKDF (no wrap; the
// HKDF output is the content key; draft-eastlake-rfc9231bis-xmlsec-uris).
// Every cryptographic failure throws Error with kDecryptFailed, so the
// error says nothing about where decryption failed.

#pragma once

#include <openssl/evp.h>

#include <stdexcept>
#include <string>
#include <vector>

namespace iya::saml::xmlenc {

// The one message every cryptographic failure carries.
extern const char* const kDecryptFailed;

class Error : public std::runtime_error {
 public:
  explicit Error(const std::string& what) : std::runtime_error(what) {}
};

constexpr const char* kAes128Gcm = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
constexpr const char* kAes256Gcm = "http://www.w3.org/2009/xmlenc11#aes256-gcm";
constexpr const char* kAes128Cbc = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
constexpr const char* kAes256Cbc = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";
constexpr const char* kRsaOaep11 = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
constexpr const char* kRsaOaepMgf1p = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
constexpr const char* kKwAes256 = "http://www.w3.org/2001/04/xmlenc#kw-aes256";
constexpr const char* kEcdhEs = "http://www.w3.org/2009/xmlenc11#ECDH-ES";
constexpr const char* kConcatKdf = "http://www.w3.org/2009/xmlenc11#ConcatKDF";
constexpr const char* kHkdf = "http://www.w3.org/2021/04/xmldsig-more#hkdf";
constexpr const char* kMlKem512 = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-512";
constexpr const char* kMlKem768 = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768";
constexpr const char* kMlKem1024 = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024";
constexpr const char* kNsDsigMore = "http://www.w3.org/2021/04/xmldsig-more#";
constexpr const char* kNsDsig11 = "http://www.w3.org/2009/xmldsig11#";

struct Cipher {
  const char* uri;
  bool gcm;
  size_t key_len;
};

// The content cipher a URI names, or nullptr for one this library does not know.
const Cipher* content_cipher(const std::string& uri);
// The content-cipher URIs accepted, strongest first; CBC only with allow_cbc.
std::vector<std::string> content_ciphers(bool allow_cbc);

// What a decryption key is, for the error messages and metadata: "RSA", "EC",
// "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", or "" for a key that cannot decrypt.
std::string key_kind(EVP_PKEY* key);
// The key-management URIs a decryption key accepts (metadata's EncryptionMethod).
std::vector<std::string> key_management_for(EVP_PKEY* key);
// Refuses a key that cannot decrypt (RSA under 2048 bits, EC other than P-256/384/521, a signature-only key).
void check_decryption_key(EVP_PKEY* key);

// IV || ciphertext || tag (GCM: 12-octet IV, 16-octet tag); IV || ciphertext (CBC: the
// padding is XML Encryption's: the last octet is the padding length, 1 to 16; the other
// padding octets are arbitrary).
std::string decrypt_content(const Cipher& cipher, const std::string& key, const std::string& blob);

// RSA-OAEP with the digest and MGF1 hash given. On any failure returns want_len random
// octets, so a wrong key fails later at the content cipher like every other failure.
std::string rsa_oaep_unwrap(EVP_PKEY* key, const std::string& blob, const EVP_MD* md, const EVP_MD* mgf, size_t want_len);

// ML-KEM decapsulation, then HKDF (PRF hmac-sha256/384/512, no salt) with the Info and
// KeyLength the EncryptedKey carries. kem_uri must match the key's parameter set.
std::string mlkem_content_key(EVP_PKEY* key, const std::string& kem_uri, const std::string& ciphertext, const std::string& info,
                              const std::string& prf_uri, size_t key_len);

// ECDH-ES with the originator's public point (uncompressed) on curve_oid
// ("1.2.840.10045.3.1.7", "1.3.132.0.34", "1.3.132.0.35"), then ConcatKDF (NIST SP
// 800-56A; AlgorithmID, PartyUInfo, PartyVInfo hex bit strings whose first octet is the
// count of padding bits) with the digest named, giving a key of kek_len octets.
std::string ecdh_es_kek(EVP_PKEY* key, const std::string& curve_oid, const std::string& point, const std::string& algorithm_id_hex,
                        const std::string& party_u_hex, const std::string& party_v_hex, const std::string& digest_uri, size_t kek_len);

// RFC 3394 AES key unwrap.
std::string aes_kw_unwrap(const std::string& kek, const std::string& wrapped);

}  // namespace iya::saml::xmlenc
