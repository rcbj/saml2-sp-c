// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The signature interop vectors in tests/vectors (made by iya-sts's signer) run
// through this library's public verification paths. sig_vectors_lib.hpp binds
// those paths for this library.

#include "sig_vectors_lib.hpp"
#include "vector_json.hpp"

#include <openssl/evp.h>

#include <cstdio>
#include <cstring>
#include <functional>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>

#ifndef SIG_VECTORS_DIR
#error "SIG_VECTORS_DIR names tests/vectors"
#endif

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
  if (!ok) {
    failures++;
    std::cerr << "FAIL: " << what << "\n";
  }
}

const std::vector<vectors::Vector>& all() {
  static const std::vector<vectors::Vector> loaded = vectors::load_all(SIG_VECTORS_DIR);
  return loaded;
}

bool is_hmac(const std::string& alg) { return alg.rfind("HS", 0) == 0; }

std::string b64url(const unsigned char* data, size_t len) {
  static const char* abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  unsigned int acc = 0;
  int bits = 0;
  for (size_t i = 0; i < len; i++) {
    acc = (acc << 8) | data[i];
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out.push_back(abc[(acc >> bits) & 0x3F]);
    }
  }
  if (bits > 0) out.push_back(abc[(acc << (6 - bits)) & 0x3F]);
  return out;
}

std::string b64url(const std::string& text) {
  return b64url(reinterpret_cast<const unsigned char*>(text.data()), text.size());
}

// The jti the vector's payload carries, which a verified token must return.
std::string jti_of(const vectors::Vector& vector) {
  const vectors::Value* payload = vector.body.get("payload");
  return payload ? payload->str("jti") : std::string();
}

// A JWS the library accepts as a Security Event Token, as its jti, or "".
std::map<std::string, bool> passing_jws;

void TestEveryValidJwsVectorVerifies() {
  int ran = 0;
  for (const auto& vector : all()) {
    if (vector.kind != "jws" || vector.expect != "valid" || is_hmac(vector.alg)) continue;
    ran++;
    Outcome got = verify_set(vector.body.str("token"), vector.body.get("jwks")->raw);
    check(got.ok, vector.file + " should verify as a SET: " + got.message);
    if (got.ok) {
      check(got.payload.find(jti_of(vector)) != std::string::npos, vector.file + " returned another payload");
      passing_jws[vector.alg] = true;
    }
  }
  check(ran > 0, "no valid JWS vectors were found");
}

void TestEveryInvalidJwsVectorIsRefused() {
  int ran = 0;
  for (const auto& vector : all()) {
    if (vector.kind != "jws" || vector.expect != "invalid") continue;
    ran++;
    Outcome got = verify_set(vector.body.str("token"), vector.body.get("jwks")->raw);
    check(!got.ok, vector.file + " should be refused");
    check(got.code == kSignatureCode, vector.file + " refused with " + got.code + " (" + got.message + "), not " +
                                          kSignatureCode);
  }
  check(ran > 0, "no invalid JWS vectors were found");
}

// Security Event Tokens are never HMAC: a shared secret is not a transmitter's key.
void TestHmacVectorsAreRefusedAsSecurityEventTokens() {
  int ran = 0;
  for (const auto& vector : all()) {
    if (vector.kind != "jws" || !is_hmac(vector.alg)) continue;
    ran++;
    Outcome got = verify_set(vector.body.str("token"), vector.body.get("jwks")->raw);
    check(!got.ok && got.code == kSignatureCode, vector.file + " should be refused as a SET");
  }
  check(ran > 0, "no HMAC vectors were found");
}

// The RFC 9864 name Ed25519 has no iya-sts vector (iya-sts never puts it in a
// JWS), so this test signs one itself.
std::string ed25519_token(std::string& jwks) {
  EVP_PKEY* key = nullptr;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
  if (!ctx || EVP_PKEY_keygen_init(ctx) != 1 || EVP_PKEY_keygen(ctx, &key) != 1) {
    EVP_PKEY_CTX_free(ctx);
    return "";
  }
  EVP_PKEY_CTX_free(ctx);
  unsigned char pub[32];
  size_t pub_len = sizeof pub;
  EVP_PKEY_get_raw_public_key(key, pub, &pub_len);
  jwks = "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"fully-specified\",\"use\":\"sig\",\"x\":\"" +
         b64url(pub, pub_len) + "\"}]}";
  std::string input = b64url("{\"typ\":\"secevent+jwt\",\"alg\":\"Ed25519\",\"kid\":\"fully-specified\"}") + "." +
                      b64url("{\"iss\":\"https://sts.example.test\",\"jti\":\"ed25519-by-name\",\"events\":{}}");
  unsigned char sig[64];
  size_t sig_len = sizeof sig;
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  bool ok = md && EVP_DigestSignInit(md, nullptr, nullptr, nullptr, key) == 1 &&
            EVP_DigestSign(md, sig, &sig_len, reinterpret_cast<const unsigned char*>(input.data()), input.size()) == 1;
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(key);
  return ok ? input + "." + b64url(sig, sig_len) : "";
}

#if SIG_VECTORS_ID_TOKEN
Outcome verify_id_token_ed25519() {
  std::string jwks;
  std::string token = ed25519_token(jwks);
  return verify_id_token("Ed25519", token, jwks);
}
#endif

void TestTheAlgorithmNamedEd25519Verifies() {
  std::string jwks;
  std::string token = ed25519_token(jwks);
  check(!token.empty(), "could not sign an Ed25519 token");
  Outcome got = verify_set(token, jwks);
  check(got.ok, "a JWS with alg Ed25519 should verify: " + got.message);
  if (got.ok) passing_jws["Ed25519"] = true;
}

// Every algorithm the library lists must be proven by a vector that verifies.
void TestEveryListedAlgorithmHasAPassingVector() {
  TestEveryValidJwsVectorVerifies();
  TestTheAlgorithmNamedEd25519Verifies();
  for (const auto& alg : jws_allow_list()) {
    check(passing_jws.count(alg) == 1, "the allow-list names " + alg + ", and no vector of it verifies");
  }
#if SIG_VECTORS_XML
  std::set<std::string> passing_xml;
  for (const auto& vector : all()) {
    if (vector.kind != "xml" || vector.expect != "valid") continue;
    if (verify_xml(vector.body.str("assertion_xml").empty() ? vector.body.str("response_xml")
                                                             : vector.body.str("assertion_xml"),
                   vector.body.str("certificate_pem"))
            .ok) {
      passing_xml.insert(vector.body.str("method_uri"));
    }
  }
  for (const auto& method : xml_allow_list()) {
    check(passing_xml.count(method) == 1, "the XML allow-list names " + method + ", and no vector of it verifies");
  }
#endif
#if SIG_VECTORS_ID_TOKEN
  std::set<std::string> passing_id;
  for (const auto& vector : all()) {
    if (vector.kind != "jws" || vector.expect != "valid") continue;
    if (verify_id_token(vector.alg, vector.body.str("token"), vector.body.get("jwks")->raw).ok)
      passing_id.insert(vector.alg);
  }
  if (verify_id_token_ed25519().ok) passing_id.insert("Ed25519");
  for (const auto& alg : id_token_allow_list()) {
    check(passing_id.count(alg) == 1, "the ID token allow-list names " + alg + ", and no vector of it verifies");
  }
#endif
}

std::string replace_once(std::string text, const std::string& from, const std::string& to) {
  auto at = text.find(from);
  if (at != std::string::npos) text.replace(at, from.size(), to);
  return text;
}

const vectors::Vector* named(const std::string& file) {
  for (const auto& vector : all())
    if (vector.file == file) return &vector;
  return nullptr;
}

// EdDSA's curve is the key's: an Ed448 signature does not verify under a key
// that claims Ed25519, nor an Ed25519 one under a key that claims Ed448.
void TestEdDSACurveComesFromTheKey() {
  const auto* ed448 = named("jws/EdDSA-ed448.json");
  const auto* ed25519 = named("jws/EdDSA-ed25519.json");
  check(ed448 && ed25519, "the EdDSA vectors are missing");
  if (!ed448 || !ed25519) return;
  std::string relabeled = replace_once(ed448->body.get("jwks")->raw, "\"Ed448\"", "\"Ed25519\"");
  check(!verify_set(ed448->body.str("token"), relabeled).ok, "an Ed448 key labeled Ed25519 should be refused");
  relabeled = replace_once(ed25519->body.get("jwks")->raw, "\"Ed25519\"", "\"Ed448\"");
  check(!verify_set(ed25519->body.str("token"), relabeled).ok, "an Ed25519 key labeled Ed448 should be refused");
  std::string no_crv = replace_once(ed448->body.get("jwks")->raw, "\"crv\": \"Ed448\",", "");
  check(!verify_set(ed448->body.str("token"), no_crv).ok, "an OKP key without crv should be refused");
}

// An AKP key is bound to one algorithm (RFC 9964): without alg, or with another, it is not used.
void TestAnAkpKeyMustNameItsAlgorithm() {
  const auto* ml = named("jws/ML-DSA-44.json");
  check(ml != nullptr, "the ML-DSA-44 vector is missing");
  if (!ml) return;
  std::string jwks = ml->body.get("jwks")->raw;
  check(verify_set(ml->body.str("token"), jwks).ok, "ML-DSA-44 should verify with its own key");
  check(!verify_set(ml->body.str("token"), replace_once(jwks, "\"alg\": \"ML-DSA-44\",", "")).ok,
        "an AKP key without alg should be refused");
  check(!verify_set(ml->body.str("token"), replace_once(jwks, "\"alg\": \"ML-DSA-44\"", "\"alg\": \"ML-DSA-65\"")).ok,
        "an AKP key for another algorithm should be refused");
}

#if SIG_VECTORS_XML
std::string xml_of(const vectors::Vector& vector) {
  std::string xml = vector.body.str("assertion_xml");
  return xml.empty() ? vector.body.str("response_xml") : xml;
}

void TestEveryValidXmlVectorVerifies() {
  int ran = 0;
  for (const auto& vector : all()) {
    if (vector.kind != "xml" || vector.expect != "valid") continue;
    ran++;
    Outcome got = verify_xml(xml_of(vector), vector.body.str("certificate_pem"));
    check(got.ok, vector.file + " should verify: " + got.message);
  }
  check(ran > 0, "no valid XML vectors were found");
}

void TestEveryInvalidXmlVectorIsRefused() {
  int ran = 0;
  for (const auto& vector : all()) {
    if (vector.kind != "xml" || vector.expect != "invalid") continue;
    ran++;
    Outcome got = verify_xml(xml_of(vector), vector.body.str("certificate_pem"));
    check(!got.ok, vector.file + " should be refused");
    check(got.code == kSignatureCode, vector.file + " refused with " + got.code + " (" + got.message + "), not " +
                                          kSignatureCode);
  }
  check(ran > 0, "no invalid XML vectors were found");
}

// ECDSA SignatureValue is raw r || s; a DER value is read as well.
void TestXmlEcdsaAcceptsDerAsWellAsRaw() {
  const auto* ec = named("xml/ecdsa-sha256.json");
  check(ec != nullptr, "the ecdsa-sha256 vector is missing");
  if (!ec) return;
  std::string xml = xml_of(*ec);
  auto open = xml.find("<ds:SignatureValue>") + std::strlen("<ds:SignatureValue>");
  auto close = xml.find("</ds:SignatureValue>");
  std::string value = xml.substr(open, close - open);
  // EVP_DecodeBlock writes 3 octets per 4 characters, padding included.
  std::vector<unsigned char> decoded(3 * (value.size() / 4) + 3);
  int len = EVP_DecodeBlock(decoded.data(), reinterpret_cast<const unsigned char*>(value.data()),
                            static_cast<int>(value.size()));
  const unsigned char* raw = decoded.data();
  check(len >= 64, "the ECDSA SignatureValue is not 64 octets");
  if (len < 64) return;
  // DER: SEQUENCE { INTEGER r, INTEGER s }, minimal integers.
  auto integer = [](const unsigned char* p) {
    std::string out;
    size_t start = 0;
    while (start + 1 < 32 && p[start] == 0 && (p[start + 1] & 0x80) == 0) start++;
    if (p[start] & 0x80) out.push_back('\0');
    out.append(reinterpret_cast<const char*>(p + start), 32 - start);
    return std::string(1, '\x02') + std::string(1, static_cast<char>(out.size())) + out;
  };
  std::string body = integer(raw) + integer(raw + 32);
  std::string der = std::string(1, '\x30') + std::string(1, static_cast<char>(body.size())) + body;
  std::vector<unsigned char> encoded(4 * ((der.size() + 2) / 3) + 1);
  int encoded_len = EVP_EncodeBlock(encoded.data(), reinterpret_cast<const unsigned char*>(der.data()),
                                    static_cast<int>(der.size()));
  std::string with_der = xml.substr(0, open) + std::string(reinterpret_cast<char*>(encoded.data()), encoded_len) +
                         xml.substr(close);
  Outcome got = verify_xml(with_der, ec->body.str("certificate_pem"));
  check(got.ok, "a DER ECDSA SignatureValue should verify: " + got.message);
}
#endif

#if SIG_VECTORS_ID_TOKEN
void TestEveryValidVectorVerifiesAsAnIdToken() {
  int ran = 0;
  for (const auto& vector : all()) {
    if (vector.kind != "jws" || vector.expect != "valid") continue;
    ran++;
    Outcome got = verify_id_token(vector.alg, vector.body.str("token"), vector.body.get("jwks")->raw);
    check(got.ok, vector.file + " should verify as an ID token: " + got.message);
  }
  check(ran > 0, "no valid JWS vectors were found");
  Outcome named_ed25519 = verify_id_token_ed25519();
  check(named_ed25519.ok, "an ID token with alg Ed25519 should verify: " + named_ed25519.message);
}

void TestEveryInvalidVectorIsRefusedAsAnIdToken() {
  int ran = 0;
  for (const auto& vector : all()) {
    if (vector.kind != "jws" || vector.expect != "invalid") continue;
    ran++;
    Outcome got = verify_id_token(vector.alg, vector.body.str("token"), vector.body.get("jwks")->raw);
    check(!got.ok, vector.file + " should be refused as an ID token");
    check(got.code == kSignatureCode, vector.file + " refused with " + got.code + " (" + got.message + "), not " +
                                          kSignatureCode);
  }
  check(ran > 0, "no invalid JWS vectors were found");
}
#endif

const std::map<std::string, std::function<void()>>& cases() {
  static const std::map<std::string, std::function<void()>> table = {
      {"TestEveryValidJwsVectorVerifies", TestEveryValidJwsVectorVerifies},
      {"TestEveryInvalidJwsVectorIsRefused", TestEveryInvalidJwsVectorIsRefused},
      {"TestHmacVectorsAreRefusedAsSecurityEventTokens", TestHmacVectorsAreRefusedAsSecurityEventTokens},
      {"TestTheAlgorithmNamedEd25519Verifies", TestTheAlgorithmNamedEd25519Verifies},
      {"TestEveryListedAlgorithmHasAPassingVector", TestEveryListedAlgorithmHasAPassingVector},
      {"TestEdDSACurveComesFromTheKey", TestEdDSACurveComesFromTheKey},
      {"TestAnAkpKeyMustNameItsAlgorithm", TestAnAkpKeyMustNameItsAlgorithm},
#if SIG_VECTORS_XML
      {"TestEveryValidXmlVectorVerifies", TestEveryValidXmlVectorVerifies},
      {"TestEveryInvalidXmlVectorIsRefused", TestEveryInvalidXmlVectorIsRefused},
      {"TestXmlEcdsaAcceptsDerAsWellAsRaw", TestXmlEcdsaAcceptsDerAsWellAsRaw},
#endif
#if SIG_VECTORS_ID_TOKEN
      {"TestEveryValidVectorVerifiesAsAnIdToken", TestEveryValidVectorVerifiesAsAnIdToken},
      {"TestEveryInvalidVectorIsRefusedAsAnIdToken", TestEveryInvalidVectorIsRefusedAsAnIdToken},
#endif
  };
  return table;
}

}  // namespace

int main(int argc, char** argv) {
  std::vector<std::string> names;
  if (argc > 1) {
    for (int i = 1; i < argc; i++) names.push_back(argv[i]);
  } else {
    for (const auto& item : cases()) names.push_back(item.first);
  }
  for (const auto& name : names) {
    auto found = cases().find(name);
    if (found == cases().end()) {
      std::cerr << "no test named " << name << "\n";
      return 2;
    }
    int before = failures;
    try {
      found->second();
    } catch (const std::exception& ex) {
      failures++;
      std::cerr << "FAIL: " << name << " threw " << ex.what() << "\n";
    }
    std::cout << (failures == before ? "ok   " : "FAIL ") << name << "\n";
  }
  return failures == 0 ? 0 : 1;
}
