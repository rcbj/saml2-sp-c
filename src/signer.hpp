// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Signing with every algorithm an iya-sts identity provider accepts from a
// client: JWS (RFC 7515/7518; RFC 8037 EdDSA on Ed25519 and Ed448; RFC 8812
// ES256K; FIPS 204 ML-DSA and FIPS 205 SLH-DSA in JOSE per RFC 9964; the
// composite ML-DSA algorithms of draft-ietf-jose-pq-composite-sigs, -07
// encoding) and XML Signature (RFC 9231 RSA and ECDSA, and the ML-DSA / SLH-DSA
// methods of draft-eastlake-rfc9231bis-xmlsec-uris-11). The signatures are the
// ones src/sigalg.cpp verifies. OpenSSL 3.5 or later does the cryptography.

#pragma once

#include <openssl/evp.h>

#include <cstddef>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace iya::saml::sigalg {

// A key that cannot be read, cannot be used for signing, or cannot sign the
// algorithm asked for. The message says why, without key material.
class KeyError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// The members of a private JWK this module reads, as their base64url text.
struct PrivateJwk {
  std::string kty;
  std::string crv;
  std::string alg;
  std::string x;
  std::string y;
  std::string d;
  std::string n;
  std::string e;
  std::string p;
  std::string q;
  std::string dp;
  std::string dq;
  std::string qi;
  std::string pub;
  std::string priv;
};

// The smallest RSA modulus this module signs with (and the verifier accepts).
constexpr int kMinRsaBits = 2048;

class Signer {
 public:
  // A PEM private key: PKCS#8 (RSA, EC, Ed25519, Ed448, ML-DSA, SLH-DSA) or a
  // traditional RSA / EC key. Refuses X25519 / X448 (agreement keys, not
  // signing keys), RSA under 2048 bits, and EC curves other than P-256, P-384,
  // P-521 and secp256k1 (identified by the curve's OID, never by its size).
  static Signer FromPem(const std::string& pem);
  // A private JWK: RSA, EC, OKP (Ed25519 / Ed448), or AKP with alg (ML-DSA-*:
  // priv is the 32-octet seed; SLH-DSA-*: priv is the FIPS 205 private key;
  // composites: priv is the 32-octet ML-DSA seed followed by the traditional
  // private key, an RFC 5915 ECPrivateKey (-07) or the bare scalar (-03) for
  // ECDSA, the RFC 8032 private key for EdDSA). A pub that is present must be
  // the key's own.
  static Signer FromJwk(const PrivateJwk& jwk);
  // A new key for alg (any JWS algorithm algorithms() can name; "EdDSA" makes
  // an Ed25519 key, "Ed448" an Ed448 one; RS*/PS* make RSA-3072).
  static Signer Generate(const std::string& alg);

  Signer(Signer&&) noexcept;
  Signer& operator=(Signer&&) noexcept;
  ~Signer();

  // "RSA", "EC", "OKP" or "AKP".
  const std::string& kty() const;
  // The JWK crv ("P-256", "secp256k1", "Ed25519", ...); "" for RSA and AKP.
  const std::string& crv() const;
  // The JWS algorithms this key signs, the default first.
  std::vector<std::string> algorithms() const;
  std::string default_algorithm() const;
  bool can_sign(const std::string& alg) const;
  // The JWS signature of data (ECDSA as r || s; composites per -07).
  std::vector<unsigned char> sign(const std::string& alg, const void* data, size_t len) const;
  // The public JWK as JSON: the RFC 7638 required members in lexicographic
  // order, then alg (for a non-AKP key, when given), kid and use when given.
  std::string public_jwk_json(const std::string& alg = "", const std::string& kid = "",
                              const std::string& use = "") const;
  // The private JWK as JSON (FromJwk reads it back), with kid when given.
  // Composite ECDSA keys write the -07 form (an RFC 5915 ECPrivateKey).
  std::string private_jwk_json(const std::string& kid = "") const;
  // RFC 7638 JWK thumbprint, SHA-256, base64url.
  std::string thumbprint() const;
  // The single OpenSSL key (nullptr for a composite).
  EVP_PKEY* pkey() const;

  // XML Signature: the SignatureMethod URIs this key signs with, the default first.
  std::vector<std::string> xml_methods() const;
  std::string default_xml_method() const;
  // Throws KeyError unless xml_methods() lists method_uri.
  void check_xml_method(const std::string& method_uri) const;
  // The SignatureValue octets (ECDSA as r || s, XML Signature 1.1).
  std::vector<unsigned char> sign_xml(const std::string& method_uri, const void* data, size_t len) const;

 private:
  struct State;
  static std::unique_ptr<State> classify(EVP_PKEY* owned);
  explicit Signer(std::unique_ptr<State> state);
  std::unique_ptr<State> state_;
};

// The JWS algorithms Signer can sign with, in documentation order.
const std::vector<std::string>& signing_algorithms();
// The XML SignatureMethod URIs Signer can sign with, in documentation order.
const std::vector<std::string>& xml_signing_methods();
// The DigestMethod URI that goes with a SignatureMethod URI (SHA-256, or
// SHA-384 / SHA-512 for the methods built on them).
std::string xml_digest_for(const std::string& method_uri);

// base64url without padding.
std::string b64url_encode(const void* data, size_t len);

}  // namespace iya::saml::sigalg
